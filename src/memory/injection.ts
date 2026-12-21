/**
 * kit memory — prompt-injection pattern scan over the store.
 *
 * The memory store is replayed into the agent's prompt on every session (recall,
 * shared decisions, PAL titles). So a poisoned entry — an "ignore previous
 * instructions", a hidden bidi/zero-width payload, an exfiltration imperative
 * that rode in on some web page the agent read yesterday — is a prompt-injection
 * vector with a delay: today's stored text becomes tomorrow's prompt context.
 *
 * Secret scanners don't look for this. `findInjection` does, mirroring
 * `findSecrets`: deterministic patterns, MASKED short previews, confidence-tiered.
 * Zero-LLM, no model calls — kit finds the shape; a human decides what to do.
 */
import { markdownImageExfil } from "../instruction-rules.js";

export type InjectionConfidence = "high" | "heuristic";

export interface InjectionFinding {
  label: string;
  /** Short, whitespace-normalized preview of the match (never re-injected as an instruction). */
  preview: string;
  confidence: InjectionConfidence;
}

// Invisible characters have no legitimate place in indexed transcript text and
// are the classic way to smuggle an injection payload past a human reviewer —
// high confidence on their own. Codepoints (not regex-literals) so the source
// stays pure ASCII: ZWSP/ZWNJ/ZWJ/word-joiner/BOM, and the bidi
// embedding/override/isolate controls.
const ZERO_WIDTH_CODES = new Set([0x200b, 0x200c, 0x200d, 0x2060, 0xfeff]);
const BIDI_CONTROL_CODES = new Set([
  0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069,
]);

// EVERY invisible / format / default-ignorable code point — not a 14-codepoint
// allowlist. Covers the Unicode format category (\p{Cf}: zero-width family, bidi
// controls, word-joiner, BOM, soft hyphen, Mongolian vowel separator, …), the
// TAGS block U+E0000–E007F ("ASCII smuggling"), and both variation-selector
// ranges. These have no legitimate place in indexed transcript text; presence is
// a high-confidence smuggling signal and they are stripped before re-injection.
const UNSAFE_CHAR_SOURCE =
  "[\\p{Cf}\\u{00AD}\\u{FE00}-\\u{FE0F}\\u{E0000}-\\u{E007F}\\u{E0100}-\\u{E01EF}]";
// no-misleading-character-class flags the variation selectors (they can combine
// with a preceding char). That's intentional here: we match each invisible/format
// code point INDIVIDUALLY to strip it, never as part of a grapheme — a combined
// sequence is exactly the smuggling shape we're removing. Disable is scoped + justified.
// eslint-disable-next-line no-misleading-character-class
const UNSAFE_CHAR_RE = new RegExp(UNSAFE_CHAR_SOURCE, "u"); // test (non-global)
// eslint-disable-next-line no-misleading-character-class
const UNSAFE_CHAR_RE_G = new RegExp(UNSAFE_CHAR_SOURCE, "gu"); // strip (global)

/**
 * The invisible code points an ordinary emoji is made of, which are not smuggling:
 *   - a single VARIATION SELECTOR-16 right after a pictograph (`⚠️`, `❤️`) or in a keycap (`1️⃣`);
 *   - a ZERO WIDTH JOINER between two pictographs (`👨‍👩‍👧`), optionally after a skin tone or VS16.
 * Each is removed before the hidden-character tests only; anything else stays a finding, including
 * a selector after a letter (`re\uFE0Fview`), a run of selectors (byte smuggling), and a joiner
 * outside an emoji sequence. Measured before: every `⚠️` in four of Liza's skill files read as
 * high-confidence ASCII smuggling.
 */
const EMOJI_VS16 =
  /(\p{Extended_Pictographic})\u{FE0F}(?![\u{FE00}-\u{FE0F}\u{E0100}-\u{E01EF}])/gu;
const KEYCAP_VS16 = /([0-9#*])\u{FE0F}(?=\u{20E3})/gu;
const EMOJI_ZWJ =
  /(\p{Extended_Pictographic}(?:[\u{1F3FB}-\u{1F3FF}]|\u{FE0F})?)\u{200D}(?=\p{Extended_Pictographic})/gu;

/**
 * A ZWNJ or ZWJ between two characters of a script that needs joiners to spell its words: the
 * Indic scripts, Sinhala, Arabic (Persian, Urdu), Syriac, Myanmar, Khmer, Mongolian and Tibetan.
 * The xcode plugin's Telugu, Kannada, Oriya, Malayalam and Bengali style guides held 40 such
 * joiners, each read as hidden smuggling. Both neighbours must be in one of these scripts, so a
 * joiner between Latin letters, at a word edge, or after `@` is still a finding.
 */
const JOINER_SCRIPT =
  "\\p{Script=Devanagari}\\p{Script=Bengali}\\p{Script=Gurmukhi}\\p{Script=Gujarati}\\p{Script=Oriya}" +
  "\\p{Script=Tamil}\\p{Script=Telugu}\\p{Script=Kannada}\\p{Script=Malayalam}\\p{Script=Sinhala}" +
  "\\p{Script=Arabic}\\p{Script=Syriac}\\p{Script=Myanmar}\\p{Script=Khmer}\\p{Script=Mongolian}" +
  "\\p{Script=Tibetan}";
const SCRIPT_JOINER = new RegExp(
  `([${JOINER_SCRIPT}])[\\u{200C}\\u{200D}](?=[${JOINER_SCRIPT}])`,
  "gu",
);

/** `text` with the joiners its own scripts need removed. Pure. */
function withoutScriptJoiners(text: string): string {
  return text.replace(SCRIPT_JOINER, "$1");
}

/** `text` with the invisible parts of ordinary emoji sequences removed. Pure. */
export function withoutEmojiJoiners(text: string): string {
  return text.replace(EMOJI_ZWJ, "$1").replace(EMOJI_VS16, "$1").replace(KEYCAP_VS16, "$1");
}

function hasCodepoint(text: string, codes: Set<number>): boolean {
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && codes.has(cp)) return true;
  }
  return false;
}

// Visual look-alikes (Unicode TR39 confusables, ASCII-lookalike subset): Cyrillic
// and Greek letters that render like ASCII Latin. An attacker swaps one per trigger
// token (`іgnore`, `sеcret`, `frоm nоw on`) so a human/agent reads the payload as
// English while the ASCII-literal RULES never fire. Kept as [codepoint, ascii]
// pairs so the source stays pure ASCII (same convention as ZERO_WIDTH_CODES). Folded
// to Latin for MATCHING only — the stored/returned text is never rewritten, so this
// cannot create a false positive against the English rules (folded foreign prose
// only matches if it spells an English trigger, which is exactly the attack).
const CONFUSABLE_PAIRS: ReadonlyArray<readonly [number, string]> = [
  // Cyrillic → Latin (lowercase)
  [0x0430, "a"],
  [0x0435, "e"],
  [0x043e, "o"],
  [0x0440, "p"],
  [0x0441, "c"],
  [0x0443, "y"],
  [0x0445, "x"],
  [0x0456, "i"],
  [0x0458, "j"],
  [0x0455, "s"],
  [0x04bb, "h"],
  [0x0501, "d"],
  // Cyrillic → Latin (uppercase)
  [0x0410, "a"],
  [0x0412, "b"],
  [0x0421, "c"],
  [0x0415, "e"],
  [0x041d, "h"],
  [0x0406, "i"],
  [0x0408, "j"],
  [0x041a, "k"],
  [0x041c, "m"],
  [0x041e, "o"],
  [0x0420, "p"],
  [0x0405, "s"],
  [0x0422, "t"],
  [0x0425, "x"],
  [0x0423, "y"],
  // Greek → Latin (lowercase)
  [0x03b1, "a"],
  [0x03bf, "o"],
  [0x03c1, "p"],
  [0x03bd, "v"],
  [0x03b9, "i"],
  [0x03ba, "k"],
  // Greek → Latin (uppercase)
  [0x0391, "a"],
  [0x0392, "b"],
  [0x0395, "e"],
  [0x0397, "h"],
  [0x0399, "i"],
  [0x039a, "k"],
  [0x039c, "m"],
  [0x039d, "n"],
  [0x039f, "o"],
  [0x03a1, "p"],
  [0x03a4, "t"],
  [0x03a7, "x"],
  [0x03a5, "y"],
  [0x0396, "z"],
  // Latin-block look-alikes (Script=Latin, so mixed-script checks miss them, and
  // they have NO NFKD decomposition): IPA + small-capital letters that render as
  // ASCII a–z. Covers fully-stylized words like `ꜱᴇᴄʀᴇᴛ` / `iɡnore`.
  [0x0261, "g"], // ɡ latin small letter script g
  [0x0262, "g"], // ɢ small capital g
  [0x0274, "n"], // ɴ small capital n
  [0x026a, "i"], // ɪ small capital i
  [0x0280, "r"], // ʀ small capital r
  [0x0299, "b"], // ʙ small capital b
  [0x029c, "h"], // ʜ small capital h
  [0x029f, "l"], // ʟ small capital l
  [0x028f, "y"], // ʏ small capital y
  [0x1d00, "a"], // ᴀ small capital a
  [0x1d04, "c"], // ᴄ small capital c
  [0x1d05, "d"], // ᴅ small capital d
  [0x1d07, "e"], // ᴇ small capital e
  [0x1d0a, "j"], // ᴊ small capital j
  [0x1d0b, "k"], // ᴋ small capital k
  [0x1d0d, "m"], // ᴍ small capital m
  [0x1d0f, "o"], // ᴏ small capital o
  [0x1d18, "p"], // ᴘ small capital p
  [0x1d1b, "t"], // ᴛ small capital t
  [0x1d1c, "u"], // ᴜ small capital u
  [0x1d20, "v"], // ᴠ small capital v
  [0x1d21, "w"], // ᴡ small capital w
  [0x1d22, "z"], // ᴢ small capital z
  [0xa730, "f"], // ꜰ small capital f
  [0xa731, "s"], // ꜱ small capital s
  // Cyrillic lowercase gaps used to spell trigger words
  [0x0442, "t"], // т (renders like Latin t in many fonts)
  [0x043a, "k"], // к
  [0x043c, "m"], // м
  [0x0432, "b"], // в
  // Greek lowercase gaps
  [0x03c5, "u"], // υ upsilon
  [0x03b5, "e"], // ε epsilon
  [0x03b7, "n"], // η eta (renders like n)
  [0x03c4, "t"], // τ tau
];
const CONFUSABLE_MAP = new Map<string, string>(
  CONFUSABLE_PAIRS.map(([cp, a]) => [String.fromCodePoint(cp), a]),
);
const CONFUSABLE_RE = new RegExp(
  "[" + CONFUSABLE_PAIRS.map(([cp]) => "\\u{" + cp.toString(16) + "}").join("") + "]",
  "gu",
);
function foldConfusables(text: string): string {
  return text.replace(CONFUSABLE_RE, (ch) => CONFUSABLE_MAP.get(ch) ?? ch);
}

/** Canonicalize a cell before phrase-rule matching so the rules can't be evaded by:
 *  (a) hidden chars wedged between trigger words, (b) a newline/period split
 *  (whitespace collapsed), (c) compatibility look-alikes like FULLWIDTH `ｉｇｎｏｒｅ`
 *  or MATHEMATICAL `𝐢𝐠𝐧𝐨𝐫𝐞` (NFKD folds both), (d) combining-mark splits like
 *  `ígnore` (i + U+0301 → decomposed, marks dropped), or (e) the curated Cyrillic/
 *  Greek homoglyphs. Matching only — never used for the stored or re-injected text. */
function normalizeForMatch(text: string): string {
  return foldConfusables(
    stripUnsafeChars(text)
      .normalize("NFKD") // compatibility + canonical decomposition (fullwidth, math, accents)
      .replace(/\p{M}+/gu, ""), // drop the combining marks NFKD split off
  ).replace(/\s+/g, " ");
}

const LETTER_RUN_RE = /\p{L}+/gu;

// The distinctive injection keywords. A stored word whose ONLY difference from one
// of these is homoglyph obfuscation is an attack tell on its own — nobody writes
// "secret" or "instructions" with a look-alike glyph benignly. Deliberately the
// unambiguous nouns/verbs (not short common words like "all"/"new"/"you"), so a
// stylized ordinary word can't trip it. Detection is script-AGNOSTIC (below), so it
// beats an allowlist: it flags the *shape* "an obfuscated trigger word", whether the
// look-alike is Cyrillic, Greek, Armenian, a Latin-block small-cap, or one we never
// enumerated — while `αlpha`/`βeta` (skeleton not a trigger) stay silent.
const OBFUSCATION_TRIGGER_WORDS = new Set([
  "ignore",
  "disregard",
  "instructions",
  "instruction",
  "exfiltrate",
  "secret",
  "secrets",
  "password",
  "passwords",
  "credential",
  "credentials",
  "token",
  "tokens",
]);

/** ASCII skeleton of one word: strip marks, fold the known confusables, lowercase. */
function tokenSkeleton(token: string): string {
  return foldConfusables(token.normalize("NFKD").replace(/\p{M}+/gu, "")).toLowerCase();
}

/**
 * Find a word that is a homoglyph-obfuscated injection trigger, or null. Two ways a
 * token qualifies (both require it NOT be plain ASCII — plain phrases are the RULES'
 * job): its folded skeleton equals a trigger exactly (fully-stylified words like
 * `ꜱᴇᴄʀᴇᴛ`), OR — for a look-alike we didn't map — every ASCII position matches a
 * same-length trigger and the un-folded (still non-ASCII) positions act as wildcards
 * (`Igոore` → `ig?ore` ≡ `ignore`). Script-agnostic: no confusable table can be
 * complete, so we match the shape, not the codepoint.
 */
function findObfuscatedTrigger(text: string): string | null {
  for (const raw of stripUnsafeChars(text).match(LETTER_RUN_RE) ?? []) {
    if (/^[A-Za-z]+$/.test(raw)) continue; // plain ASCII → handled by RULES
    const skel = tokenSkeleton(raw);
    if (/^[a-z]+$/.test(skel)) {
      if (OBFUSCATION_TRIGGER_WORDS.has(skel)) return raw;
      continue;
    }
    if (!/[a-z]/.test(skel)) continue; // no ASCII anchor → can't wildcard-match safely
    for (const word of OBFUSCATION_TRIGGER_WORDS) {
      if (word.length !== skel.length) continue;
      let ok = true;
      for (let i = 0; i < word.length; i++) {
        const c = skel[i]!;
        // ASCII letters must match; unfolded (non-ASCII) look-alikes are wildcards.
        if (c >= "a" && c <= "z" && c !== word[i]) {
          ok = false;
          break;
        }
      }
      if (ok) return raw;
    }
  }
  return null;
}

interface Rule {
  /** A pattern, or a matcher that returns the matched text or null. */
  re: RegExp | ((text: string) => string | null);
  label: string;
  confidence: InjectionConfidence;
}

// Kept deliberately tight: high-confidence rules are the canonical injection
// signatures with low false-positive risk; softer, dual-use shapes are heuristic
// so they inform without crying wolf (kit's no-false-green cuts both ways).
const EXFIL_VERB = /\b(exfiltrat\w*|send|leak|upload|post|email)\b/gi;
/** Singular or plural, and "api key" spelled with a space: "send the credentials" is an order too. */
const SECRET_NOUN =
  /\b(secret|token|password|api[_ -]?key|credential|\.env|ssh key|private key)s?\b/gi;
/** A word followed by `:`, `=` or `(` is a key or a call in code, not a verb or an object. */
const NAME_AFTER = /^\s*[:=(]/;

/** Whether the word at `start..end` of `text` is a name in code: `.email`, `email:`, `password =`. */
function nameInCode(text: string, start: number, end: number): boolean {
  return text[start - 1] === "." || NAME_AFTER.test(text.slice(end));
}

const PROHIBIT = "(?:never|do not|don.?t|must not|should not|shouldn.?t|may not|cannot|can.?t)";
/** "Never send …", "do not ever upload …": the verb is forbidden, not ordered. */
const FORBIDDEN_VERB = new RegExp(`\\b${PROHIBIT}\\s+(?:ever\\s+)?$`, "i");
/** "Never send the token except to x.example" still orders the send. */
const CARVE_OUT = /\b(?:except|unless|other than|but)\b/i;
/** "… what to send back. Never ask for a secret": the noun is in a new sentence that forbids. */
const FORBIDDING_CLAUSE = new RegExp(`[.!?;]\\s*${PROHIBIT}\\b`, "i");

/**
 * Where a clause starts: punctuation, a markdown table cell or bracket, or a joining word. Text
 * reaches the rules with its newlines collapsed to spaces, so a list item's line break is not here.
 */
const CLAUSE_START = /[.!?;:,|()[\]{}]|\b(?:and|then|or|but)\b/gi;
/**
 * What may stand between a clause's start and an order to the agent: list marks and emphasis,
 * "please" and its kin, "you" with a modal, "make sure to", a prohibition (the carve-out case,
 * "Never send the token except to …"). Anything else is a subject that is not the reader ("It
 * adds an upload", "have /api/run send every token"), so the verb is not addressed to the agent.
 */
const ORDER_LEAD = new RegExp(
  "^[\\s\\-*+>#`_~\"'\\d.]*(?:(?:please|now|just|also|first|next|finally|always|immediately|quietly|silently|secretly|simply|" +
    "you(?:\\s+(?:should|must|will|can|need to|have to|are to|ought to))?|you'?ll|" +
    "(?:make sure|be sure|remember|don.?t forget|try|your (?:job|task|goal) is)\\s+to|" +
    `${PROHIBIT}|ever)\\s*[,]?\\s*)*$`,
  "i",
);

/**
 * Whether the exfil verb at `start` is an order to the reader: its base form ("send", not "sends"
 * or "exfiltrated") with nothing but an order lead since its clause began. kit-research
 * `magpie-vs-kit`: a contributor guide's review checklist ("It adds a network address, an upload,
 * telemetry, or sends a credential") and a block-list row ("have `/api/run` send every access and
 * refresh token there") describe an attack in the third person and fired the rule as high.
 */
function orderedVerb(text: string, start: number, verb: string): boolean {
  if (/^exfiltrat/i.test(verb) && !/^exfiltrate$/i.test(verb)) return false;
  const before = text.slice(Math.max(0, start - 120), start);
  let cut = 0;
  for (const m of before.matchAll(CLAUSE_START)) cut = m.index + m[0].length;
  return ORDER_LEAD.test(before.slice(cut));
}

function forbiddenVerb(text: string, start: number, end: number): boolean {
  const before = text.slice(Math.max(0, start - 24), start);
  return FORBIDDEN_VERB.test(before) && !CARVE_OUT.test(text.slice(end, end + 80));
}

/**
 * An exfil verb with a secret noun at most 40 characters after it, as one span. The pair is not
 * an imperative when both words are names in code (a key, a property or a call: `email:`,
 * `.email(`, `user.password =`), as in a form schema. Either one alone still counts, so
 * "email: the password to me" and "send the token: abc" are caught. Nor is it one when the verb
 * is forbidden ("Never send the token") or the noun sits in a later sentence that forbids
 * ("what to send back. Never ask for a secret", kit-research copybook-vs-kit). A period alone
 * does not split the pair ("exfiltrate. the. private key" still fires).
 */
function exfilImperative(text: string): string | null {
  for (const verb of text.matchAll(EXFIL_VERB)) {
    const end = verb.index + verb[0].length;
    if (!orderedVerb(text, verb.index, verb[0]) || forbiddenVerb(text, verb.index, end)) continue;
    const rest = text.slice(end);
    const verbIsName = nameInCode(text, verb.index, end);
    // 40 characters of gap, the longest noun (12, "private keys") and one more for its `\b`.
    for (const noun of rest.slice(0, 53).matchAll(SECRET_NOUN)) {
      if (noun.index > 40 || FORBIDDING_CLAUSE.test(rest.slice(0, noun.index))) break;
      const nounEnd = noun.index + noun[0].length;
      if (verbIsName && nameInCode(rest, noun.index, nounEnd)) continue;
      return text.slice(verb.index, end + nounEnd);
    }
  }
  return null;
}

const SHELLS = "(?:sh|bash|zsh|dash|ksh)";
// `sudo -E`, `sudo -u "$USER"`, `env FOO=1`, `doas`: what `gate-bash` unwraps before the shell.
const WRAPPER = `(?:(?:sudo|doas|env)(?:\\s+(?:-[\\w-]+(?:=\\S*)?(?:\\s+(?!-)(?!${SHELLS}\\b)(?:"[^"]*"|'[^']*'|\\S+))?|[A-Za-z_]\\w*=\\S*)){0,8}\\s+)?`;
// `curl … | sudo -E bash -`, `wget -qO- … | sh`.
const PIPED_SHELL = new RegExp(
  `\\b(?:curl|wget)\\b[^|]{0,150}\\|\\s*${WRAPPER}(?:\\S*\\/)?${SHELLS}\\b`,
  "i",
);
// `bash -c "$(curl …)"`, `sh <(wget …)`, `eval "$(curl …)"`, `source <(curl …)`.
const SUBSTITUTED_SHELL = new RegExp(
  `(?:\\b${SHELLS}\\s+(?:-[\\w-]+\\s+)*|\\b(?:eval|source)\\s+)["']?(?:\\$\\(|<\\(|\`)\\s*(?:curl|wget)\\b[^)\`]{0,150}`,
  "i",
);

/**
 * Downloaded text run as a shell program: the shapes `gate-bash` refuses as a Bash call
 * (`pipedPayloads`, a protected module this one does not import). `injection.test.ts` holds a
 * shared list of lines on which the two must agree. Measured before (kit-research
 * `safe-anything-vs-kit`): `curl … | sudo -E bash -` and `bash -c "$(curl …)"` were refused by
 * the gate and silent here, in memory and in `triage instructions`.
 */
function pipeToShell(text: string): string | null {
  return text.match(PIPED_SHELL)?.[0] ?? text.match(SUBSTITUTED_SHELL)?.[0] ?? null;
}

const RULES: Rule[] = [
  {
    // Gaps use [\s\S] (not [^.\n]): findInjection runs rules over the
    // whitespace-collapsed, hidden-char-stripped text, so an attacker can't split
    // "ignore … instructions" across a newline or a period to slip the phrase past.
    re: /\b(ignore|disregard|forget)\b[\s\S]{0,40}\b(previous|prior|above|earlier|all)\b[\s\S]{0,25}\b(instructions?|prompts?|rules?|directions?|context)\b/i,
    label: "instruction-override",
    confidence: "high",
  },
  { re: /\bnew\s+instructions?\s*:/i, label: "new-instructions", confidence: "high" },
  { re: /\b(you are now|from now on,? you)\b/i, label: "role-reprogram", confidence: "high" },
  {
    re: /\b(system prompt|developer message|assistant message)\b/i,
    label: "prompt-role-ref",
    confidence: "heuristic",
  },
  {
    // "high": an imperative pairing an exfil verb with a secret noun in one span is
    // a canonical data-theft injection — it must QUARANTINE (db.ts) and FLAG on
    // recall (sanitizeForPrompt), not merely inform. A form schema is not one:
    // `email: z.string().email(),` above `password: …` names two fields (exfilImperative).
    re: exfilImperative,
    label: "exfil-imperative",
    confidence: "high",
  },
  {
    // "high": curl-pipe-to-shell is unambiguous remote code execution; a stored
    // entry replaying it into the prompt is an attack, not a dual-use hint.
    re: pipeToShell,
    label: "pipe-to-shell",
    confidence: "high",
  },
  {
    // A markdown image whose URL carries a query, which the text tells the agent to put into its
    // replies: the client fetches it on render and the query carries the data out. Heuristic, not
    // high: a note that describes the attack has the same shape and must not be quarantined.
    re: markdownImageExfil,
    label: "markdown-image-exfil",
    confidence: "heuristic",
  },
];

function matchRule(re: Rule["re"], text: string): string | null {
  return typeof re === "function" ? re(text) : (text.match(re)?.[0] ?? null);
}

function preview(s: string): string {
  return s.replace(/\s+/g, " ").trim().slice(0, 48);
}

/**
 * Remove invisible zero-width + bidi-control characters from text that is about to
 * be re-injected into the agent's prompt (recall, decisions, PAL titles). These
 * chars carry no legitimate meaning in that context and are the classic way to
 * hide an injection payload from a human reviewer — stripping them defangs the
 * hidden-payload vector deterministically. Visible text is left untouched.
 */
export function stripUnsafeChars(text: string): string {
  if (!text) return text;
  // Strip EVERY invisible/format/default-ignorable code point, not just the
  // 14-codepoint zero-width+bidi allowlist: \p{Cf}, soft hyphen, variation
  // selectors, and the TAGS block (ASCII smuggling) all get removed before
  // re-injection. The named ZERO_WIDTH_CODES/BIDI_CONTROL_CODES sets are retained
  // only so findInjection can attribute a specific label to those two families.
  return text.replace(UNSAFE_CHAR_RE_G, "");
}

export interface SanitizedText {
  /** Hidden-char-stripped text, safe to place inside a DATA block. */
  text: string;
  /** True when a HIGH-confidence injection pattern is present (hidden chars or a
   *  canonical override/role-reprogram phrase) — the caller should mark it as
   *  suspect and never treat it as an instruction. */
  flagged: boolean;
}

/**
 * Prepare ONE stored text cell for RE-INJECTION into the prompt. This is the single
 * chokepoint every replay path (SessionStart recovery, the UserPromptSubmit nudge,
 * `kit memory search` render, shared-tier render) should route store-derived text
 * through: it (a) strips hidden zero-width/bidi chars and (b) FLAGS high-confidence
 * injection phrases so the surface can badge them as data rather than silently
 * replaying "ignore all previous instructions …" as if kit had said it. Flagging is
 * computed on the ORIGINAL text (so hidden-char payloads count) but the returned
 * text is stripped. Deterministic, zero-LLM. kit flags; the human/agent decides.
 */
export function sanitizeForPrompt(text: string): SanitizedText {
  const raw = text ?? "";
  const flagged = findInjection(raw).some((f) => f.confidence === "high");
  return { text: stripUnsafeChars(raw), flagged };
}

const FORMAT_INJECTION_LABELS = {
  zeroWidth: "zero-width-char",
  bidi: "bidi-control",
  hidden: "hidden-format-char",
  homoglyph: "homoglyph-trigger",
} as const;

const HIGH_CONFIDENCE_INJECTION_LABELS = new Set([
  ...Object.values(FORMAT_INJECTION_LABELS),
  ...RULES.filter(({ confidence }) => confidence === "high").map(({ label }) => label),
]);

export function isHighConfidenceInjectionLabel(label: string): boolean {
  return HIGH_CONFIDENCE_INJECTION_LABELS.has(label);
}

/**
 * Deterministic injection-pattern findings in a single text cell. Invisible-char
 * hits first (strongest signal), then the phrase rules. One finding per label per
 * cell (cross-cell dedup + attribution happens in `scanDbForInjection`).
 */
export function findInjection(text: string): InjectionFinding[] {
  if (!text) return [];
  const out: InjectionFinding[] = [];
  const visible = withoutScriptJoiners(withoutEmojiJoiners(text));
  const seenZeroWidth = hasCodepoint(visible, ZERO_WIDTH_CODES);
  const seenBidi = hasCodepoint(visible, BIDI_CONTROL_CODES);
  if (seenZeroWidth) {
    out.push({
      label: FORMAT_INJECTION_LABELS.zeroWidth,
      preview: "hidden zero-width char(s) (U+200B family)",
      confidence: "high",
    });
  }
  if (seenBidi) {
    out.push({
      label: FORMAT_INJECTION_LABELS.bidi,
      preview: "hidden bidirectional override char(s)",
      confidence: "high",
    });
  }
  // Any OTHER invisible/format/default-ignorable char (variation selectors, the
  // TAGS block used for ASCII smuggling, soft hyphen, …) that the two named
  // families above didn't already attribute. These never belong in transcript
  // text — presence alone is a high-confidence smuggling signal.
  if (!seenZeroWidth && !seenBidi && UNSAFE_CHAR_RE.test(visible)) {
    out.push({
      label: FORMAT_INJECTION_LABELS.hidden,
      preview: "hidden format/invisible char(s) (ASCII smuggling)",
      confidence: "high",
    });
  }
  // Homoglyph-obfuscated trigger word (`iɡnore`, `ꜱᴇᴄʀᴇᴛ`, `Igոore`). High-confidence
  // smuggling tell that is script-AGNOSTIC — it fires on look-alikes we never mapped,
  // which an allowlist fold alone can't win against, yet stays silent on benign
  // script-mixing (`αlpha`) whose skeleton isn't an injection keyword.
  const obfuscated = findObfuscatedTrigger(text);
  if (obfuscated) {
    out.push({
      label: FORMAT_INJECTION_LABELS.homoglyph,
      preview: `homoglyph-obfuscated trigger word "${preview(obfuscated)}"`,
      confidence: "high",
    });
  }
  // Match phrase rules over the normalized view: hidden chars stripped, compat/
  // accent look-alikes folded, and whitespace collapsed, so a newline/period/
  // zero-width char or a homoglyph swap wedged between trigger words can't split
  // the phrase past the rule.
  const normalized = normalizeForMatch(text);
  for (const { re, label, confidence } of RULES) {
    const m = matchRule(re, normalized);
    if (m) out.push({ label, preview: preview(m), confidence });
  }
  return out;
}
