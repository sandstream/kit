/**
 * What stands before the command in a segment when it runs inside a block: `( rm x )`,
 * `{ rm x; }`, `if ok; then rm x; fi`, `f() { rm x; }`, `case a in a) rm x ;; esac`.
 *
 * The guards that ask which command a segment starts with read `(rm` or `then` as its name, so
 * `( sudo rm -rf /etc/claude-code )` passed where the same command without the brackets was refused
 * (kit-research `implicit-invariants-prompt-vs-kit`). Read as text. Pure.
 */
const OPENERS = [
  /^[({]\s*/,
  /^!\s+/,
  /^(?:if|then|elif|else|while|until|do|coproc)\s+/,
  /^(?:function\s+)?[\w-]+\s*\(\s*\)\s*(?=[({])/,
  /^function\s+[\w-]+\s*(?=[({])/,
  /^case\s+\S+\s+in\s+/,
  /^[\w.*?|"'-]+\)\s*/,
];

/** `segment` from its command on; a `)` that closes a bracket opened before it is dropped too. */
export function withoutBlockWords(segment: string): string {
  let text = segment.trim();
  let opened = false;
  for (;;) {
    const opener = OPENERS.map((re) => re.exec(text)?.[0] ?? "").find(Boolean);
    if (!opener) break;
    opened ||= opener.startsWith("(");
    text = text.slice(opener.length);
  }
  return opened ? text.replace(/[\s)]+$/, "") : text;
}
