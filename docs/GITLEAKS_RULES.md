# gitleaks' rules as pinned data

Without TruffleHog, `kit check`'s `secrets scan` row falls back to the working tree: Git grep for
keyed assignments, kit's own secret patterns for provider-shaped keys, and gitleaks' rules for the
vendors kit has no pattern for. This page is about the third part. The owner approved it from the
kit-research note `gitleaks-rules-as-pinned-data-vs-kit`, which holds the measurements.

## What ships

- `src/gitleaks-rules.json`: gitleaks' `config/gitleaks.toml` at one release tag, as JSON. Its
  header names the repository, tag, version, the file read as git's `<commit>:config/gitleaks.toml`, the TOML's SHA-256, gitleaks' `minVersion`
  and the Node version that generated it. It carries gitleaks' MIT license text and copyright
  notice (`license`), lists every rule it leaves out with the reason (`dropped`), every global
  allowlist entry it leaves out (`globalAllowlistDropped`), and the rules that ship with a known
  difference (`featureLimited`).
- `src/gitleaks-rules.ts`: the interpreter, and `src/gitleaks-regex.ts`, the Go RE2 to JavaScript
  rewrite the generator uses.
- `scripts/gitleaks-rules.mjs`: the generator.

gitleaks is never installed, built or run. The generator shallow-clones its repository at the tag
and reads two files as data; kit's runtime reads only the JSON.

## How kit uses the rules

- Only in the `secrets scan` fallback, on tracked text files outside test and fixture paths, up to
  256 KiB each. A larger file is listed in the row's gap.
- A match warns and names the file and the gitleaks rule id. It never fails the row: the shape is
  unverified and comes from another project's data. kit's own provider patterns still fail it.
- Rules for vendors kit already covers (`SHARED_WITH_KIT` in `src/gitleaks-rules.ts`: Stripe,
  GitHub, AWS, private keys, Google API keys, Slack, JWT, OpenAI, Anthropic, SendGrid, npm) are not
  run, so kit's checksum, documented-example and public-key rules decide for them.
- Redaction, `kit security scan-staged` and every other secret check use kit's own patterns only.

The interpreter follows gitleaks' `detect/detect.go`: keywords as a case-insensitive prefilter,
`path` filters, the secret group (or first non-empty group), the entropy threshold, the global and
per-rule allowlists (`paths`, `regexes` with `regexTarget` `match` or `line`, `stopwords`,
`condition = "AND"`), and `gitleaks:allow` on the line. It does not decode base64, hex or
percent-encoded text, and has no commit allowlists, because it reads the working tree.

## Which rules ship

A rule ships only if each of its regexes means the same thing on Node 22, kit's engine floor. The
generator rewrites what is mechanical (a leading `(?i)`, `(?P<name>`, `\z`, Go's ASCII `\s`, `.`
matching `\r`, POSIX classes) and refuses the rest. At v8.30.1, 183 of 222 rules ship:

- 37 use a mid-pattern `(?i)` or a scoped `(?i:…)`, `(?-i:…)` or `(?s:…)` group, which Node 22's
  RegExp does not have (Node 24 does). `generic-api-key` and `sendgrid-api-token` are among them.
- `curl-auth-user` backtracks on hostile input: four times the input took over ten times as long.
- `pkcs12-file` matches file names only.

A rule using a key the interpreter does not know is dropped the same way. One global allowlist
regex (`^/Users/(?i)…`) is left out for the same Node 22 reason.

## ReDoS guard

V8 backtracks where RE2 is linear. The generator times each rule on hostile inputs of 16 KiB and
64 KiB, built from its keywords, and drops a rule whose time grows faster than its input or that
takes over 500 ms. `src/gitleaks-rules.test.ts` repeats the check on every shipped rule at 8 KiB and
32 KiB with a 500 ms limit, which is about 4 s at the 256 KiB cap. This is a probe, not a proof.

## Moving the pin

The pin is the `scanner/gitleaks-rules` row in `contracts/upstream-watch.json`, a `github-release`
row like the other scanners. The weekly upstream watch, which bumps most scanner pins itself, leaves
this one to a person (the rule data must be regenerated and pass the corpus) and names it in its
output when a newer cooled release exists. To move it:

1. Take the version from the upstream watch report (`node scripts/upstream-watch.mjs`, the row's
   newest version outside the 14-day cooling period), and set the row's `pinned` to it.
2. `npm run build && node scripts/gitleaks-rules.mjs` on Node 22. It refuses another Node major,
   and a LICENSE that is no longer MIT.
3. `node scripts/upstream-watch.mjs --record-pins` to record the release's publish time.
4. Push on the branch `upstream/gitleaks-rules-<version>`.

CI then holds three things:

- `src/scanner-pin-cooling.test.ts` fails when the data file's header disagrees with the row, or
  the pinned release is inside its cooling period.
- `src/gitleaks-rules-corpus.test.ts` runs kit's secret corpus
  (`src/utils/redactSecrets-corpus.test-support.ts`) through the rules. A rule for a vendor kit
  covers must report the label's positives and none of its near-misses, except for the
  disagreements it lists exactly with the reason. A rule the fallback runs must report no example
  from the corpus at all. A new disagreement, or one that no longer happens, fails the move.
- `src/gitleaks-rules.test.ts` checks the header, the license text and the ReDoS guard. It also
  checks that neither kit's own patterns nor the shipped gitleaks rules read anything in the data
  file as a credential. Two of gitleaks' regexes would: `gcp-api-key`'s allowlist lists Google's
  sample keys, and `aws-amazon-bedrock-api-key-short-lived` is a literal key prefix. The generator
  puts an identity escape inside each match (`\I` for `I`), which means the same to RegExp without
  the `u` flag, and checks that it does on the matched text. The commit is written as
  `<commit>:config/gitleaks.toml` because a bare 40-hex id reads as a Sourcegraph token to gitleaks.

## Known gaps at v8.30.1

- gitleaks' `github-app-token` misses GitHub's stateless `ghs_<app id>_<JWT>` installation token.
  It is unchanged on gitleaks' `master` as of 2026-10-23. kit's own pattern covers it.
- kit's CI runs `gitleaks/gitleaks-action`, which downloads its own gitleaks binary with its own
  embedded rules. That is a separate pin from this data file.

gitleaks is Copyright (c) 2019 Zachary Rice, under the MIT License. The full notice is in
`src/gitleaks-rules.json`.
