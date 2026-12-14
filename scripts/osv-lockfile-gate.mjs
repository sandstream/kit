#!/usr/bin/env node
// Nightly OSV gate for kit's own lockfiles (package-lock.json and packages/*/package-lock.json):
// fails on a HIGH or CRITICAL advisory or any MAL- record, honouring audit-exceptions.json.
// The rules live in src/osv-lockfile-gate.ts (build first). Exit 0 = every package checked, clean.
let gate;
try {
  gate = await import("../dist/osv-lockfile-gate.js");
} catch {
  console.error("OSV gate not run: dist/osv-lockfile-gate.js is missing (run npm run build)");
  process.exit(1);
}
const { code, lines } = await gate.runOsvLockfileGate(process.cwd(), gate.defaultGateDeps());
for (const line of lines) (code === 0 ? console.log : console.error)(line);
process.exit(code);
