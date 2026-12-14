/**
 * The deploy checks alone (`install-gate-deploys`). The gate's refusal of the same commands, with
 * carriers and every harness, is tested in `install-gate-irreversible.test.ts` and
 * `install-gate-next-step.test.ts`.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { DEPLOYS, PREVIEW, previewReason } from "./install-gate-deploys.js";

const check = (command: string) => {
  const [head, ...args] = command.split(" ");
  return DEPLOYS.get(head!)?.(args) ?? null;
};

const PRODUCTION = [
  "vercel --prod",
  "vercel deploy --production",
  "vercel redeploy --target production",
  "netlify deploy -p",
  "netlify deploy --prod-if-unlocked",
  "wrangler deploy",
  "wrangler pages deploy dist",
  "wrangler pages deploy dist --branch master",
  "wrangler pages deploy dist --branch=production",
];
const PREVIEWS = [
  "vercel",
  "vercel deploy --yes",
  "vercel redeploy",
  "vercel ./site",
  "vercel --token placeholder deploy",
  "netlify deploy --alias topic",
  "wrangler pages deploy dist --branch topic",
  "wrangler pages publish dist --branch=topic",
];
const NONE = [
  "vercel build",
  "vercel pull --yes",
  "vercel --scope team-a ls",
  "vercel -h",
  "netlify status",
  "netlify deploy --help",
  "wrangler pages deploy dist --branch topic --dry-run",
  "wrangler dev",
];

describe("install-gate-deploys", () => {
  for (const command of PRODUCTION) {
    it(`production: ${command}`, () => assert.equal(check(command)?.kind, "production deploy"));
  }
  for (const command of PREVIEWS) {
    it(`preview: ${command}`, () => assert.equal(check(command)?.kind, PREVIEW));
  }
  for (const command of NONE) {
    it(`no deploy: ${command}`, () => assert.equal(check(command), null));
  }
  it("a preview's reason names the preview and asks for the person, never production", () => {
    const reason = previewReason("netlify deploy");
    assert.match(
      reason,
      /^leaves the machine: deploy \(preview\) \(netlify deploy\)\. Ask the person/,
    );
    assert.doesNotMatch(reason, /production|cannot be undone/);
  });
});
