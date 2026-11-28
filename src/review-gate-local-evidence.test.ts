import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  checkEnforcementEvidence,
  judgeEvidence,
  type EvidenceFacts,
} from "./check-enforcement-evidence.js";
import { commit, git, repo, write } from "./post-pull-audit.test-support.js";
import { observeLocalReviewGate } from "./review-gate-local-evidence.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const WORKFLOW = ".github/workflows/agent-review-gate.yml";
const SCRIPT = "scripts/agent-review-gate.mjs";
const INERT_SCRIPT = 'throw new Error("This fixture script must never run");\n';

// Keep the recognized historical declaration here so later workflow edits can safely be unverified.
const KNOWN_WORKFLOW = [
  "name: Agent review gate",
  "",
  "# Step A of agent review: a deterministic gate, no model. When the pull-request workflows on a",
  "# head commit have all finished, the reviewer GitHub App approves that commit if every check",
  "# passed and no file is in a protected class (.github/kit-protected-paths.json); otherwise it",
  "# comments once with the reason. See scripts/agent-review-gate.mjs.",
  "#",
  "# workflow_run always runs this file from the default branch, never from the pull request, and",
  "# the job checks out the default branch only: the pull request's code never runs here, so it",
  "# cannot change the gate or reach the App key.",
  "on:",
  "  workflow_run:",
  "    workflows:",
  "      - CI",
  "      - Security — Full App Scan",
  "      - Windows (native, probe)",
  "      - Docker Build & Push",
  "      - PR hygiene",
  "      - Triage New Dependencies",
  "    types: [completed]",
  "",
  "permissions: {}",
  "",
  "concurrency:",
  "  # Serialise decisions per commit: the last workflow to finish decides once.",
  "  group: agent-review-gate-${{ github.event.workflow_run.head_sha }}",
  "  cancel-in-progress: false",
  "",
  "jobs:",
  "  gate:",
  "    name: agent review gate",
  "    if: github.event.workflow_run.event == 'pull_request'",
  "    runs-on: ubuntu-latest",
  "    timeout-minutes: 25",
  "    permissions:",
  "      contents: read",
  "      checks: read",
  "      pull-requests: read",
  "    env:",
  "      # Only whether the secret exists; the token itself reaches the decide step alone.",
  "      HAS_MODEL_TOKEN: ${{ secrets.CLAUDE_CODE_OAUTH_TOKEN != '' }}",
  "    steps:",
  "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
  "        with:",
  "          persist-credentials: false",
  "      - uses: actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1 # v7.1.0",
  "        with:",
  '          node-version: "22"',
  "      - name: Are all checks on the commit finished?",
  "        id: ready",
  '        run: node scripts/agent-review-gate.mjs ready "$HEAD_SHA"',
  "        env:",
  "          HEAD_SHA: ${{ github.event.workflow_run.head_sha }}",
  "          GITHUB_TOKEN: ${{ github.token }}",
  "      - name: Build the protected-path classifier from the default branch",
  "        if: steps.ready.outputs.ready == 'true'",
  "        run: npm ci --ignore-scripts && npm run build",
  "      # Step B (optional): with the owner's subscription token set, a model reads the diff and may",
  "      # veto an approval. It can never approve on its own. Pinned and triaged (kit triage npm,",
  "      # 2.1.316: passed); install.cjs only copies the platform binary already installed, no network.",
  "      - name: Install the Claude Code CLI for the model review",
  "        if: steps.ready.outputs.ready == 'true' && env.HAS_MODEL_TOKEN == 'true'",
  "        run: |",
  "          npm install -g --ignore-scripts @anthropic-ai/claude-code@2.1.316",
  '          node "$(npm root -g)/@anthropic-ai/claude-code/install.cjs"',
  "          claude --version",
  "      - name: Approve or explain",
  "        if: steps.ready.outputs.ready == 'true'",
  '        run: node scripts/agent-review-gate.mjs decide "$HEAD_SHA"',
  "        env:",
  "          HEAD_SHA: ${{ github.event.workflow_run.head_sha }}",
  "          GITHUB_TOKEN: ${{ github.token }}",
  "          REVIEWER_APP_ID: ${{ vars.REVIEWER_APP_ID }}",
  "          REVIEWER_APP_PRIVATE_KEY: ${{ secrets.REVIEWER_APP_PRIVATE_KEY }}",
  "          CLAUDE_CODE_OAUTH_TOKEN: ${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}",
  "          REVIEWER_MODEL: ${{ vars.REVIEWER_MODEL }}",
  "",
].join("\n");

test("untracked or staged review files do not establish a local declaration", async (t) => {
  const root = repo(t);
  write(root, WORKFLOW, KNOWN_WORKFLOW);
  write(root, SCRIPT, INERT_SCRIPT);
  git(root, "add", "--", WORKFLOW, SCRIPT);
  assert.deepEqual(await observeLocalReviewGate(root), {
    status: "absent",
    revision: git(root, "rev-parse", "HEAD"),
    declarationPresent: false,
  });
});

test("recognizes the known workflow with its same-commit script despite checkout edits", async (t) => {
  const root = repo(t);
  write(root, WORKFLOW, KNOWN_WORKFLOW.replaceAll("\n", "\r\n"));
  write(root, SCRIPT, INERT_SCRIPT);
  commit(root);
  const revision = git(root, "rev-parse", "HEAD");
  write(root, WORKFLOW, "name: edited checkout\n");
  rmSync(join(root, SCRIPT));
  assert.deepEqual(await observeLocalReviewGate(root), {
    status: "declared",
    revision,
    declarationPresent: true,
  });
});

test("reports changed committed workflow wiring even when checkout holds the known template", async (t) => {
  const root = repo(t);
  write(
    root,
    WORKFLOW,
    KNOWN_WORKFLOW.replace(
      'run: node scripts/agent-review-gate.mjs decide "$HEAD_SHA"',
      "run: true",
    ),
  );
  write(root, SCRIPT, INERT_SCRIPT);
  commit(root);
  write(root, WORKFLOW, KNOWN_WORKFLOW);
  assert.deepEqual(await observeLocalReviewGate(root), {
    status: "unverified",
    revision: git(root, "rev-parse", "HEAD"),
    declarationPresent: true,
    reason: "workflow-unrecognized",
  });
});

test("requires the regular script in the same Git tree as the workflow", async (t) => {
  const root = repo(t);
  write(root, WORKFLOW, KNOWN_WORKFLOW);
  commit(root);
  write(root, SCRIPT, "another-script.mjs");
  const missing = await observeLocalReviewGate(root);
  assert.deepEqual(missing, {
    status: "unverified",
    revision: git(root, "rev-parse", "HEAD"),
    declarationPresent: true,
    reason: "script-missing",
  });

  const link = git(root, "hash-object", "-w", SCRIPT);
  git(root, "update-index", "--add", "--cacheinfo", `120000,${link},${SCRIPT}`);
  git(root, "commit", "-qm", "commit a Git symlink without an OS symlink");
  write(root, SCRIPT, INERT_SCRIPT);
  assert.deepEqual(await observeLocalReviewGate(root), {
    status: "unverified",
    revision: git(root, "rev-parse", "HEAD"),
    declarationPresent: true,
    reason: "script-unavailable",
  });
});

test("refuses committed blobs with unsupported encoding or size", async (t) => {
  const root = repo(t);
  write(root, WORKFLOW, KNOWN_WORKFLOW);
  write(root, SCRIPT, INERT_SCRIPT);
  writeFileSync(join(root, SCRIPT), Buffer.of(0xff));
  commit(root);
  const encoding = await observeLocalReviewGate(root);
  assert.equal(encoding.status, "unverified");
  assert.equal(encoding.reason, "script-unavailable");
  assert.equal(encoding.declarationPresent, true);

  write(root, WORKFLOW, "a".repeat(64 * 1024 + 1));
  commit(root);
  const size = await observeLocalReviewGate(root);
  assert.equal(size.status, "unverified");
  assert.equal(size.reason, "workflow-unavailable");
  assert.equal(size.declarationPresent, true);
});

test("does not report absence when there is no pinned HEAD to inspect", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-review-local-unborn-"));
  t.after(() => rmTemp(root));
  git(root, "init", "-q");
  assert.deepEqual(await observeLocalReviewGate(root), {
    status: "unverified",
    declarationPresent: false,
    reason: "revision-unavailable",
  });
});

const localControls: EvidenceFacts = {
  liveness: { installGate: true, envGate: true, everInstalled: true, problems: [] },
  proof: { total: 6, failed: [], inconclusive: [], notRun: [] },
  bypass: { entries: [], log: "read" },
  now: 0,
  identity: {
    notKit: [],
    otherVersions: [],
    proofBinding: "matched",
    proofWitness: "stable",
  },
  gitDetector: { status: "configured" },
};

const revision = "a".repeat(40);
const reviewDeclared = { status: "declared", declarationPresent: true, revision } as const;
const reviewAbsent = { status: "absent", declarationPresent: false, revision } as const;

test("keeps local controls visible while a declared review gate stays unverified", () => {
  const row = judgeEvidence({ ...localControls, reviewGate: reviewDeclared });
  assert.equal(row.status, "warn");
  assert.equal(row.scanIncomplete, true);
  assert.equal(row.evidenceStatus, "partial");
  assert.equal(row.didNotRun, undefined);
  assert.deepEqual(row.reviewGate, { ...reviewDeclared, enforcement: "unverified" });
  assert.match(row.detail, /6 of 6 negative controls held.*review gate unverified/i);

  const absent = judgeEvidence({ ...localControls, reviewGate: reviewAbsent });
  assert.equal(absent.status, "pass");
  assert.deepEqual(absent.reviewGate, { ...reviewAbsent, enforcement: "unverified" });
  assert.match(absent.detail, /review gate unverified.*no local declaration/i);
});

test("keeps an existing local failure and its evidence with an unverified review gate", () => {
  const facts = {
    ...localControls,
    proof: { total: 6, failed: ["install gate fails a control"], inconclusive: [], notRun: [] },
  };
  const before = judgeEvidence(facts);
  const row = judgeEvidence({ ...facts, reviewGate: reviewDeclared });
  assert.equal(row.status, "fail");
  assert.equal(row.severity, "high");
  assert.equal(row.hasFindings, true);
  assert.deepEqual(row.findingSources, before.findingSources);
  assert.match(row.detail, /install gate fails a control.*review gate unverified/i);
});

test("read-only checks leave the local review declaration unobserved", async (t) => {
  const observe = t.mock.fn(async () => reviewDeclared);
  const row = await checkEnforcementEvidence("/fixture", {
    now: () => 0,
    liveness: () => ({ installGate: false, envGate: false, everInstalled: false, problems: [] }),
    prove: () => assert.fail("Must not run controls"),
    canRun: () => false,
    skipped: async () => ({ entries: [], log: "absent" }),
    reviewGate: observe,
  });
  assert.equal(observe.mock.callCount(), 0);
  assert.deepEqual(row.reviewGate, {
    status: "unverified",
    declarationPresent: false,
    reason: "read-only",
    enforcement: "unverified",
  });
});
