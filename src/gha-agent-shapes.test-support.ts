/**
 * The six workflow shapes measured in kit-research `gemini-cli-actions-cve-2026-85259-vs-kit`.
 * Shapes only: event text is referenced through `${{ }}`, never written, and no step does harm.
 */
const SHA = "a".repeat(40);
const ISSUES = ["on:", "  issues:", "    types: [opened]"];

/** 1: issue title and body in `run:` (lines 7 and 9). */
export const S1_RUN = [
  ...ISSUES,
  "jobs:",
  "  triage:",
  "    steps:",
  '      - run: echo "${{ github.event.issue.title }}"',
  "      - run: |",
  '          echo "${{ github.event.issue.body }}"',
].join("\n");

/** 2: run-gemini-cli by tag, issue text in env, run_shell_command allowed, default checkout. */
export const S2_GEMINI_TAG = [
  ...ISSUES,
  "permissions:",
  "  id-token: write",
  "jobs:",
  "  triage:",
  "    steps:",
  "      - uses: actions/checkout@v4",
  "      - uses: google-github-actions/run-gemini-cli@v0",
  "        env:",
  "          ISSUE_TITLE: ${{ github.event.issue.title }}",
  "          ISSUE_BODY: ${{ github.event.issue.body }}",
  "        with:",
  "          gemini_api_key: ${{ secrets.GEMINI_API_KEY }}",
  "          settings: |-",
  "            {",
  '              "tools": { "core": ["run_shell_command(echo)"] }',
  "            }",
  "          prompt: /gemini-triage",
].join("\n");

/** 3: the same action by SHA, issue text in env and in prompt. */
export const S3_GEMINI_SHA = [
  ...ISSUES,
  "jobs:",
  "  triage:",
  "    steps:",
  `      - uses: google-github-actions/run-gemini-cli@${SHA}`,
  "        env:",
  "          ISSUE_TITLE: ${{ github.event.issue.title }}",
  "        with:",
  "          prompt: |",
  "            Label this issue: ${{ github.event.issue.body }}",
].join("\n");

/** 4: the Gemini CLI with --yolo in `run:`, write-all, default checkout. */
export const S4_GEMINI_YOLO = [
  "on: [issues]",
  "permissions: write-all",
  "jobs:",
  "  triage:",
  "    steps:",
  "      - uses: actions/checkout@v4",
  "      - env:",
  "          ISSUE_TITLE: ${{ github.event.issue.title }}",
  "        run: npx @google/gemini-cli --yolo -p 'Triage the issue in $ISSUE_TITLE'",
].join("\n");

/** 5: claude-code-action with issue text in prompt and permissions skipped. */
export const S5_CLAUDE = [
  "on:",
  "  issue_comment:",
  "    types: [created]",
  "jobs:",
  "  answer:",
  "    permissions:",
  "      contents: write",
  "    steps:",
  "      - uses: actions/checkout@v4",
  "      - uses: anthropics/claude-code-action@v1",
  "        with:",
  "          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}",
  '          prompt: "Answer: ${{ github.event.comment.body }}"',
  "          claude_args: --dangerously-skip-permissions --max-turns 5",
].join("\n");

/** 6: codex-action with full access, an unsafe strategy, and codex exec with approvals bypassed. */
export const S6_CODEX = [
  ...ISSUES,
  "jobs:",
  "  fix:",
  "    steps:",
  "      - uses: actions/checkout@v4",
  "      - uses: openai/codex-action@v1",
  "        env:",
  "          ISSUE_TITLE: ${{ github.event.issue.title }}",
  "        with:",
  "          openai-api-key: ${{ secrets.OPENAI_API_KEY }}",
  "          prompt: ${{ github.event.issue.body }}",
  "          sandbox: danger-full-access",
  "          safety-strategy: unsafe",
  "      - run: codex exec --dangerously-bypass-approvals-and-sandbox 'summarise'",
].join("\n");
