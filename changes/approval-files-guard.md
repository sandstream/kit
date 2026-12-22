### Security

- **An agent can no longer change the file that says who must approve a pull request.** `gate-env`
  and `gate-bash` refuse a write, edit, delete or move of `.claude/approvals.yml` (or `.yaml`),
  anything under `.claude/classifiers/`, in the root or any subdirectory, and `CODEOWNERS` in the
  root, `.github/` or `docs/`. Before, a Write with `claude: approves` and a `sed -i` both passed.
  Every change is refused, a stricter one too: a person decides. The refusal tells the agent to
  describe the change in a pull request comment. Reading, copying out and undoing to `HEAD` or the
  default branch pass, and so do `REVIEW.md`, `.gitattributes` and `.gitmodules`. Found in
  kit-research `software-singularity-vs-kit`.
