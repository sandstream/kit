import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkNotebookPipPins, findUnpinnedNotebookPipInContent } from "./check-ipynb-pip.js";
import { checkPinnedVersions } from "./check-security.js";

function notebook(cells: { cell_type: string; source: string[] }[]): string {
  return JSON.stringify({ nbformat: 4, nbformat_minor: 5, metadata: {}, cells });
}

describe("findUnpinnedNotebookPipInContent", () => {
  it("flags unpinned !pip and %pip installs in code cells and ignores pinned or markdown cells", () => {
    const content = notebook([
      { cell_type: "markdown", source: ["!pip install ignored-markdown-pkg\n"] },
      {
        cell_type: "code",
        source: [
          "!pip install -q requests==2.32.3 numpy>=1.26 pandas\n",
          "%pip install -r requirements.txt --upgrade scipy\n",
          "!python -m pip install 'torch==2.4.0+cu121' \"scikit-learn~=1.5\"\n",
        ],
      },
    ]);
    const findings = findUnpinnedNotebookPipInContent(content, "notebooks/train.ipynb");
    assert.deepEqual(findings, [
      { file: "notebooks/train.ipynb", cell: 2, spec: "numpy>=1.26" },
      { file: "notebooks/train.ipynb", cell: 2, spec: "pandas" },
      { file: "notebooks/train.ipynb", cell: 2, spec: "scipy" },
      { file: "notebooks/train.ipynb", cell: 2, spec: "scikit-learn~=1.5" },
    ]);
  });

  it("ignores malformed notebook JSON and exact pins", () => {
    assert.deepEqual(findUnpinnedNotebookPipInContent("{bad json", "broken.ipynb"), []);
    const pinned = notebook([
      { cell_type: "code", source: ["%pip install -q httpx==0.27.2 uvicorn[standard]==0.30.6\n"] },
    ]);
    assert.deepEqual(findUnpinnedNotebookPipInContent(pinned, "ok.ipynb"), []);
  });
});

describe("checkNotebookPipPins", () => {
  it("discovers nested notebooks and skips .ipynb_checkpoints", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-ipynb-"));
    try {
      mkdirSync(join(dir, "ml"), { recursive: true });
      mkdirSync(join(dir, ".ipynb_checkpoints"), { recursive: true });
      writeFileSync(
        join(dir, "ml", "exp.ipynb"),
        notebook([{ cell_type: "code", source: ["!pip install transformers\n"] }]),
      );
      writeFileSync(
        join(dir, ".ipynb_checkpoints", "exp-checkpoint.ipynb"),
        notebook([{ cell_type: "code", source: ["!pip install should-be-skipped\n"] }]),
      );
      const res = await checkNotebookPipPins(dir);
      assert.equal(res.checked, "ml/exp.ipynb");
      assert.deepEqual(res.unpinned, [{ file: "ml/exp.ipynb", cell: 1, spec: "transformers" }]);

      const security = await checkPinnedVersions(dir);
      assert.equal(security.status, "warn");
      assert.match(security.detail, /1 unpinned/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
