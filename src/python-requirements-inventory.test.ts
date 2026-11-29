import assert from "node:assert/strict";
import { it } from "node:test";
import {
  normalizedPythonPackageName,
  normalizedPythonVersion,
  parseFlatPythonPins,
} from "./python-requirements-inventory.js";

it("normalizes Python project names and exact versions", () => {
  assert.equal(normalizedPythonPackageName("Example_._PKG"), "example-pkg");
  assert.equal(normalizedPythonPackageName("-example"), undefined);
  assert.equal(normalizedPythonPackageName(123), undefined);
  assert.equal(
    normalizedPythonVersion("v00!01.002-C_03-r04.Dev+ABC-005"),
    "1.2rc3.post4.dev0+abc.5",
  );
  assert.equal(normalizedPythonVersion("01!01.000"), "1!1.0");
  assert.equal(normalizedPythonVersion("1.0.0"), "1.0.0");
  assert.equal(normalizedPythonVersion("1.0.*"), undefined);
  assert.equal(normalizedPythonVersion("1".repeat(1025)), undefined);
});

it("keeps the first line for equivalent pins and preserves input order", () => {
  const text = "# coding: utf-8\r\nExample_Pkg==v01.2  # pinned\r\nexample.pkg==1.2\rOther==2\n";
  assert.deepEqual(
    parseFlatPythonPins(text),
    new Map([
      ["example-pkg", { version: "1.2", line: 2 }],
      ["other", { version: "2", line: 4 }],
    ]),
  );
  assert.deepEqual(parseFlatPythonPins("# No pins\n\t\n"), new Map());
  assert.equal(
    parseFlatPythonPins("Example_Pkg==1.0\nexample.pkg==1.0.0"),
    "requirements.txt line 2: conflicting exact pins",
  );
});

it("returns the first unsupported input with its original line", () => {
  const reason =
    "only flat name==version pins are supported, without options, URLs, extras or markers";
  const unsupported = [
    "-r other.txt",
    "sample>=1",
    "sample===1",
    "sample==1.*",
    "sample[extra]==1",
    'sample==1; python_version < "3.12"',
    "sample @ https://example.invalid/sample.whl",
  ];
  for (const line of unsupported) {
    assert.equal(
      parseFlatPythonPins(`sample==1\n${line}\nother==2`),
      `requirements.txt line 2: ${reason}`,
    );
  }
});

it("rejects unsupported encodings, continuations and control characters in comments", () => {
  assert.equal(
    parseFlatPythonPins("# comment\n# coding: latin-1\nsample==1"),
    "requirements.txt line 2: unsupported text encoding",
  );
  assert.equal(
    parseFlatPythonPins(["sample==1", "# comment \\", "other==2"].join("\n")),
    "requirements.txt line 2: line continuations are unsupported",
  );
  assert.equal(
    parseFlatPythonPins("# hidden\u2028line\nsample==1"),
    "requirements.txt contains unsupported control characters",
  );
});
