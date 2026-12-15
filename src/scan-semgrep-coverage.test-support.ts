export const native = {
  results: [
    {
      check_id: "fixture-rule",
      path: "source.py",
      start: { line: 2 },
      extra: { severity: "ERROR", lines: "should not appear in a fallback" },
    },
  ],
  errors: [],
  paths: { scanned: ["source.py"] },
};

export function sarif(line: number, score: string) {
  return JSON.stringify({
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "Semgrep OSS" } },
        results: [
          {
            ruleId: "fixture-rule",
            level: "error",
            properties: { "security-severity": score },
            message: { text: "Fixture finding" },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "source.py" },
                  region: { startLine: line },
                },
              },
            ],
          },
        ],
      },
    ],
  });
}
