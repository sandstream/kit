### Added

- **`kit triage review` counts kit's own false passes.** It reads every PASS in
  `.kit-triage.jsonl` and checks each against today's evidence, through the same hosts and
  helpers triage already uses. Mirrors and air-gap are respected, and no host is added.
  - **npm rows:** the package unpublished, the version removed or deprecated, or an OSV `MAL-`
    record for that exact version.
  - **pip rows:** the release removed or yanked, or an OSV `MAL-` record.
  - **GitHub release rows:** the release deleted or the asset removed.
  - **Classes.** Each row is one of:
    - `false-pass`: dated evidence came after the PASS;
    - `withdrawn-date-unknown`: a deprecation, yank or removal whose source gives no date, so kit
      cannot place it before or after the PASS. For npm, a registry document last modified at or
      before the PASS makes the row `missed-known` instead;
    - `missed-known`: the evidence was dated before the PASS, which is a triage bug. The row names
      the kit version that wrote the receipt, or says "kit version unknown" for an older receipt;
    - `clean`;
    - `unverifiable`, with the reason. This covers skill, repo, docker and brew receipts, a row
      with no exact version, air-gap, a failed fetch, and a damaged ledger line, which is reported
      and never dropped. A fetch error is never counted as clean.
  - **Rate.** A false-pass rate is printed only when at least 30 rows are verifiable
    (`FALSE_PASS_RATE_MIN_ROWS`). `withdrawn-date-unknown` rows are left out of the rate: out of
    the false-pass count, and out of the verifiable rows that count toward the floor.
  - **Exit status.** `--enforce` fails on any `false-pass`, `missed-known` or
    `withdrawn-date-unknown` row.
  - **New receipt fields.** New receipts also record `version` (the exact version triage
    inspected) and `kitVersion`.

  Found by the kit-research note `anchor-closed-learning-loop-vs-kit`.
