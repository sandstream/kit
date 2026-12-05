### Changed

- **`kit skill test` prints the invocation posture a skill gets by default.** A skill that
  declared neither `disable-model-invocation` nor `user-invokable` printed no posture at all,
  though the spec defaults for both absent fields are the permissive ones: the model may invoke
  it on its own. The scope line now ends with `[model-invocable (default), user-invokable
  (default)]`, and when only one field is declared the other is marked `(default)` too. The
  phrase is the one `kit agent-audit`'s skill posture row prints; both now call one function, so
  they cannot drift. Advisory: the verdict does not change. Owner decision 2026-11-17, found by
  kit-research `openclaw-test-audit-skill-vs-kit`.
