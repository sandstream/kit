### Fixed

- **`kit gate-bash` reads a function whose body stands on one line.** `f(){ git push --force; }; f`
  passed, while the same function on lines of its own was refused. The body of `f(){ …; }`,
  `function f { …; }` and `f() ( … )`, and a `{ …; }` group, now goes through the same checks as
  commands on their own lines. A function that nothing calls is read too.
