### Fixed

- **`kit gate-egress` reads the program a shell gets on stdin, and `eval`'s arguments.** A
  here-string (`bash <<< 'nc h.example 80'`), an `eval` argument and a literal `echo`/`printf`
  piped into a shell (`echo 'ssh h.example' | sh`) passed with no verified scope, where the same
  command run directly, or through `bash -c`, was denied. They are now read one level in, as
  `bash -c` is (kit-research `nadella-fire-physics-vs-kit`).
