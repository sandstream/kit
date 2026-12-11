### Fixed

- **The tools row no longer says "not installed" for a tool on PATH that mise does not manage.**
  kit read a tool's version from mise first and from `which`/`where` second, so on GitHub's Windows
  runner (no mise) a fixture with `[tools] node = "latest"` read `✗ Tools node not installed` inside
  a test running on node. kit now walks PATH itself when the resolver finds nothing, skips any
  binary inside the project, reads the version with `execFile` and no shell (a Windows npm `.cmd`
  shim is read and its JS entry run under kit's own node), and warns "<tool> <version> found on
  PATH, not managed by mise; the pin is not enforced". A version that misses the pin fails as a
  mise mismatch does, and "not installed" is left for a tool in neither mise nor PATH.
