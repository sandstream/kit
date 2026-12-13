### Added

- `kit check` reports Go reachability with `govulncheck` when it is installed. In a repository with a
  `go.mod` at its root, kit runs `govulncheck -format json -scan symbol ./...` and adds the row
  `govulncheck (Go reachability)`: an advisory your code calls is a high warning (marked when its CVE is
  in the cached CISA KEV catalog), and advisories in modules you only import or require are counted as
  not reachable from your code. kit never installs or downloads govulncheck; without it, the row says
  `not checked: govulncheck not installed` and does not gate, since osv-scanner reports the Go advisories
  by module. The `go` command it starts may not fetch a toolchain (`GOTOOLCHAIN=local`), nor modules
  under `KIT_NO_DOWNLOAD=1` (`GOPROXY=off`); in an air gap the check does not run.
