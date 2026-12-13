### Fixed

- **The install gate refuses a fetched `.deb` or `.rpm` installed by the system package manager,
  as it refuses a fetched `.msi`, `.pkg` or binary.** `curl -fsSLO …/app.deb && sudo dpkg -i
  app.deb`, `apt-get install -y /tmp/app.deb`, `rpm -ivh`, `dnf`/`yum`/`zypper install ./app.rpm`
  and `gdebi` passed `gate-bash`, though the manager runs the package's maintainer scripts as root.
  `dnf install https://…/app.rpm` (and `rpm -i`, `zypper install` with a URL) fetches the package
  itself and is refused alone, as `msiexec /i https://…` is. Both need a `kit triage release`
  receipt. A registry name (`apt install ripgrep`) and a local package that was not fetched in the
  command are unchanged.
