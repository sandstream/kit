### Security

- **`gate-bash` refuses installing a remote-access or remote-management agent.** `winget`, `choco`,
  `scoop`, `brew`, `apt`, `dnf`, `snap` and `flatpak` installs of a listed product, and `msiexec` of
  its MSI, passed with exit 0. Such an agent gives someone remote control of the machine, so a
  person decides. The list (AnyDesk, TeamViewer, ScreenConnect, RustDesk, Splashtop, ManageEngine
  Endpoint Central, Atera, NinjaOne, Kaseya, Action1, MeshCentral, TacticalRMM, SimpleHelp, Chrome
  Remote Desktop) is data in `src/install-gate-remote-access.ts`, each name sourced from the
  vendor's installer names (kit-research O7).
