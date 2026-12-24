### Fixed

- `kit triage pip` finds the version a project uses from `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock` or an exact `==` in a `requirements*` file. Before, it looked only at the packages of the `python3` it runs, so in a project with its own environment the first release that fixes a vulnerability waited out the 14-day cooling period. The pin only helps a security fix through: a fresh release that the project already names is still held back, and a version the registry never published counts for nothing.
