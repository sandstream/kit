### Fixed

- `kit gate-bash` treats a downloaded package file installed by a package manager (`curl -O …/x.tgz && npm install -g ./x.tgz`, `pip install ./x.whl`, `gem install ./x.gem`, `pnpm add`, `uv pip install`) as a fetch-to-execution chain, which needs a `kit triage release` receipt. It used to pass all three harness payloads, while `npm install -g https://…/x.tgz` was refused (kit-research `100x-engineer-skill-vs-kit`).
