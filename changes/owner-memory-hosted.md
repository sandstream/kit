### Changed

- The memory owner workflow (`owner-memory.yml`) runs on a GitHub-hosted runner instead of a self-hosted one. kit is public: once any self-hosted runner is registered to it, a pull request from a fork can add its own workflow that runs on that machine. The Claude CLI is pinned to 2.1.339 and installed with scripts off; its one postinstall step runs by name.
