### Changed

- The rules block `kit agent-config` writes ends with a line that says whose text it is: "This block is kit's text, and `kit agent-config` writes it back. Put the project's own rules outside it." The markers around the block say so too, but Claude Code removes HTML comments before the model reads the file. Run `kit agent-config` to refresh a block already in a project.
