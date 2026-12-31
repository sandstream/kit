### Security

- **The gate that keeps an agent off the default branch now also sees five other `gh api` forms.** It
  refused a commit or a branch update sent to `main` through the API, but not when `ref` was given twice
  (`gh` sends the last one), when the text `?branch=topic` stood in the commit message, when `branch` was
  empty, when a second `createCommitOnBranch` in the same request named `main`, or when the branch came
  from a GraphQL variable. A topic branch in each form still passes. The first four were found by kit's own
  model reviewer while it was being measured. Branch protection on GitHub was never affected.
