### Security

- **`kit gate-bash` reads a here-document as a script when a wrapped or remote shell runs it.** The
  body of `bash <<EOF` was read, and the same body behind `sudo bash`, `env`, `timeout`, `su`, `ssh`,
  `docker exec`, `podman exec` or `kubectl exec`, or with the redirect before the command, passed as
  data. It is now read in each of these, as are a here-string and text that `echo` pipes there. A
  body for `cat`, `psql`, `git commit -F -` and other commands that run no shell stays data.
  `curl … | tee >(bash)` is refused as a download that a shell runs.
