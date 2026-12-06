### Fixed

- The Docker workflow pushes and signs the image again. Since the signing job was split out, the build job handed the image tags to `publish` as a job output, and GitHub dropped that output because the tags name the Docker Hub account, which equals the `DOCKER_USERNAME` secret. Every push to `main` failed with "No Docker image tags to push". The tags now travel in the scanned-image artifact.
