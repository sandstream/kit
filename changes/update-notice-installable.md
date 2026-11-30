### Fixed

- The update notice (the banner after a command, the line in every prompt, the statusline and `kit check`) now names only a version that `kit upgrade --self` will install: the newest stable version that has passed the cooling period (14 days, or `KIT_MIN_RELEASE_AGE_DAYS`; none with `KIT_COOLING_ENFORCE=0`). Before, it named the newest published version, so on the day 7.7.0 came out every prompt asked for an upgrade that triage then refused. The daily check reads the package's publish times from npm (about 0.4 MB once a day) instead of the `latest` tag alone.
