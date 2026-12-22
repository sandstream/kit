### Security

- `gate-bash` refuses a mobile store submission and a production over-the-air update, as it already
  refused `npm publish` and `vercel --prod`: `eas submit`, `eas build --auto-submit`, `eas update` to
  a production branch or channel (or to one the command does not name), `fastlane deliver`, `pilot upload`
  and `supply` with their action names, `altool --upload-app` and `iTMSTransporter -m upload`, also
  through `npx`, `yarn`, `bundle exec` and `xcrun`. Builds, updates to a named preview branch and
  validate-only runs pass. A lane a `Fastfile` defines is not read. Each passed with exit 0 before
  (ADR-0012 class 4; kit-research `efh-masters-anchor-vs-kit`).
