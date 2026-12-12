### Security

- **Keep a key exposure review open after a dependency patch.** `kit secrets rollout` tracks
  declared consumers on servers, in cloud services and in CI. A clean scan leaves the review open.
  A signed report can account for each destination and the old credential at the issuer.
  Use `kit run --inject --consumer` to refresh a service from its declared keys at startup.
  A partial cloud update now returns a failure. Kit rejects unknown destinations before a write.
