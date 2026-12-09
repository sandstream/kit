### Fixed

- **The cost monitor no longer says OpenAI and Anthropic have no usage API.** Both providers
  publish an organization usage and cost API: Anthropic's `/v1/organizations/usage_report/messages`
  and `/v1/organizations/cost_report`, and OpenAI's `/v1/organization/usage/*` and
  `/v1/organization/costs`. Each needs an organization admin key, not the project API key that
  kit reads from the env. The comment and the `no-api` detail in `src/cost-monitor.ts` now say
  so, and that kit does not call these APIs today.
