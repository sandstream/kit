### Changed

- **`gate-bash` refuses preview deploys of Vercel, Netlify and Cloudflare Pages, and no longer
  calls a preview "production".** `vercel` and `vercel deploy` without `--prod`, `netlify deploy`
  without `--prod`, and `wrangler pages deploy --branch <name>` for a branch other than `main`,
  `master` or `production` are refused as "deploy (preview)" and sent to the person: a preview
  publishes the build at a URL outside the machine (ADR-0012, owner's decision of 2026-12-13).
  `wrangler pages deploy --branch preview` was refused as a "production deploy" before, while the
  Vercel and Netlify previews passed. Found in kit-research `100x-engineer-skill-vs-kit`.
