### Added

- **`kit security routes` reads NestJS, Remix and React Router routes.** NestJS from `@Controller` and `@Get`,
  with the guards named in `@UseGuards` and `@Roles`; Remix and React Router from `app/routes.ts` or the file
  names. `kit check` and `kit monkey-test` use the same list, so the warning about missing access-control
  tests now reaches these apps (`src/route-inventory-nest.ts`, `src/route-inventory-remix.ts`).

### Security

- **`kit gate-bash` refuses a push to the default branch sent through the GitHub API.** `git push origin main`
  was refused, while `gh api -X PATCH …/git/refs/heads/main`, a file written through `contents/` on the
  default branch and the GraphQL commit mutations passed. The same requests on a topic branch still pass
  (`src/gh-token-actions-push.ts`). Not seen: curl, and a default branch not named `main` or `master`.
