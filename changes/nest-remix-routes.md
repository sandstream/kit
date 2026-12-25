### Added

- **`kit security routes` reads NestJS, Remix and React Router routes.** NestJS from `@Controller` and `@Get`,
  with the guards named in `@UseGuards` and `@Roles`; Remix and React Router from `app/routes.ts` or the file
  names. `kit check` and `kit monkey-test` use the same list, so the warning about missing access-control
  tests now reaches these apps (`src/route-inventory-nest.ts`, `src/route-inventory-remix.ts`).
