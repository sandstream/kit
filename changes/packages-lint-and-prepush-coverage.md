### Changed

- **Extended ESLint, portability, file-identity, and prepush test gates to cover `packages/*/src`.** `npm run lint` now lints workspace packages alongside `src/`, `eslint.config.js` enforces zero-LLM and `kit-portability/*` rules across `packages/*/src/**/*.ts`, `src/file-identity-discipline.test.ts` scans workspace packages, and `scripts/prepush-lib.mjs` maps changed `packages/<pkg>/src/*.ts` files to their compiled workspace tests.
