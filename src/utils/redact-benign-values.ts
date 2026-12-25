/** Values the secret patterns of `redactSecrets` match that are no secret: detection skips them. */

/** A PascalCase type name, unquoted, under a lower-case key: `key: DocumentRegistryBucketKey`. */
export function isTypeNameKeyedValue(keyAndSeparator: string, value: string): boolean {
  if (!/[a-z]/.test(keyAndSeparator)) return false;
  return /^[A-Z]{0,8}(?:[A-Z][a-z]+){2,}$/.test(value);
}

/**
 * A quoted value that is no secret by its key or shape (kit-research
 * `claude-playbook-newsletter-vs-kit`): a public key (`"public_key": "MCow…"`), or a path of
 * lower-case words with a file extension, absolute (`ENCRYPTION_KEY="/etc/backup/backup.key"`) or
 * under a bare `key` (Terraform's `key = "infrastructure/terraform.tfstate"`). A digit or a capital
 * in the path still counts.
 */
export function isPublicKeyOrPath(keyAndSeparator: string, value: string): boolean {
  const key = /([A-Za-z][\w-]*)["']?\s*[:=]\s*$/.exec(keyAndSeparator)?.[1] ?? "";
  if (/(?:^|[_-])public[_-]?key$/i.test(key)) return true;
  if (key !== "key" && !/^~?\//.test(value)) return false;
  return /^(?:~?\/)?(?:[a-z]+(?:[-_][a-z]+)*\/)+[a-z]+(?:[-_][a-z]+)*\.[a-z]{2,8}$/.test(value);
}

export const PLACEHOLDER =
  /^(?:\$\{[^{}]*\}|\{\{[^{}]*\}\}|<[a-z][a-z_ -]*>|(\.{3}|…)[a-z][a-z -]*\1)$/i;

/**
 * A `url-credentials` password that is a placeholder: `${password.plain_text}` (kit's own
 * `src/adapters/planetscale-db.ts`), `{{ db_password }}`, `<password>` or `$DB_PASSWORD`.
 */
export function isPlaceholderUrlPassword(prefix: string, match: string, after: string): boolean {
  const password = match.slice(prefix.length, -1);
  // `mongodb://user:password@host`: the word `password` before a host named by its role.
  if (/^(?:password|passwd|pass|pwd)$/i.test(password))
    return /^(?:host|hostname|server)(?![\w.-])/i.test(after);
  return /^(?:\$\{[^{}]*\}|\{\{[^{}]*\}\}|<[^<>]*>|\$[A-Z_][A-Z0-9_]*)$/.test(password);
}
