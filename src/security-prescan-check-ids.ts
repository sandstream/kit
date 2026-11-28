export const PRESCAN_BUILTIN_CHECK_IDS = [
  "gitignore-holes",
  "tracked-secret-files",
  "workflow-drift",
  "audit-gap",
] as const;

export type PrescanBuiltinCheckId = (typeof PRESCAN_BUILTIN_CHECK_IDS)[number];

export function isPrescanBuiltinCheckId(value: unknown): value is PrescanBuiltinCheckId {
  return PRESCAN_BUILTIN_CHECK_IDS.some((id) => value === id);
}

export function builtinCheckForCategory(category: string): PrescanBuiltinCheckId | undefined {
  if (category === "gitignore-missing") return "gitignore-holes";
  return isPrescanBuiltinCheckId(category) ? category : undefined;
}
