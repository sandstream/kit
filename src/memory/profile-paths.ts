import { homedir } from "node:os";
import { join } from "node:path";

function nativeProfileDir(selected: string | undefined, defaultName: string): string {
  return selected?.trim() ? selected : join(homedir(), defaultName);
}

export function claudeProfileDir(): string {
  return nativeProfileDir(process.env.CLAUDE_CONFIG_DIR, ".claude");
}

export function codexProfileDir(): string {
  return process.env.KIT_CODEX_DIR ?? nativeProfileDir(process.env.CODEX_HOME, ".codex");
}
