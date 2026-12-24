/**
 * The agent sections of `.kit.toml`, split out of `src/config.ts` (whose size is ratcheted) the way
 * `src/config-context-schema.ts` is.
 *
 * - `[agent_config]`: how `kit agent-config` generates the rules files agents read.
 * - `[agent]`: `owner`, the person or team who answers for this repo's agent workflow
 *   (`kit check` row `agent workflow owner`, `src/check-agent-owner.ts`). A blank or non-string
 *   owner is a config error, not an unset one.
 * - `[workflow]`: the hooks the project's own workflow depends on (`kit check` row
 *   `workflow guard hooks`, `src/check-workflow-hooks.ts`).
 */
import { z } from "zod";

export const AgentConfigSchema = z
  .object({
    user_rules: z
      .object({
        enabled: z.boolean().optional(),
        source: z.string().optional(),
        max_lines: z.number().int().positive().optional(),
        max_bytes: z.number().int().positive().optional(),
      })
      .passthrough()
      .optional(),
  })
  .passthrough()
  .optional();

export const AgentSectionSchema = z
  .object({
    owner: z
      .string()
      .refine(
        (v) => v.trim().length > 0,
        "Expected the name of a person or team, not a blank string",
      )
      .optional(),
  })
  .passthrough()
  .optional();

const Name = z.string().refine((v) => v.trim().length > 0, "Expected a name, not a blank string");

/** Strict: a misspelled key here would read as a guard that is watched and is not. */
export const WorkflowSectionSchema = z
  .object({
    name: Name,
    hooks: z.array(Name).min(1, "Expected at least one hook to watch"),
    harnesses: z
      .array(Name)
      .min(1, "Expected at least one harness, or no `harnesses` key")
      .optional(),
  })
  .strict();
export type WorkflowSection = z.infer<typeof WorkflowSectionSchema>;

/** The sections above, as `kitConfigSchema` spreads them. */
export const AGENT_SECTIONS = {
  agent_config: AgentConfigSchema,
  agent: AgentSectionSchema,
  workflow: WorkflowSectionSchema.optional(),
};
