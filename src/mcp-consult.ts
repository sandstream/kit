/**
 * The `kit_consult` MCP tool (ADR-0014 step 3): the same read-only answer as `kit consult`, from the
 * same core (`gatherConsultation`), so the CLI and the tool cannot disagree. It reads the area list,
 * the ADRs, the source tree and the ledger. It writes nothing and calls no model.
 */
import { z } from "zod";
import type { StdioMcpServer } from "./mcp-stdio.js";
import { gatherConsultation } from "./commands/consult.js";
import { framedConsultation, framedError } from "./areas-consult.js";

export function register_kit_consult(server: StdioMcpServer): void {
  server.registerTool(
    "kit_consult",
    {
      description:
        "Read-only, zero-LLM: which area of the repository owns a file (contracts/areas.json, ADR-0014), who owns that area, its source files, the ADRs that bind it and the open ledger items that name its files. Give `path` or `area`.",
      inputSchema: {
        path: z.string().optional().describe("A file path, repo-relative or absolute"),
        area: z.string().optional().describe("An area key from contracts/areas.json"),
        cwd: z.string().optional().describe("Repository root (defaults to process.cwd())"),
      },
    },
    async ({ path, area, cwd }) => {
      try {
        const query = path !== undefined ? { path } : area !== undefined ? { area } : {};
        const answer = gatherConsultation(cwd ?? process.cwd(), query);
        const isError = "error" in answer;
        const framed = isError ? framedError(answer.error) : framedConsultation(answer);
        return {
          content: [{ type: "text" as const, text: JSON.stringify(framed, null, 2) }],
          ...(isError ? { isError: true } : {}),
        };
      } catch (err) {
        return {
          content: [{ type: "text" as const, text: `Error: ${(err as Error).message}` }],
          isError: true,
        };
      }
    },
  );
}
