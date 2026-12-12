import { inlineToml } from "./config.js";
import {
  investigationServer,
  startInvestigationTools,
  toolRegistry,
  type Tool,
} from "./exploitability/investigation-session.js";

export type LeadRun = (
  prompt: string,
  overrides: string[],
  signal: AbortSignal,
) => Promise<unknown>;

export async function startLeadTools(
  team: "standard" | "leads",
  signal: AbortSignal,
  ...tools: Tool[]
) {
  const bridge = await startInvestigationTools(async () =>
    toolRegistry(tools, signal),
  );
  const server = {
    url: bridge.url,
    required: true,
    default_tools_approval_mode: "approve",
  };
  // Standard keeps its workbench. Inventory and review only see their own tools.
  const overrides =
    team === "standard"
      ? [`mcp_servers.scan_progress=${inlineToml(server)}`]
      : [
          `mcp_servers=${inlineToml({ [investigationServer]: server })}`,
          'web_search="disabled"',
          "features.apps=false",
          "features.plugins=false",
        ];
  return { overrides, close: () => bridge.close() };
}
