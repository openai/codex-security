import { inlineToml } from "./config.js";
import {
  investigationServer,
  startInvestigationTools,
  toolRegistry,
  type Tool,
} from "./validation/investigation-session.js";

export type LeadRun = (
  prompt: string,
  overrides: string[],
  signal: AbortSignal,
) => Promise<unknown>;

/** @internal */
export async function startLeadTools(signal: AbortSignal, ...tools: Tool[]) {
  const bridge = await startInvestigationTools(async () =>
    toolRegistry(tools, signal),
  );
  const server = {
    url: bridge.url,
    required: true,
    default_tools_approval_mode: "approve",
  };
  const overrides = [
    `mcp_servers=${inlineToml({ [investigationServer]: server })}`,
    'web_search="disabled"',
    "features.apps=false",
    "features.plugins=false",
  ];
  return { overrides, close: () => bridge.close() };
}
