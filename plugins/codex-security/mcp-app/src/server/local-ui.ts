import { lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as z from "zod/v4";
import { readingAnnotations } from "./tool-annotations.ts";

const resourceUri = "ui://codex-security/local.html";
const mimeType = "text/html;profile=mcp-app";

export function registerLocalUi(server: McpServer, runtimeDirectory: string) {
  // Keep the advertised resource and its contents valid for the same lifetime.
  const document = join(runtimeDirectory, "local.html");
  let text: string;
  try {
    if (!lstatSync(document, { throwIfNoEntry: false })?.isFile()) return;
    text = readFileSync(document, "utf8");
  } catch {
    // An unreadable optional document must not prevent ordinary scans.
    return;
  }

  server.registerResource(
    "codex-security-local",
    resourceUri,
    { mimeType, description: "Local security scans and findings" },
    async () => ({
      contents: [
        {
          uri: resourceUri,
          mimeType,
          text,
          _meta: { ui: { csp: { connectDomains: [], resourceDomains: [] } } },
        },
      ],
    }),
  );
  // Apps hosts control navigation and enforce app-only visibility.
  server.registerTool(
    "open_codex_security_local",
    {
      title: "Open local scans and findings",
      description:
        "App-only. Open local security scans and findings on this computer.",
      inputSchema: z.strictObject({}),
      annotations: readingAnnotations,
      _meta: { ui: { resourceUri, visibility: ["app"] } },
    },
    async () => ({
      content: [{ type: "text", text: "Local security scans and findings." }],
      structuredContent: { mode: "local" },
    }),
  );
}
