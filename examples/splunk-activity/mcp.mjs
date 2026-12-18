import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { modelEvidence, sha256 } from "./case.mjs";
import { plan } from "./evidence.mjs";

const require = createRequire(
  new URL("../../plugins/codex-security/mcp-app/package.json", import.meta.url),
);
const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const {
  StdioServerTransport,
} = require("@modelcontextprotocol/sdk/server/stdio.js");
const { z } = require("zod");

const [file, expected] = process.argv.slice(2);
const bytes = readFileSync(file);
if (sha256(bytes) !== expected)
  throw new Error("Case evidence changed. Run a new investigation.");
const hunt = modelEvidence(JSON.parse(bytes));

const server = new McpServer({
  name: "splunk-activity-demo",
  version: "1.0.0",
});
const annotations = { readOnlyHint: true, openWorldHint: false };
const result = (value) => ({
  content: [{ type: "text", text: JSON.stringify(value) }],
});

server.registerTool(
  "preview_hunt",
  {
    description: "Inspect the fixed scope and detector for the pinned hunt.",
    inputSchema: z.strictObject({}),
    annotations,
  },
  () =>
    result({
      ...(hunt.cve === plan.case && hunt.search.detector === plan.detector
        ? plan
        : {
            case: hunt.cve,
            detector: hunt.search.detector,
            package: hunt.target.package,
            hypothesis:
              "Did a request flagged by this detector reach the selected build?",
          }),
      scope: hunt.search.scope,
      synthetic: !!hunt.synthetic,
      revision: hunt.target.revision,
      job: hunt.search.job,
    }),
);
server.registerTool(
  "check_activity",
  {
    description:
      "Read the approved activity snapshot for this CVE. No live Splunk search runs.",
    inputSchema: z.strictObject({ cve: z.literal(hunt.cve) }),
    annotations,
  },
  () => {
    return { ...result(hunt), structuredContent: { hunt } };
  },
);

await server.connect(new StdioServerTransport());
