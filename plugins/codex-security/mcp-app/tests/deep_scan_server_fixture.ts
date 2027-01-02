import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { join } from "node:path";
import type { TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import {
  bundledMcpDefine,
  bundledMcpServerUrl,
  importModule,
} from "./import-module.ts";
import { applicationRoot } from "./build-server.ts";
import { installedPlugin as pluginRoot } from "./support/commands.ts";

// Intercept the workbench command boundary so a real commit can be held before its response.
export const {
  createCodexSecurityServer,
  DeepScanCoordinatorRegistry,
  WorkbenchDeepScanStore,
  CodexSdkWorkerExecutor,
  workbench,
} = await importModule({
  stdin: {
    contents: `
      export { createCodexSecurityServer } from "./server.ts";
      export { DeepScanCoordinatorRegistry } from "./src/deep-scan/registry.ts";
      export { WorkbenchDeepScanStore } from "./src/deep-scan/store.ts";
      export { CodexSdkWorkerExecutor } from "./src/deep-scan/executor.ts";
      export { workbench } from "./src/workbench-client.ts";
    `,
    resolveDir: applicationRoot,
  },
  plugins: [
    {
      name: "fixture-workbench",
      setup(build) {
        build.onLoad({ filter: /workbench-client\.ts$/ }, () => ({
          contents: `
          export const PLUGIN_ROOT = ${JSON.stringify(pluginRoot)};
          export const workbench = {};
          export const runWorkbench = (...args) => workbench.run(...args);
          import { workbenchRequest } from "./workbench-request.ts";
          export const savedScanCommand = (command, fields, input) => {
            const [args, context] = workbenchRequest(command, fields);
            return runWorkbench(args, context ?? input);
          };
          export const scanRoot = () => workbench.root;
        `,
        }));
      },
    },
  ],
  define: {
    ...bundledMcpDefine("server"),
    __dirname: JSON.stringify(join(pluginRoot, "mcp")),
    __filename: JSON.stringify(fileURLToPath(bundledMcpServerUrl)),
  },
});

export const threadId = "fixture-owner";

export async function connect(
  t: TestContext,
  server = createCodexSecurityServer(),
) {
  const client = new Client({ name: "deep-scan-fixture", version: "1" });
  const [left, right] = InMemoryTransport.createLinkedPair();
  await server.connect(right);
  await client.connect(left);
  t.after(async () => {
    await client.close();
    await server.close();
  });
  const call = (name: string, args: Record<string, unknown>) =>
    client.callTool({
      name,
      arguments: args,
      _meta: {
        "openai/threadId": threadId,
        "codex/sandbox-state-meta": {
          permissionProfile: {
            type: "managed",
            file_system: { type: "unrestricted" },
          },
        },
      },
    });
  const start = (targetPath: string) =>
    call("start_codex_security_deep_scan", { targetPath });
  return { client, call, start };
}
