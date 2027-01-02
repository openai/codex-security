// The plugin is built from a standalone source checkout. Stage its shared
// modules under the SDK's TypeScript root so both hosts compile the same code
// with their own host adapter. Nothing here is needed at installation time.
import { cp } from "node:fs/promises";
import { join, resolve } from "node:path";
import { pluginFiles } from "./shared-plugin-modules.mjs";

const sdk = resolve(import.meta.dirname, "..");
const plugin = resolve(sdk, "../../plugins/codex-security");
for (const { source, destination } of pluginFiles)
  await cp(join(plugin, "mcp-app", source), join(sdk, destination), {
    dereference: true,
  });
for (const [source, destination] of [
  ["json-lines.mjs", "json-lines.js"],
  ["json-lines.d.mts", "json-lines.d.ts"],
])
  await cp(join(plugin, "scripts", source), join(sdk, "src", destination));
await cp(join(plugin, "multi-pass"), join(sdk, "multi-pass"), {
  recursive: true,
});
