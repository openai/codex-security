// The plugin is built from a standalone source checkout. Stage its shared
// modules under the SDK's TypeScript root so both hosts compile the same code
// with their own host adapter. Nothing here is needed at installation time.
import { cp, copyFile, mkdir } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { stagedModules } from "./package-dist-files.mjs";

const sdk = resolve(import.meta.dirname, "..");
const plugin = resolve(sdk, "../../plugins/codex-security");
for (const module of stagedModules) {
  const source =
    module === "deep-scan-defaults" ? "deep-scan-settings" : module;
  const destination = join(sdk, "src", module + ".ts");
  await mkdir(dirname(destination), { recursive: true });
  await copyFile(join(plugin, "mcp-app/src", source + ".ts"), destination);
}
await cp(join(plugin, "multi-pass"), join(sdk, "multi-pass"), {
  recursive: true,
});
