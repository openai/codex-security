// The plugin is built from a standalone source checkout. Stage its shared
// modules under the SDK's TypeScript root so both hosts compile the same code
// with their own host adapter. Nothing here is needed at installation time.
import { copyFile, mkdir } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";

const sdk = resolve(import.meta.dirname, "..");
const plugin = resolve(sdk, "../../plugins/codex-security");
for (const module of [
  "cli-daybreak",
  "codex-prompt",
  "deduplication/refusal",
  "finding-prompt",
  "multi-pass/environment",
  "multi-pass/finding",
]) {
  const file = module + ".ts";
  const destination = join(sdk, "src", file);
  await mkdir(dirname(destination), { recursive: true });
  await copyFile(join(plugin, "mcp-app/src", file), destination);
}
