// The plugin is built from a standalone source checkout. Stage its shared
// modules under the SDK's TypeScript root so both hosts compile the same code
// with their own host adapter. Nothing here is needed at installation time.
import { cp, copyFile, mkdir } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";

const sdk = resolve(import.meta.dirname, "..");
const plugin = resolve(sdk, "../../plugins/codex-security");
for (const module of [
  "checkmarx-encoding",
  "executable-path",
  "finding-csv-rows",
  "finding-store",
  "git-worktree",
  "record-lines",
  "repository-origin",
  "scan-cost-schema",
  "scan-time-budget",
  "sqlite",
  "tool-search-path",
  "token-usage",
  "workbench-arguments",
  "xml-encoding",
  "cli-daybreak",
  "codex-prompt",
  "deep-scan/session-schema",
  "deduplication/refusal",
  "exclusion-alias",
  "finding-prompt",
  "finding-update-schema",
  "json-keys",
  "project-config-data",
  "multi-pass/contracts",
  "multi-pass/controller",
  "multi-pass/environment",
  "multi-pass/finding",
  "multi-pass/prompts",
  "multi-pass/snapshot",
  "multi-pass/turn",
  "multi-pass/workers",
  "multi-pass/workspace",
  "workbench/comparison-schema",
  "workbench/completion-time",
  "workbench/progress-phases",
]) {
  const file = module + ".ts";
  const destination = join(sdk, "src", file);
  await mkdir(dirname(destination), { recursive: true });
  await copyFile(join(plugin, "mcp-app/src", file), destination);
}
for (const [source, destination] of [
  ["json-lines.mjs", "json-lines.js"],
  ["json-lines.d.mts", "json-lines.d.ts"],
])
  await cp(join(plugin, "scripts", source), join(sdk, "src", destination));
await cp(join(plugin, "multi-pass"), join(sdk, "multi-pass"), {
  recursive: true,
});
