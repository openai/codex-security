// The plugin is built from a standalone source checkout. Stage its shared
// modules under the SDK's TypeScript root so both hosts compile the same code
// with their own host adapter. Nothing here is needed at installation time.
import { cp, copyFile, mkdir } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";

const sdk = resolve(import.meta.dirname, "..");
const plugin = resolve(sdk, "../../plugins/codex-security");
for (const module of [
  "artifact-format",
  "checkmarx-encoding",
  "contract-helpers",
  "contract-values",
  "executable-path",
  "finding-csv-rows",
  "finding-store",
  "git-worktree",
  "models",
  "repository-origin",
  "scan-cost-schema",
  "scan-time-budget",
  "sqlite",
  "token-usage",
  "workbench-arguments",
  "windows-path",
  "xml-encoding",
  "cli-daybreak",
  "codex-prompt",
  "deep-scan/session-schema",
  "deduplication/refusal",
  "exclusion-alias",
  "finding-prompt",
  "finding-update-schema",
  "json-keys",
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
await copyFile(
  join(plugin, "mcp-app/src/deep-scan-settings.ts"),
  join(sdk, "src/deep-scan-defaults.ts"),
);
await cp(join(plugin, "multi-pass"), join(sdk, "multi-pass"), {
  recursive: true,
});
