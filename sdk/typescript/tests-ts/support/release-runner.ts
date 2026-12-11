import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { bindValues, type Workflow } from "./workflow.js";
import { runWorkflowScript } from "./workflow-script.js";

// Run a release step with the env bindings and workspace selected by the YAML.
// These workflows use single-line key=value outputs.
export function releaseRunner(
  directory: string,
  context: Record<string, unknown>,
  env: Record<string, string> = {},
) {
  const root = directory.replaceAll("\\", "/");
  const output = root + "/outputs";
  return (
    flow: Workflow,
    job: string,
    step: string,
    extra: Record<string, string> = {},
    prelude = "",
  ) => {
    const task = flow.jobs[job]!;
    const selected = task.steps!.find((s) => s.id === step || s.name === step);
    if (!selected?.run)
      throw new Error("Missing workflow script " + job + "/" + step);
    const workspace = extra["GITHUB_WORKSPACE"] ?? root;
    writeFileSync(output, "");
    const fields = { ...flow.env, ...task.env, ...selected.env };
    const result = runWorkflowScript(
      join(workspace, selected["working-directory"] ?? "."),
      prelude + "\n" + selected.run,
      {
        GITHUB_WORKSPACE: workspace,
        GITHUB_OUTPUT: output,
        GITHUB_SERVER_URL: "https://github.com",
        GITHUB_STEP_SUMMARY: root + "/summary",
        RUNNER_TEMP: root,
        ...env,
        ...bindValues(fields, context),
        ...extra,
      },
      ["-e", "-o", "pipefail"],
    );
    const outputs: Record<string, string> = {};
    for (const line of readFileSync(output, "utf8").split(/\r?\n/)) {
      const i = line.indexOf("=");
      if (!line) continue;
      if (i < 1) throw new Error("Invalid step output: " + line);
      outputs[line.slice(0, i)] = line.slice(i + 1);
    }
    return { ...result, outputs };
  };
}
