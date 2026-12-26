import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { bindValues, type Workflow } from "./workflow.js";
import { readStepOutputs, runWorkflowScript } from "./workflow-script.js";

export const sha256 =
  'if ! command -v sha256sum >/dev/null; then sha256sum() { shasum -a 256 "$@"; }; fi';

// Run a release step with the env bindings and workspace selected by the YAML.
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
    );
    return { ...result, outputs: readStepOutputs(output) };
  };
}
