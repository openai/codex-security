import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { workflowBashCommand, writeSource } from "./shell.js";

// Model npm's installed package without making Python or any other tool available.
export function runCliInstallation(
  directory: string,
  script: string,
  legacy: boolean,
) {
  const root = directory.replaceAll("\\", "/");
  const cli = root + "/codex-security-cli";
  const plugin = "node_modules/@openai/codex-security/_bundled_plugin/";
  const helper = legacy ? "scripts/workbench_db.py" : "mcp/helpers.mjs";
  writeSource(cli, plugin + helper, "");
  const result = runWorkflowScript(
    directory,
    `PATH=''
installs=0
npm() {
  [[ $1 == install && "$*" == *"@openai/codex-security@$CODEX_SECURITY_VERSION" ]]
  ((++installs))
}
: > "$GITHUB_OUTPUT"
${script}
[[ $installs == 1 ]]`,
    {
      RUNNER_TEMP: root,
      CLI_DIRECTORY: cli,
      CODEX_SECURITY_VERSION: "1.2.3",
      GITHUB_OUTPUT: root + "/outputs",
      GITHUB_PATH: root + "/path",
    },
    ["-e", "-o", "pipefail"],
  );
  return { ...result, output: readFileSync(root + "/outputs", "utf8") };
}

export function runWorkflowScript(
  directory: string,
  script: unknown,
  env: Record<string, string>,
  shellOptions: string[] = [],
  argumentsPath = "$ARGUMENTS_PATH",
) {
  const result = spawnSync(
    workflowBashCommand(),
    [
      "--noprofile",
      "--norc",
      ...shellOptions,
      "-c",
      `codex-security() {
  printf '%s\\0' "$@" > "${argumentsPath}"
  printf '%s\\n' "$MOCK_STDOUT"
  printf '%s' "$MOCK_STDERR" >&2
  return "$MOCK_EXIT_CODE"
}
${script}`,
    ],
    {
      cwd: directory,
      encoding: "utf8",
      env: {
        PATH: process.env["PATH"],
        SYSTEMROOT: process.env["SYSTEMROOT"],
        BEDROCK_MODEL_ID: "example.model",
        MOCK_EXIT_CODE: "0",
        MOCK_STDOUT: '{"mock":true}',
        MOCK_STDERR: "",
        ...env,
      },
    },
  );
  if (result.error) throw result.error;
  return result;
}
