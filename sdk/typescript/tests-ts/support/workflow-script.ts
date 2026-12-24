import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { bashCommand, jqSetup, writeSource } from "./shell.js";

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
  );
  return { ...result, outputs: readStepOutputs(root + "/outputs") };
}

// These workflows use single-line key=value outputs.
export function readStepOutputs(output: string) {
  const outputs: Record<string, string> = {};
  for (const line of readFileSync(output, "utf8").split(/\r?\n/)) {
    const i = line.indexOf("=");
    if (!line) continue;
    if (i < 1) throw new Error("Invalid step output: " + line);
    outputs[line.slice(0, i)] = line.slice(i + 1);
  }
  return outputs;
}

export function argumentsFor(directory: string) {
  return readFileSync(directory + "/arguments", "utf8")
    .split("\0")
    .slice(0, -1);
}

export function runWorkflowScript(
  directory: string,
  script: unknown,
  env: Record<string, string>,
  shellOptions = ["-e", "-o", "pipefail"],
) {
  const command = `${jqSetup}
codex-security() {
  printf '%s\\0' "$@" > "$ARGUMENTS_PATH"
  printf '{"mock":true}\\n'
  printf '%s' "\${MOCK_STDERR:-}" >&2
  return "$MOCK_EXIT_CODE"
}
${script}`;
  const args = ["--noprofile", "--norc", ...shellOptions, "-c", command];
  const result = spawnSync(bashCommand(), args, {
    cwd: directory,
    encoding: "utf8",
    env: {
      PATH: process.env["PATH"],
      SYSTEMROOT: process.env["SYSTEMROOT"],
      BEDROCK_MODEL_ID: "example.model",
      MOCK_EXIT_CODE: "0",
      ...env,
    },
  });
  if (result.error) throw result.error;
  return result;
}
