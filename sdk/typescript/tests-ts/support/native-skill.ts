import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runCodexSkillCommand } from "../../src/cli.js";
import { capture } from "../cli-fixtures.js";
import { inlineToml, type JsonObject } from "../../src/config.js";
import { resolveCodexCommand } from "../../src/runtime.js";

// App-server protocol tests inject a trusted fixture command. Production
// runners start without a pinned command and must validate the installation.
export const proxyInvocation = () => ({
  patch: {
    command: process.execPath,
    launcher: process.execPath,
    distribution: dirname(process.execPath),
  },
});

export const modelCatalog = fileURLToPath(
  new URL("../fixtures/native-skill-model-catalog.json", import.meta.url),
);
export const skillProxy = fileURLToPath(
  new URL("../fixtures/skill-native-config.mjs", import.meta.url),
);
const baseSkillArgs = [
  skillProxy,
  // A disabled Windows sandbox downgrades the requested thread to read-only.
  // Select a backend for thread setup. The proxy handles command/exec locally.
  ...(process.platform === "win32"
    ? ["--config", 'windows.sandbox="unelevated"']
    : []),
  "--config",
  'openai_base_url="http://127.0.0.1:9/v1"',
  "--disable",
  "plugins",
  "--config",
  `model_catalog_json=${inlineToml(modelCatalog)}`,
];

export const nativeSkillArgs = [
  ...baseSkillArgs,
  "--config",
  "sandbox_workspace_write.exclude_slash_tmp=true",
  "--config",
  "sandbox_workspace_write.exclude_tmpdir_env_var=true",
];

export function nativeSkillEnvironment(root: string) {
  return {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([name]) =>
        /^(path|systemroot|comspec|temp|tmp|tmpdir)$/iu.test(name),
      ),
    ),
    CODEX_HOME: join(root, "ambient"),
    CODEX_SECURITY_STATE_DIR: join(root, "state"),
    SYNTHETIC_NATIVE_CODEX: resolveCodexCommand({}).command,
  };
}

export async function runNativeSkill(
  command: "patch" | "verify-fix" | "assess-patch-risk",
  directory: string,
  environment: NodeJS.ProcessEnv,
  overrides: JsonObject = {},
  options: {
    auth?: "auto" | "api-key" | "chatgpt";
    modelProvider?: string;
    useConfiguredSandbox?: boolean;
  } = {},
) {
  const stdout = capture();
  const stderr = capture();
  const status = await runCodexSkillCommand(
    [
      ...(options.useConfiguredSandbox ? baseSkillArgs : nativeSkillArgs),
      "app-server",
      ...Object.entries(overrides).flatMap(([key, value]) => [
        "--config",
        `${key}=${inlineToml(value)}`,
      ]),
    ],
    {
      command: command === "assess-patch-risk" ? "patch" : command,
      ...(command === "assess-patch-risk" && { telemetryCommand: command }),
      auth: options.auth ?? "auto",
      modelProvider: options.modelProvider,
      codexOverrides: overrides,
      directory,
      stdout: stdout.stream,
      stderr: stderr.stream,
      appServer: {
        directory,
        prompt: "Synthetic finding",
        threadSource:
          command === "patch" ? "security_remediation" : "security_validation",
        ...(command !== "patch" && { sandbox: "read-only" as const }),
      },
    },
    { command: process.execPath },
    environment,
    undefined,
    proxyInvocation(),
  );
  if (status !== 0) throw Error(stderr.text());
  return JSON.parse(stdout.text());
}
