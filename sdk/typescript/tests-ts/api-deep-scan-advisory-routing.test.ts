import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, mock, test } from "bun:test";
import { parse } from "smol-toml";
import type { ScanOptions, ScanAuthentication } from "../src/api.js";
import { isBedrockProvider } from "../src/config.js";
import { preparedRuntime } from "./support/api-events.js";
import { observeDeepRoute, prepareScanCaller } from "./support/scan-launch.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

interface Credentials {
  stored?: string;
  env?: Record<string, string>;
  auth?: ScanOptions["auth"];
  provider?: string;
  command?: boolean;
  runtimeNode?: string;
}
const stored = { method: "stored_credentials", verified: false } as const;
const chatgpt = { ...stored, credentialType: "chatgpt" } as const;
const storedKey = { ...stored, credentialType: "api_key" } as const;
const command = { method: "command", verified: false } as const;
const aws = {
  method: "aws_credentials",
  source: "default_credential_chain",
  verified: false,
} as const;
const env = { CODEX_API_KEY: "synthetic-key" };
const key = {
  method: "api_key",
  source: "CODEX_API_KEY",
  verified: false,
} as const;
const bedrock = "amazon-bedrock";

const routes: ["parent" | "direct", Credentials, ScanAuthentication][] = [
  ["parent", { stored: "chatgpt", env: { AWS_PROFILE: "unused" } }, chatgpt],
  ["parent", { stored: "chatgpt", env, auth: "chatgpt" }, chatgpt],
  ["parent", {}, stored],
  ["parent", { stored: "unknown" }, stored],
  ["parent", { command: true, env }, command],
  [
    "direct",
    { stored: "chatgpt", env: { ...env, CODEX_MCP_NODE_PATH: "ambient" } },
    key,
  ],
  ["parent", { env, runtimeNode: "selected" }, key],
  ["direct", { stored: "apikey" }, storedKey],
  ["direct", { stored: "api_key" }, storedKey],
  ["direct", { provider: bedrock, stored: "chatgpt" }, aws],
  ["direct", { provider: "amazon-bedrock-runtime" }, aws],
  ["direct", { provider: bedrock, command: true }, command],
  [
    "direct",
    {
      provider: "openrouter",
      stored: "chatgpt",
      env: { OPENROUTER_API_KEY: "provider-key" },
    },
    { ...key, source: "OPENROUTER_API_KEY" },
  ],
];

test.each(routes)(
  "Deep Scan takes the %s route for credentials %j",
  async (route, credentials, identity) => {
    await using directory = await scopedTemporaryDirectory("advisory-");
    const caller = await prepareScanCaller(directory.path);
    const { home } = caller;
    if (credentials.stored)
      await writeFile(
        join(home, "auth.json"),
        JSON.stringify({ auth_mode: credentials.stored }),
      );
    const environment = {
      ...caller.environment,
      ...credentials.env,
      CODEX_HOME: home,
      XDG_CACHE_HOME: join(home, "cache"),
    };
    const preparedEnvironment: Record<string, string> = { ...environment };
    const nodePath =
      credentials.runtimeNode && join(home, credentials.runtimeNode, "node");
    delete preparedEnvironment["CODEX_MCP_NODE_PATH"];
    if (nodePath) preparedEnvironment["CODEX_MCP_NODE_PATH"] = nodePath;
    const configPath = join(home, "scan-runtime.toml");
    const deepScanConfigPath = join(home, "deep-scan.toml");
    const provider = credentials.provider ?? "openai";
    const worker = {
      model_provider: provider,
      features: { api_key_cyber_access_programs: false },
    };
    const model = {
      ...worker,
      model: "gpt-6.1-sol",
      model_reasoning_effort: "high",
    };
    const overrides = credentials.command
      ? {
          ...model,
          model_providers: { [provider]: { auth: { command: "fixture" } } },
        }
      : model;
    const onAuthentication = mock();
    const cyberAccessProgram = isBedrockProvider(provider)
      ? undefined
      : "daybreak_blue";
    const invocation = await observeDeepRoute(
      caller,
      { codexOverrides: overrides },
      {
        canRunDirectDeepScan: () => true,
        environment,
        prepareRuntime: async () => ({
          ...preparedRuntime(home),
          environment: preparedEnvironment,
          configPath,
          deepScanConfigPath,
        }),
      },
      { auth: credentials.auth, cyberAccessProgram, onAuthentication },
    );
    expect(invocation.codex.env?.["CODEX_MCP_NODE_PATH"]).toBe(nodePath);
    expect(onAuthentication).toHaveBeenCalledWith(identity);
    expect(invocation).toMatchObject({
      route,
      cwd: caller.scanDir,
      codex: {
        config: model,
        env: {
          XDG_CACHE_HOME: environment.XDG_CACHE_HOME,
          CODEX_SECURITY_CONFIG_PATH: configPath,
          CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: deepScanConfigPath,
        },
      },
    });
    if (route === "parent") {
      expect(invocation.prompt).toContain("start_codex_security_deep_scan");
      expect(invocation.turn?.cyberAccessProgram).toBe(cyberAccessProgram);
    } else expect(invocation.repository).toBe(caller.repo);
    const runtime = parse(await readFile(configPath, "utf8"));
    expect(runtime["codex_security"]).toEqual(
      cyberAccessProgram && { cyber_access_program: cyberAccessProgram },
    );
    expect(runtime["features"]).toMatchObject(worker.features);
    expect(parse(await readFile(deepScanConfigPath, "utf8"))).toMatchObject({
      worker_runtime: worker,
    });
  },
);
