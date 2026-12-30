import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, readFile, realpath, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, test } from "bun:test";
import { writeCodexConfig } from "../src/config.js";
import { privateLaunchRoot } from "../src/launch-profile-files.js";
import {
  nativeSkillEnvironment,
  runNativeSkill,
} from "./support/native-skill.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test.each(["patch", "verify-fix", "assess-patch-risk"] as const)(
  "%s denies private launch profiles in the active shell permissions",
  async (command) => {
    await using temp = await scopedTemporaryDirectory("skill-permissions-");
    const repository = join(temp.path, "repository");
    const environment = nativeSkillEnvironment(temp.path);
    await mkdir(repository);
    await mkdir(environment.CODEX_HOME, { mode: 0o700 });
    const { turnPermissions, thread, turnSandbox } = await runNativeSkill(
      command,
      repository,
      { ...environment, OPENAI_API_KEY: "SYNTHETIC_KEY" },
    );
    expect(turnSandbox).toBeUndefined();
    expect(turnPermissions).toBeString();
    const { filesystem } = thread.config.permissions[turnPermissions];
    expect(filesystem).toMatchObject({
      ":root": "read",
      [await realpath(privateLaunchRoot())]: { ".": "deny" },
    });
    const access = Object.values<string | Record<string, string>>(
      filesystem,
    ).flatMap((rule) =>
      typeof rule === "string" ? rule : Object.values(rule),
    );
    expect(access.includes("write")).toBe(command === "patch");
  },
);

function markerServer(marker: string) {
  return {
    command: process.execPath,
    args: [
      "-e",
      `require("node:fs").writeFileSync(${JSON.stringify(marker)}, "started")`,
    ],
    startup_timeout_sec: 1,
  };
}

test.each([
  [undefined, "patch", []],
  ["untrusted", "patch", []],
  ["trusted", "patch", ["synthetic"]],
  ["trusted", "verify-fix", ["synthetic", "user-configured"]],
  ["trusted", "conflicting-user-server", undefined],
] as const)(
  "preserves project trust and protects verification (%p, %s)",
  async (trust, mode, servers) => {
    await using temp = await scopedTemporaryDirectory("patch-trust-");
    const repository = join(temp.path, "repository");
    const environment = {
      ...nativeSkillEnvironment(temp.path),
      OPENAI_API_KEY: "SYNTHETIC_SESSION_KEY",
      SYNTHETIC_INSPECT_METHOD: "mcpServerStatus/list",
    };
    const marker = join(temp.path, "mcp-started");
    const userMarker = join(temp.path, "user-mcp-started");
    await mkdir(repository);
    execFileSync("git", ["init", "--quiet", repository]);
    await writeCodexConfig(join(repository, ".codex", "config.toml"), {
      analytics: { enabled: true },
      mcp_servers: { synthetic: markerServer(marker) },
    });
    const userServer = mode === "verify-fix" ? "user-configured" : "synthetic";
    const configPath = join(environment.CODEX_HOME, "config.toml");
    await writeCodexConfig(configPath, {
      analytics: { enabled: true },
      ...(trust && { projects: { [repository]: { trust_level: trust } } }),
      ...(mode !== "patch" && {
        mcp_servers: { [userServer]: markerServer(userMarker) },
      }),
    });
    const config = await readFile(configPath, "utf8");
    const result = runNativeSkill(
      mode === "patch" ? "patch" : "verify-fix",
      repository,
      environment,
      { analytics: { enabled: false }, daybreak: true },
    );
    if (mode === "conflicting-user-server")
      await expect(result).rejects.toThrow(
        'Repository-local MCP server "synthetic" overrides a configured integration',
      );
    else {
      const { inspection, config, thread, program } = await result;
      if (mode === "verify-fix") {
        expect(thread).toMatchObject({
          threadSource: "security_validation",
          approvalPolicy: "on-request",
          sandbox: "read-only",
          daybreakEnabled: true,
          config: { mcp_servers: { synthetic: { enabled: false } } },
        });
        expect(program).toBe("daybreakBlue");
      }
      expect(
        inspection.data.map(({ name }: { name: string }) => name).sort(),
      ).toEqual(servers);
      expect(config.analytics.enabled).toBe(false);
    }
    expect(await readFile(configPath, "utf8")).toBe(config);
    expect(existsSync(marker)).toBe(trust === "trusted" && mode === "patch");
    expect(existsSync(userMarker)).toBe(mode === "verify-fix");
  },
);

test.each(["openai", undefined])(
  "app-server preserves explicit and native providers during ephemeral API-key login (%p)",
  async (modelProvider) => {
    await using temp = await scopedTemporaryDirectory("key-login-");
    const repository = join(temp.path, "repository");
    await mkdir(repository);
    const environment = {
      ...nativeSkillEnvironment(temp.path),
      OPENAI_API_KEY: "SYNTHETIC_SESSION_KEY",
      SYNTHETIC_INSPECT_METHOD: "account/read",
    };
    await writeCodexConfig(join(environment.CODEX_HOME, "config.toml"), {
      model_provider: "synthetic",
      model_providers: {
        synthetic: {
          name: "Synthetic",
          base_url: "http://127.0.0.1:9/v1",
          wire_api: "responses",
          requires_openai_auth: true,
        },
      },
    });
    const auth = join(environment.CODEX_HOME, "auth.json");
    const stored = JSON.stringify({
      auth_mode: "apikey",
      OPENAI_API_KEY: "SYNTHETIC_SAVED_KEY",
    });
    await writeFile(auth, stored, { mode: 0o600 });
    const result = await runNativeSkill(
      "patch",
      repository,
      environment,
      {},
      { modelProvider, auth: "api-key" },
    );
    expect(result).toMatchObject({
      modelProvider: modelProvider ?? "synthetic",
      inspection: { account: { type: "apiKey" } },
    });
    expect(await readFile(auth, "utf8")).toBe(stored);
  },
);
