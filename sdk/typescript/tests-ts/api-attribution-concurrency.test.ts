import { mkdir, readFile, realpath, symlink } from "node:fs/promises";
import { delimiter, join } from "node:path";
import type {
  CodexOptions,
  ThreadOptions,
  TurnOptions,
} from "@openai/codex-sdk";
import { afterEach, describe, expect, test } from "bun:test";
import { parse as parseToml } from "smol-toml";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { deepScanTestDependencies } from "./support/api-client.js";
import { InternalSecurity } from "./support/internal-security.js";
import { VERSION } from "../src/version.js";
import { requestMetadata } from "./support/request-metadata.js";

const fixtures = createApiTestFixtures();

afterEach(fixtures.cleanup);

describe("delegated scan attribution", () => {
  test.each([
    ["standard", true, false, "root"],
    ["deep", true, false, "profile-override"],
    ["standard", false, false, "unset"],
    ["deep", false, false, "profile-only"],
    ["deep", true, false, "root"],
    ["deep", true, false, "profile-fallback"],
    ["deep", true, false, "unset"],
    ["standard", true, false, "unset"],
    ["standard", false, true, "unset"],
    ["deep", false, true, "unset"],
  ] as const)(
    "keeps overlapping CLI and SDK %s scans attributed with Cyber selection %p, explicit models %p and %s endpoint",
    async (mode, selectProgram, selectModel, endpointSource) => {
      const root = await fixtures.temporaryDirectory();
      const repository = join(root, "repository");
      const ambientHome = join(root, "ambient-home");
      const stateDirectory = join(root, "state");
      const credentialHome = join(stateDirectory, "codex-home");
      await mkdir(repository);
      await mkdir(ambientHome);
      let active = 0;
      let maximumActive = 0;
      const configPaths = new Set<string>();
      const programs = selectProgram
        ? (["daybreak_blue", "standard"] as const)
        : ([undefined, undefined] as const);
      const concurrentScans = Promise.withResolvers<void>();

      const clients = await Promise.all(
        (["cli", "sdk"] as const).map(async (surface) => {
          const model = selectModel
            ? surface === "cli"
              ? "gpt-6.1-sol"
              : "gpt-5.6-sol"
            : undefined;
          const program = surface === "cli" ? programs[0] : programs[1];
          const daybreak =
            endpointSource === "unset" ? undefined : surface === "cli";
          const endpoint =
            endpointSource === "unset"
              ? undefined
              : `https://synthetic-user:synthetic-password@${surface}.example.test/v1?token=synthetic-${surface}-token`;
          const rootEndpoint =
            endpointSource === "profile-only"
              ? undefined
              : endpointSource === "profile-override"
                ? "https://overridden.example.test/v1"
                : endpoint;
          const profileEndpoint =
            endpointSource === "profile-only" ||
            endpointSource === "profile-override"
              ? endpoint
              : undefined;
          const features = selectProgram
            ? {
                api_key_cyber_access_programs: surface === "cli",
                ...(surface === "sdk"
                  ? { api_key_model_discovery: false }
                  : {}),
              }
            : {};
          const scanDirectory = join(root, `${surface}-scan`);
          const gitDirectory = join(root, `${surface}-tools`);
          await mkdir(gitDirectory);
          const hostGit = Bun.which("git");
          expect(hostGit).not.toBeNull();
          const git = join(
            gitDirectory,
            process.platform === "win32" ? "git.exe" : "git",
          );
          await symlink(await realpath(hostGit!), git);
          const expectedGitDirectory = await realpath(gitDirectory);
          await mkdir(scanDirectory, { mode: 0o700 });
          return new InternalSecurity(
            {
              pluginPath: PLUGIN_ROOT,
              codexOverrides: {
                ...(daybreak === undefined || endpointSource === "profile-only"
                  ? {}
                  : {
                      daybreak:
                        endpointSource === "profile-override"
                          ? !daybreak
                          : daybreak,
                    }),
                analytics: { enabled: surface === "sdk" },
                otel: { environment: `synthetic-${surface}` },
                responses_api_metadata: {
                  custom_attribution: surface,
                  "team.tag": `synthetic-${surface}`,
                  codex_security_integration: "github_action",
                  codex_security_surface: "spoofed",
                  codex_security_command: "spoofed",
                  codex_security_package_version: "spoofed",
                },
                ...(rootEndpoint === undefined
                  ? {}
                  : { openai_base_url: rootEndpoint }),
                ...(endpointSource.startsWith("profile-")
                  ? {
                      profile: "selected",
                      profiles: {
                        selected: {
                          ...(profileEndpoint === undefined
                            ? {}
                            : { openai_base_url: profileEndpoint }),
                          ...(endpointSource === "profile-only" ||
                          endpointSource === "profile-override"
                            ? { daybreak }
                            : {}),
                        },
                        unselected: {
                          openai_base_url: "https://unused.example.test/v1",
                        },
                      },
                    }
                  : {}),
                ...(surface === "sdk" ? { features } : {}),
                ...(model === undefined ? {} : { model }),
              },
            },
            {
              ...deepScanTestDependencies,
              environment: {
                PATH: gitDirectory,
                GIT_SSH_COMMAND: `synthetic-${surface}-ssh`,
                CODEX_HOME: ambientHome,
                CODEX_SECURITY_STATE_DIR: stateDirectory,
                CODEX_SECURITY_SURFACE: "spoofed",
                OPENAI_API_KEY: `synthetic-${surface}-key`,
              },
              resolvePluginPython: async () => "/managed/python",
              probeCodexSandbox: async () => {},
              prepareOutputDir: async () => scanDirectory,
              repositoryRevision: async () => "deadbeef",
              runWorkbench: async (
                _options: unknown,
                args: readonly string[],
                input?: string,
              ) => {
                if (args[0] === "register-cli-scan") {
                  if (model !== undefined) {
                    expect(JSON.parse(input!).recipe).toMatchObject({
                      config: { model },
                    });
                  }
                  return {
                    scanId: `scan_${surface}`,
                    targetId: `target_${surface}`,
                    targetRevision: "deadbeef",
                    scanDir: scanDirectory,
                    contract: { target: { allowedKinds: ["git_revision"] } },
                  };
                }
                if (args[0] === "get-scan-feedback") {
                  return {
                    scanId: `scan_${surface}`,
                    targetId: `target_${surface}`,
                    falsePositives: [],
                  };
                }
                return {};
              },
              createCodex: (options: CodexOptions) => ({
                startThread: (threadOptions: ThreadOptions) => ({
                  id: null,
                  async runStreamed(
                    _input: unknown,
                    turnOptions?: TurnOptions,
                  ) {
                    active += 1;
                    maximumActive = Math.max(maximumActive, active);
                    if (active === 2) concurrentScans.resolve();
                    try {
                      const initialEnvironment = { ...options.env };
                      expect(options.env?.["CODEX_HOME"]).toBe(credentialHome);
                      expect(options.env?.["CODEX_SECURITY_SURFACE"]).toBe(
                        surface,
                      );
                      expect(options.env?.["CODEX_SECURITY_GIT"]).toBe(git);
                      expect(options.env?.["PATH"]?.split(delimiter)).toContain(
                        expectedGitDirectory,
                      );
                      expect(
                        options.env?.["PATH"]?.split(delimiter),
                      ).not.toContain(
                        join(
                          root,
                          `${surface === "cli" ? "sdk" : "cli"}-tools`,
                        ),
                      );
                      expect(options.env?.["GIT_SSH_COMMAND"]).toBe(
                        `synthetic-${surface}-ssh`,
                      );
                      expect(options.env).not.toHaveProperty("OPENAI_API_KEY");
                      expect(options.apiKey).toBe(`synthetic-${surface}-key`);
                      expect(turnOptions?.cyberAccessProgram).toBe(program);
                      expect(options.config?.["openai_base_url"]).toBe(
                        endpoint,
                      );
                      expect(options.config?.["daybreak"]).toBe(daybreak);
                      expect(options.config).toMatchObject({
                        features,
                        ...(model === undefined ? {} : { model }),
                        analytics: { enabled: surface === "sdk" },
                        otel: { environment: `synthetic-${surface}` },
                      });
                      expect(options.config).not.toHaveProperty(
                        "responses_api_metadata",
                      );
                      expect(
                        requestMetadata(options.configOverrides),
                      ).toMatchObject({
                        custom_attribution: surface,
                        "team.tag": `synthetic-${surface}`,
                        codex_security_integration: "github_action",
                        codex_security_surface: surface,
                        codex_security_command: "scan",
                        codex_security_package_version: VERSION,
                        codex_security_provider: "openai",
                        codex_security_scan_mode: mode,
                        codex_security_operation_id: expect.any(String),
                        codex_security_attempt_id: expect.any(String),
                      });
                      const deepConfigPath =
                        options.env?.["CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH"];
                      const deepConfig =
                        mode === "deep"
                          ? await readFile(deepConfigPath!, "utf8")
                          : undefined;
                      if (deepConfig !== undefined) {
                        expect(
                          parseToml(deepConfig)["worker_runtime"],
                        ).toMatchObject({
                          analytics: { enabled: surface === "sdk" },
                          otel: { environment: `synthetic-${surface}` },
                          responses_api_metadata: requestMetadata(
                            options.configOverrides,
                          ),
                        });
                      }
                      expect(threadOptions.threadSource).toBe("security_scan");
                      if (model !== undefined) {
                        expect(
                          threadOptions.model ?? options.config?.["model"],
                        ).toBe(model);
                      }
                      const configPath =
                        options.env?.["CODEX_SECURITY_CONFIG_PATH"];
                      expect(configPath).toBeString();
                      configPaths.add(configPath!);
                      const initialConfig = await readFile(configPath!, "utf8");
                      const runtimeConfig = parseToml(initialConfig);
                      if (mode === "deep") {
                        const deepConfigPath =
                          options.env?.["CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH"];
                        expect(deepConfigPath).toBeString();
                        const deepConfig = parseToml(
                          await readFile(deepConfigPath!, "utf8"),
                        );
                        const workerRuntime = deepConfig[
                          "worker_runtime"
                        ] as Record<string, unknown>;
                        expect(workerRuntime["daybreak"]).toBe(daybreak);
                        if (endpoint === undefined)
                          expect(workerRuntime).not.toHaveProperty(
                            "openai_base_url",
                          );
                        else
                          expect(workerRuntime["openai_base_url"]).toBe(
                            endpoint,
                          );
                      }
                      expect(runtimeConfig).toMatchObject({
                        features,
                        ...(model === undefined ? {} : { model }),
                      });
                      expect(runtimeConfig["daybreak"]).toBe(daybreak);
                      expect(initialConfig).not.toContain("openai_base_url");
                      expect(initialConfig).not.toContain("synthetic-password");
                      if (program === undefined) {
                        expect(runtimeConfig).not.toHaveProperty(
                          "codex_security",
                        );
                        for (const config of [options.config, runtimeConfig]) {
                          expect(config?.["features"]).not.toHaveProperty(
                            "api_key_cyber_access_programs",
                          );
                        }
                      } else {
                        expect(runtimeConfig).toMatchObject({
                          codex_security: { cyber_access_program: program },
                        });
                      }
                      await concurrentScans.promise;
                      const sharedConfig = parseToml(
                        await readFile(
                          join(credentialHome, "config.toml"),
                          "utf8",
                        ),
                      );
                      expect(sharedConfig).not.toHaveProperty(
                        "responses_api_metadata",
                      );
                      expect(sharedConfig).not.toHaveProperty("otel");
                      expect(sharedConfig).not.toHaveProperty("model");
                      expect(sharedConfig).not.toHaveProperty("codex_security");
                      expect(sharedConfig).not.toHaveProperty("analytics");
                      expect(JSON.stringify(sharedConfig)).not.toContain(
                        "openai_base_url",
                      );
                      expect(JSON.stringify(sharedConfig)).not.toContain(
                        "synthetic-password",
                      );
                      expect(sharedConfig["features"] ?? {}).not.toHaveProperty(
                        "api_key_cyber_access_programs",
                      );
                      expect(sharedConfig["features"] ?? {}).not.toHaveProperty(
                        "api_key_model_discovery",
                      );
                      expect(JSON.stringify(sharedConfig)).not.toContain(
                        "synthetic-cli-key",
                      );
                      expect(JSON.stringify(sharedConfig)).not.toContain(
                        "synthetic-sdk-key",
                      );
                      expect(await readFile(configPath!, "utf8")).toBe(
                        initialConfig,
                      );
                      expect(options.env).toEqual(initialEnvironment);
                      if (deepConfig !== undefined) {
                        expect(await readFile(deepConfigPath!, "utf8")).toBe(
                          deepConfig,
                        );
                      }
                      throw new Error("delegated attribution observed");
                    } finally {
                      active -= 1;
                    }
                  },
                }),
              }),
            },
            surface === "sdk" && !selectProgram ? undefined : { surface },
          );
        }),
      );

      try {
        if (selectModel) {
          await Promise.all(
            clients.map(async (client, index) => {
              expect(
                await client.preflight(repository, { mode }),
              ).toMatchObject({
                model: index === 0 ? "gpt-6.1-sol" : "gpt-5.6-sol",
                authentication: { method: "api_key", verified: false },
              });
            }),
          );
        }
        const results = await Promise.allSettled(
          clients.map((client, index) =>
            client
              .run(repository, { mode, cyberAccessProgram: programs[index] })
              .finally(concurrentScans.resolve),
          ),
        );
        for (const result of results) {
          expect(result).toMatchObject({
            status: "rejected",
            reason: expect.objectContaining({
              message: "delegated attribution observed",
            }),
          });
        }
        expect(maximumActive).toBe(2);
        expect(configPaths.size).toBe(2);
      } finally {
        concurrentScans.resolve();
        await Promise.all(clients.map(async (client) => await client.close()));
      }
    },
  );
});
