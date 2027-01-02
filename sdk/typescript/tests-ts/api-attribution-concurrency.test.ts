import {
  mkdir,
  readFile,
  realpath,
  symlink,
  writeFile,
} from "node:fs/promises";
import { delimiter, join } from "node:path";
import type {
  CodexOptions,
  ThreadOptions,
  TurnOptions,
} from "@openai/codex-sdk";
import { afterEach, expect, test } from "bun:test";
import { parse as parseToml } from "smol-toml";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import { CodexSecurity } from "../src/index.js";
import { VERSION } from "../src/version.js";
import { requestMetadata } from "./support/request-metadata.js";

import {
  deepScanTestDependencies,
  mockWorkbench,
} from "./support/api-client.js";

const temporaryDirectory = useTestDirectory(afterEach);

test.each([
  ["standard", "root", "unset", true],
  ["deep", "profile-override", "profile-fallback", true],
  ["deep", "profile-only", "unset", false],
] as const)(
  "isolates attribution and credentials for overlapping %s CLI (%s) and SDK (%s) scans",
  async (mode, cliSource, sdkSource, selectProgram) => {
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const ambientHome = join(root, "ambient-home");
    const stateDirectory = join(root, "state");
    const credentialHome = join(stateDirectory, "codex-home");
    await mkdir(repository);
    await mkdir(ambientHome);
    const stored = !selectProgram;
    if (stored)
      await writeFile(
        join(ambientHome, "auth.json"),
        '{"auth_mode":"chatgpt"}',
        { mode: 0o600 },
      );
    const ready = {
      cli: Promise.withResolvers<void>(),
      sdk: Promise.withResolvers<void>(),
    };
    const paths = new Set<string>();
    const operations = new Set<string>();
    const attempts = new Set<string>();
    const stopped = "Attribution observed";
    const hostGit = await realpath(Bun.which("git")!);
    async function run(surface: "cli" | "sdk") {
      const cli = surface === "cli";
      const other = cli ? "sdk" : "cli";
      const source = cli ? cliSource : sdkSource;
      const model = cli ? "gpt-6.1-sol" : "gpt-5.6-sol";
      const program = selectProgram
        ? cli
          ? "daybreak_blue"
          : "standard"
        : undefined;
      const features: Record<string, boolean> = selectProgram
        ? cli
          ? { api_key_cyber_access_programs: true }
          : {
              api_key_cyber_access_programs: false,
              api_key_model_discovery: false,
            }
        : {};
      const endpoint =
        source === "unset"
          ? undefined
          : `https://user:private-password@${surface}.example.test/v1?token=private-${surface}`;
      const daybreak = source === "unset" ? undefined : cli;
      const routing = { openai_base_url: endpoint, daybreak };
      const overridden = {
        openai_base_url: "https://unused.example.test/v1",
        daybreak: !daybreak,
      };
      const config = source.startsWith("profile-")
        ? {
            profile: "selected",
            profiles: {
              selected: source === "profile-fallback" ? {} : routing,
              unselected: overridden,
            },
            ...(source === "profile-fallback"
              ? routing
              : source === "profile-override"
                ? overridden
                : {}),
          }
        : source === "unset"
          ? {}
          : routing;
      const telemetry = {
        analytics: { enabled: !cli },
        otel: { environment: surface },
      };
      const custom = {
        "team.tag": surface,
        codex_security_integration: "github_action",
      };
      const key = `private-${surface}-key`;
      const tools = join(root, `${surface}-tools`);
      const git = join(tools, process.platform === "win32" ? "git.exe" : "git");
      const ssh = `${surface}-ssh`;
      await mkdir(tools);
      await symlink(hostGit, git);
      let recipe: unknown;
      async function observe(
        options: CodexOptions & { nativeProfile?: string },
        thread: ThreadOptions,
        turn?: TurnOptions,
      ): Promise<never> {
        const environment = options.env!;
        const path = environment["CODEX_SECURITY_CONFIG_PATH"]!;
        const workerPath = environment["CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH"];
        const initial = await readFile(path, "utf8");
        const worker =
          mode === "deep" ? await readFile(workerPath!, "utf8") : undefined;
        ready[surface].resolve();
        await ready[other].promise;

        expect(recipe).toMatchObject({ config: { model } });
        expect(environment).toMatchObject({
          CODEX_HOME: credentialHome,
          CODEX_SECURITY_SURFACE: surface,
          CODEX_SECURITY_GIT: git,
          GIT_SSH_COMMAND: ssh,
        });
        const searchPath = environment["PATH"]!.split(delimiter);
        expect(searchPath).toContain(await realpath(tools));
        expect(searchPath).not.toContain(join(root, `${other}-tools`));
        expect(environment).not.toHaveProperty("OPENAI_API_KEY");
        expect(environment["CODEX_SAFETY_IDENTIFIER"]).toBe(
          stored ? undefined : `caller-${surface}`,
        );
        expect(options.apiKey).toBe(stored ? undefined : key);
        expect(thread.threadSource).toBe("security_scan");
        expect(thread.model ?? options.config?.["model"]).toBe(model);
        expect(turn?.cyberAccessProgram).toBe(program);
        expect(options.config).toMatchObject(telemetry);
        if (mode === "deep") {
          expect(options.config).not.toHaveProperty("openai_base_url");
          expect(options.configOverrides?.join("\n")).not.toContain(
            "private-password",
          );
          const profile = options.nativeProfile
            ? parseToml(
                await readFile(
                  join(credentialHome, `${options.nativeProfile}.config.toml`),
                  "utf8",
                ),
              )
            : undefined;
          expect(profile?.["openai_base_url"]).toBe(endpoint);
        } else expect(options.config?.["openai_base_url"]).toBe(endpoint);
        expect(options.config).not.toHaveProperty("responses_api_metadata");
        const metadata = requestMetadata(options.configOverrides) as Record<
          string,
          string
        >;
        expect(metadata).toMatchObject({
          ...custom,
          codex_security_surface: surface,
          codex_security_command: "scan",
          codex_security_package_version: VERSION,
          codex_security_provider: "openai",
          codex_security_scan_mode: mode,
        });
        expect(metadata["codex_security_operation_id"]).toBeString();
        expect(metadata["codex_security_attempt_id"]).toBeString();
        operations.add(metadata["codex_security_operation_id"]!);
        attempts.add(metadata["codex_security_attempt_id"]!);
        paths.add(path);
        expect(await readFile(path, "utf8")).toBe(initial);
        expect(initial).not.toContain("openai_base_url");
        expect(initial).not.toContain("private-");
        const projected = parseToml(initial);
        for (const config of [projected, options.config!]) {
          expect(config["daybreak"]).toBe(daybreak);
          expect(config).toMatchObject({ model, features });
          if (!program)
            expect(config["features"]).not.toHaveProperty(
              "api_key_cyber_access_programs",
            );
        }
        if (program)
          expect(projected["codex_security"]).toMatchObject({
            cyber_access_program: program,
          });
        else expect(projected).not.toHaveProperty("codex_security");
        if (worker !== undefined) {
          expect(await readFile(workerPath!, "utf8")).toBe(worker);
          const snapshot = parseToml(worker);
          expect(snapshot["deep_scan"]).toMatchObject({ workers: cli ? 2 : 3 });
          const runtime = snapshot["worker_runtime"] as Record<string, unknown>;
          expect(runtime).toMatchObject({
            ...telemetry,
            responses_api_metadata: metadata,
          });
          expect(runtime["daybreak"]).toBe(daybreak);
          expect(runtime["openai_base_url"]).toBe(endpoint);
        }
        const persistent = await readFile(
          join(credentialHome, "config.toml"),
          "utf8",
        );
        expect(persistent).not.toContain("private-");
        expect(persistent).not.toContain("openai_base_url");
        const shared = parseToml(persistent);
        for (const field of [
          "responses_api_metadata",
          "otel",
          "model",
          "codex_security",
          "analytics",
        ])
          expect(shared).not.toHaveProperty(field);
        for (const field of [
          "api_key_cyber_access_programs",
          "api_key_model_discovery",
        ])
          expect(shared["features"] ?? {}).not.toHaveProperty(field);
        throw new Error(stopped);
      }

      await using client = new CodexSecurity(
        {
          pluginPath: PLUGIN_ROOT,
          codexOverrides: {
            ...config,
            model,
            ...telemetry,
            ...(!cli ? { features } : {}),
            responses_api_metadata: {
              ...custom,
              codex_security_surface: "spoofed",
              codex_security_command: "spoofed",
              codex_security_package_version: "spoofed",
            },
          },
        },
        {
          environment: {
            PATH: tools,
            GIT_SSH_COMMAND: ssh,
            CODEX_HOME: ambientHome,
            CODEX_SECURITY_STATE_DIR: stateDirectory,
            CODEX_SECURITY_SURFACE: "spoofed",
            ...(stored ? {} : { OPENAI_API_KEY: key }),
          },
          probeCodexSandbox: async () => {},
          repositoryRevision: async () => "deadbeef",
          runWorkbench: async (
            _options: unknown,
            args: readonly string[],
            input?: string,
          ) => {
            if (args[0] === "register-cli-scan")
              recipe = JSON.parse(input!).recipe;
            return mockWorkbench(args, input);
          },
          ...deepScanTestDependencies,
          createCodex: (options: CodexOptions) => ({
            startThread: (thread: ThreadOptions) => ({
              id: null,
              runStreamed: (_input: unknown, turn?: TurnOptions) =>
                observe(options, thread, turn),
            }),
          }),
        },
        cli ? { surface } : undefined,
      );
      expect(await client.preflight(repository, { mode })).toMatchObject({
        model,
        authentication: {
          method: stored ? "stored_credentials" : "api_key",
          verified: false,
        },
      });
      await expect(
        client.run(repository, {
          mode,
          cyberAccessProgram: program,
          safetyIdentifier: stored ? undefined : `caller-${surface}`,
          auth: stored && cli ? "chatgpt" : "auto",
          ...(mode === "deep" ? { workers: cli ? 2 : 3 } : {}),
          outputDir: join(root, surface),
        }),
      ).rejects.toThrow(stopped);
    }
    const results = await Promise.allSettled([
      run("cli").finally(ready.cli.resolve),
      run("sdk").finally(ready.sdk.resolve),
    ]);
    for (const result of results)
      if (result.status === "rejected") throw result.reason;
    expect(paths.size).toBe(2);
    expect(operations.size).toBe(2);
    expect(attempts.size).toBe(2);
  },
);
