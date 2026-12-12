import assert from "node:assert/strict";
import { mkdir, readFile, realpath, writeFile } from "node:fs/promises";
import path from "node:path";
import { rootCertificates } from "node:tls";
import { parse as parseToml, stringify as stringifyToml } from "smol-toml";
import { assertConfigOverrides, assertFlagPair } from "./assertions.ts";
import {
  assertReadOnlyWorkerPolicy,
  assertWorkerPermissionProfile,
  assertWorkerSubagentPolicy,
  CodexSdkWorkerExecutor,
  configFromArgs,
  launchWorker,
  withWorkerFixture,
  workerRequest,
} from "./deep_scan_executor_fixture.ts";
import {
  deniedWorkerPermissionProfile,
  trustedParentSandbox,
  trustedParentSandboxWithDenials,
} from "./support/fake-codex-fixture.ts";
import {
  replaceEnvironment,
  workerGitEnvironment,
} from "./support/fake-codex-source.ts";
import { readJson, writeJson } from "./support/json.ts";

export async function testSelectedOperatorProfile() {
  await withWorkerFixture(async ({ root }, prompt, output) => {
    const configPath = path.join(root, "parent.toml");
    const scan = path.join(root, "parent scan");
    const deepPath = path.join(root, "deep.toml");
    await mkdir(scan);
    await writeFile(deepPath, "[worker_runtime]\n");
    const homeConfig = stringifyToml({
      model_provider: "synthetic",
      model_providers: {
        synthetic: {
          name: "Synthetic gateway",
          wire_api: "responses",
          auth: {
            command: "./synthetic-auth",
            cwd: path.join(root, "helpers"),
          },
        },
      },
      otel: {
        exporter: {
          "otlp-http": {
            tls: { "client-private-key": path.join(root, "client.key") },
          },
        },
      },
    });
    await writeFile(path.join(root, "config.toml"), homeConfig);
    const codeMode = {
      enabled: true,
      excluded_tool_namespaces: ["synthetic_tools"],
    };
    const skills = {
      config: [
        { path: path.join(root, "operator skill", "SKILL.md"), enabled: false },
      ],
    };
    await writeFile(
      configPath,
      stringifyToml({
        profile: "selected",
        model_reasoning_summary: "none",
        model_instructions_file: "../instructions.md",
        model_catalog_json: "model catalog.json",
        experimental_compact_prompt_file: "./compact.md",
        agents: { enabled: true, max_depth: 3 },
        skills: { config: [] },
        analytics: { enabled: true },
        otel: {
          environment: "parent",
          exporter: {
            "otlp-http": {
              endpoint: "original",
              headers: { "X-Scan": "parent" },
            },
          },
        },
        responses_api_metadata: { operator: "root", tag: "root" },
        profiles: {
          other: { model_reasoning_summary: "detailed" },
          selected: {
            skills,
            analytics: {},
            features: {
              code_mode: codeMode,
              view_image: false,
              shell_tool: false,
              unified_exec: false,
              enable_fanout: true,
            },
            otel: {
              exporter: { "otlp-http": { endpoint: "http://localhost:4318" } },
            },
            responses_api_metadata: { tag: "selected" },
          },
        },
      }),
    );
    await writeFile(prompt, "CAPTURE_SYNTHETIC_CODEX_CONFIG");
    const executor = new CodexSdkWorkerExecutor({
      parentSandbox: trustedParentSandbox,
    });
    const environment = {
      CODEX_HOME: root,
      CODEX_SECURITY_CONFIG_PATH: configPath,
      CODEX_SECURITY_SCAN_DIR: scan,
      CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: deepPath,
    };
    for (const resumeThreadId of [undefined, "running"]) {
      const { exec, probe, config } = await launchWorker(
        executor,
        workerRequest(prompt, output, {
          resumeThreadId,
          attemptId: resumeThreadId ? "resumed" : "initial",
        }),
        environment,
      );
      assert.equal(exec.argv.includes("resume"), Boolean(resumeThreadId));
      assertFlagPair(exec.argv, "--cd", output);
      assertConfigOverrides(exec.argv, {
        model_instructions_file: path.join(root, "instructions.md"),
        model_catalog_json: path.join(scan, "model catalog.json"),
        experimental_compact_prompt_file: path.join(scan, "compact.md"),
        "agents.max_depth": 3,
        "features.view_image": false,
        "features.shell_tool": false,
        "features.unified_exec": false,
      });
      assert.equal(config.profile, undefined);
      assert.equal(config.profiles, undefined);
      assert.equal(config.model_reasoning_summary, "none");
      assert.deepEqual(config.skills, skills);
      assert.deepEqual(config.analytics, { enabled: true });
      assert.deepEqual(config.otel, {
        environment: "parent",
        exporter: {
          "otlp-http": {
            endpoint: "http://localhost:4318",
            headers: { "X-Scan": "parent" },
          },
        },
      });
      assert.partialDeepStrictEqual(config.responses_api_metadata, {
        operator: "root",
        tag: "selected",
      });
      assertWorkerSubagentPolicy(exec.argv, 0, codeMode);
      assertWorkerSubagentPolicy(probe.argv, 0, codeMode);
      assert.equal(exec.codexConfig, homeConfig);
      assert.equal(exec.deepConfigPath, deepPath);
    }
  });
}

export async function testWorkerSelectedProfileFiles() {
  await withWorkerFixture(
    async ({ root }, prompt) => {
      const home = path.join(
        root,
        process.platform === "win32" ? "codex home" : "codex home ",
      );
      await mkdir(home);
      const userConfig = `model = "home-model"
model_reasoning_effort = "medium"
model_provider = "synthetic"
[model_providers.synthetic.auth]
command = "./synthetic-auth"
refresh_interval_ms = 2000
`;
      await writeFile(path.join(home, "config.toml"), userConfig);
      const capture =
        "synthetic worker configuration fixture\nCAPTURE_SYNTHETIC_CODEX_CONFIG";
      await writeFile(prompt, capture + "\nInitial review");
      const futureModel = 'future-"model"\\模型';
      const futureEffort = 'future-provider-specific-"effort"\\強度\u007f';
      const metadata = {
        codex_security_surface: "sdk",
        codex_security_integration: "github_action",
        codex_security_package_version: "0.2.8",
        codex_security_plugin_version: "0.1.1",
        codex_security_provider: "custom",
        codex_security_operation_id: "operation",
        "team.tag": "literal",
        'quote"\\雪\u007f': 'value"\\雪\u007f',
      };
      const selected = {
        ...workerGitEnvironment(home),
        NODE_OPTIONS: "--stack-trace-limit=20",
        CODEX_API_KEY: "selected-header",
        CODEX_SQLITE_HOME: home,
        CODEX_BROWSER_USE_NODE_PATH: path.join(home, "browser node"),
        TMP: home,
      };
      await writeFile(selected.NODE_EXTRA_CA_CERTS, rootCertificates[0]!);
      const snapshot = {
        model_reasoning_summary: "concise",
        environment: selected,
        responses_api_metadata: {
          ...metadata,
          codex_security_attempt_id: "parent-attempt",
        },
      };
      const configurations = [
        {
          name: "operator",
          version: "9.9.1",
          parent: {},
          model: undefined,
          reasoningEffort: undefined,
        },
        {
          name: "snapshot",
          version: "9.9.2",
          parent: { model_reasoning_summary: "none" },
          model: futureModel,
          reasoningEffort: futureEffort,
          snapshot,
        },
      ];
      const workers = [];
      for (const scan of configurations) {
        const dir = path.join(root, scan.name);
        const plugin = path.join(dir, ".codex-plugin");
        const knowledge = path.join(dir, "knowledge");
        await mkdir(plugin, { recursive: true });
        await writeJson(path.join(plugin, "plugin.json"), {
          version: scan.version,
        });
        await mkdir(knowledge);
        await writeFile(path.join(knowledge, "architecture.txt"), scan.name);
        const configPath = path.join(dir, "parent.toml");
        const deepConfigPath = path.join(dir, "worker.toml");
        await writeFile(configPath, stringifyToml(scan.parent));
        await writeFile(
          deepConfigPath,
          stringifyToml({ worker_runtime: scan.snapshot ?? {} }),
        );
        const ambient = {
          ...workerGitEnvironment(dir),
          CODEX_HOME: home,
          CODEX_SECURITY_CONFIG_PATH: configPath,
          CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: deepConfigPath,
          CODEX_SECURITY_KNOWLEDGE_BASE: knowledge,
          CODEX_SECURITY_PLUGIN_ROOT: path.join(dir, "ambient-plugin"),
          CODEX_BROWSER_USE_NODE_PATH: path.join(dir, "browser node"),
          _CODEX_SECURITY_SDK_NODE_SEARCH_PATH: path.join(dir, "sdk node"),
          XDG_CACHE_HOME: path.join(dir, "cache "),
          PYTHON: path.join(dir, "selected venv", "python"),
          PYTHONIOENCODING: "utf-16-le",
          TEMP: dir,
          TMP: dir,
          CODEX_SQLITE_HOME: undefined,
          CODEX_API_KEY: undefined,
          OPENAI_API_KEY: undefined,
        };
        await writeFile(ambient.NODE_EXTRA_CA_CERTS, rootCertificates[0]!);
        const executor = new CodexSdkWorkerExecutor({
          model: scan.model,
          reasoningEffort: scan.reasoningEffort,
          parentSandbox: trustedParentSandbox,
          artifactContext: {
            repoRoot: root,
            pluginRoot: dir,
            scanId: scan.name,
          },
        });
        workers.push({ ...scan, dir, ambient, executor });
      }
      for (const resumed of [false, true]) {
        await Promise.all(
          workers.map(async (scan) => {
            const attemptId = scan.name + (resumed ? "-resume" : "-start");
            const resumeThreadId = resumed ? scan.name : undefined;
            const continuationPrompt = resumed
              ? capture + "\nPrevious findings"
              : undefined;
            const { result, exec, probe, config } = await launchWorker(
              scan.executor,
              workerRequest(prompt, scan.dir, {
                resumeThreadId,
                continuationPrompt,
                attemptId,
                artifactContext: { root: scan.dir, layout: "worker" },
              }),
              { ...scan.ambient, CODEX_SECURITY_SCAN_DIR: scan.dir },
            );
            const env = { ...scan.ambient, ...scan.snapshot?.environment };
            for (const [key, value] of Object.entries(env)) {
              assert.equal(exec.environment[key], value, key);
              assert.equal(probe.environment[key], value, key);
            }
            assert.equal(
              result.threadId,
              resumeThreadId ?? "fixture-thread-id",
            );
            assert.equal(probe.cwd, await realpath(scan.dir));
            assertFlagPair(exec.argv, "--cd", scan.dir);
            if (resumed) assertFlagPair(exec.argv, "resume", scan.name);
            else assert.ok(!exec.argv.includes("resume"));
            assert.equal(exec.stdin.includes("Initial review"), !resumed);
            assert.equal(exec.stdin.includes("Previous findings"), resumed);
            assert.ok(
              exec.stdin.includes(
                JSON.stringify(path.join(scan.dir, "skills")),
              ),
            );
            assert.ok(exec.stdin.includes("<skill-name>/SKILL.md"));
            assert.deepEqual(exec.knowledgeDocuments, {
              "architecture.txt": scan.name,
            });
            assert.equal(exec.codexConfig, userConfig);
            if (scan.model) assertFlagPair(exec.argv, "--model", scan.model);
            else assert.ok(!exec.argv.includes("--model"));
            assert.equal(config.model_reasoning_effort, scan.reasoningEffort);
            assert.ok(!exec.argv.includes("--cyber-access-program"));
            assert.equal(
              config.model_reasoning_summary,
              scan.snapshot?.model_reasoning_summary,
            );
            for (const name of [
              "model_provider",
              "model_providers",
              "model_instructions_file",
              "model_catalog_json",
              "experimental_compact_prompt_file",
              "otel",
              "analytics",
              "skills",
            ])
              assert.equal(config[name], undefined, name);
            assert.deepEqual(config.responses_api_metadata, {
              codex_security_surface: "plugin",
              codex_security_plugin_version: scan.version,
              codex_security_operation_id: scan.name,
              codex_security_attempt_id: attemptId,
              codex_security_command: "scan",
              codex_security_scan_mode: "deep",
              codex_security_worker_role: "discovery",
              ...(scan.snapshot && {
                ...metadata,
                codex_security_parent_attempt_id: "parent-attempt",
              }),
            });
            if (!resumed) {
              await writeFile(
                scan.ambient.CODEX_SECURITY_CONFIG_PATH,
                'model_reasoning_summary = "detailed"\n',
              );
              await writeFile(
                scan.ambient.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH,
                '[worker_runtime]\nmodel_provider = "changed"\n',
              );
            }
          }),
        );
      }
    },
    undefined,
    true,
    undefined,
  );
}

export async function testPrivateProviderSnapshot() {
  await withWorkerFixture(
    async ({ root, markerPath }, prompt, output) => {
      const provider = "synthetic.gateway";
      const privateProfile = stringifyToml({
        mcp_servers: {
          "profile.catalog": { url: "https://fixture.invalid/mcp" },
        },
        model_provider: provider,
        model_providers: {
          [provider]: {
            name: "Gateway",
            wire_api: "responses",
            requires_openai_auth: true,
            base_url: "https://gateway.example.test",
            env_key: "SYNTHETIC_GATEWAY_KEY",
            env_http_headers: {
              "X-Synthetic": "OPENAI_API_KEY",
              "X-Router": "OPENROUTER_API_KEY",
              "X-Other": "FIREWORKS_API_KEY",
            },
          },
          private: {
            name: "Private",
            wire_api: "responses",
            requires_openai_auth: false,
            experimental_bearer_token: "secret-bearer",
            auth: {
              command: "synthetic-auth",
              env: { CLIENT_SECRET: "secret-client" },
            },
          },
          public: { name: "Public", wire_api: "responses" },
        },
      });
      const inherited = {
        model_provider: provider,
        cli_auth_credentials_store: "ephemeral",
        forced_login_method: "chatgpt",
        forced_chatgpt_workspace_id: "workspace",
        openai_base_url: "https://api.example.test/v1",
        model_verbosity: "high",
        model_context_window: 64000,
        model_auto_compact_token_limit: 48000,
        sqlite_home: path.join(root, "sqlite"),
        windows: { sandbox: "elevated" },
        web_search: "cached",
        shell_environment_policy: {
          inherit: "none",
          set: { MARKER: "snapshot" },
        },
        analytics: { enabled: false },
        otel: {
          exporter: {
            "otlp-http": {
              tls: { "client-private-key": path.join(root, "client.key") },
            },
          },
        },
        skills: {
          config: [
            {
              path: path.join(root, "snapshot skill", "SKILL.md"),
              enabled: true,
            },
          ],
        },
        agents: {
          max_depth: 4,
          reviewer: { config_file: path.join(root, "reviewer.toml") },
        },
      };
      const credentials = {
        SYNTHETIC_GATEWAY_KEY: " secret-provider-key ",
        OPENAI_API_KEY: " secret-header\t",
        OPENROUTER_API_KEY: " secret-router-key ",
        FIREWORKS_API_KEY: " secret-fireworks-key ",
      };
      const runtime = {
        ...inherited,
        native_profile: "private",
        environment: credentials,
        features: {
          shell_tool: false,
          enable_fanout: true,
          multi_agent_v2: { enabled: true },
        },
      };
      const config = path.join(root, "parent.toml");
      const deep = path.join(root, "worker.toml");
      await writeFile(path.join(root, "private.config.toml"), privateProfile);
      await writeFile(config, "[features]\ngoals = true\nshell_tool = true\n");
      await writeFile(deep, stringifyToml({ worker_runtime: runtime }));
      await writeFile(prompt, "Review.");
      const executor = new CodexSdkWorkerExecutor({
        model: "private-model",
        parentSandbox: trustedParentSandbox,
      });
      const {
        exec,
        probe,
        providers,
        config: overrides,
      } = await launchWorker(
        executor,
        workerRequest(prompt, output, { subagents: 3 }),
        {
          CODEX_HOME: root,
          CODEX_SECURITY_CONFIG_PATH: config,
          CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: deep,
          CODEX_API_KEY: undefined,
          OPENAI_API_KEY: undefined,
          SYNTHETIC_GATEWAY_KEY: "ambient-provider-key",
          OPENROUTER_API_KEY: undefined,
          FIREWORKS_API_KEY: undefined,
        },
      );
      for (const child of [probe, exec]) {
        assert.partialDeepStrictEqual(child.environment, credentials);
        assert.equal(
          child.environment.CODEX_API_KEY,
          undefined,
          "a provider header must stay out of account authentication",
        );
        assert.doesNotMatch(
          child.argv.join(" "),
          /secret-(provider|header|router|fireworks|bearer|client)/,
        );
      }
      assert.deepEqual(providers, {
        [provider]: {
          name: "Gateway",
          wire_api: "responses",
          requires_openai_auth: true,
        },
        private: {
          name: "Private",
          wire_api: "responses",
          requires_openai_auth: false,
        },
        public: { name: "Public", wire_api: "responses" },
      });
      assertFlagPair(exec.argv, "--profile", "private");
      assertFlagPair(exec.argv, "--model", "private-model");
      assert.equal(exec.profileContents, privateProfile);
      assert.equal(overrides.model_providers, undefined);
      for (const [key, value] of Object.entries(inherited))
        assert.deepEqual(overrides[key], value, key);
      assert.equal(overrides["agents.max_threads"], 3);
      assert.deepEqual(overrides.features, {
        goals: true,
        shell_tool: false,
        enable_fanout: true,
        multi_agent_v2: {
          enabled: false,
          max_concurrent_threads_per_session: 4,
        },
      });
      await writeFile(
        deep,
        '[worker_runtime.environment]\nSYNTHETIC_GATEWAY_KEY = "changed"\n',
      );
      const restore = replaceEnvironment({
        CODEX_HOME: root,
        CODEX_SECURITY_CONFIG_PATH: config,
        CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: deep,
        CODEX_API_KEY: undefined,
        SYNTHETIC_GATEWAY_KEY: "changed-ambient",
        FAKE_CODEX_CAPTURE_VARIABLES: JSON.stringify([
          ...Object.keys(credentials),
          "CODEX_API_KEY",
        ]),
      });
      try {
        await executor.compareFindings(
          "Compare.",
          output,
          new AbortController().signal,
          { type: "object", properties: { reviews: { type: "array" } } },
        );
        const comparison = await readJson(markerPath);
        assert.deepEqual(comparison.environment, credentials);
        assertFlagPair(comparison.argv, "--profile", "private");
        const config = configFromArgs(comparison.argv);
        assert.equal(config.model_provider, provider);
        assert.equal(
          config.responses_api_metadata.codex_security_worker_role,
          "compare",
        );
        assert.deepEqual(config.mcp_servers["profile.catalog"], {
          enabled: false,
        });
      } finally {
        restore();
      }
    },
    undefined,
    true,
    { account: null, requiresOpenaiAuth: true },
  );
}

export async function testArtifactPolicy() {
  await withWorkerFixture(
    async ({ root, markerPath, preflightMarkerPath }, prompt, output) => {
      const home = path.join(root, "private [home]");
      const pluginRoot = path.join(root, "plugin");
      const sourceReadRoot = path.join(root, "private [source]");
      const sibling = path.join(home + "-sibling", "usage");
      const nested = path.join(home, "usage");
      const literal = '/repo/literal.key"\\雪\u007f';
      const parentSandbox = {
        ...trustedParentSandboxWithDenials,
        pluginReadRoot: pluginRoot,
        sourceReadRoot,
        filesystemDenies: [
          ...trustedParentSandboxWithDenials.filesystemDenies,
          sibling,
        ],
        literalFilesystemDenies: [
          ...trustedParentSandboxWithDenials.literalFilesystemDenies,
          home,
          literal,
        ],
      };
      const configPath = path.join(root, "parent.toml");
      await writeFile(
        configPath,
        stringifyToml({
          approval_policy: "on-request",
          default_permissions: "parent",
          permissions: { parent: { filesystem: { ":root": "write" } } },
          sandbox_mode: "danger-full-access",
          sandbox_workspace_write: { network_access: true },
          mcp_servers: { parent: { command: "parent-tool" } },
          projects: { [root]: { trust_level: "untrusted" } },
        }),
      );
      await writeFile(prompt, "worker");
      const pythonCommand = path.join(root, "helper venv", "python ");
      const executor = new CodexSdkWorkerExecutor({
        parentSandbox,
        artifactContext: {
          pluginRoot,
          repoRoot: root,
          scanId: "policy",
          pythonCommand,
        },
        deepScanConfig: {
          workers: 2,
          subagents: 0,
          stopAfterNoNew: 2,
          stopAfterConsecutiveErrors: 3,
          maxDiscoveryRuns: 9,
          maxTimeHours: 0.5,
        },
      });
      const restore = replaceEnvironment({
        CODEX_SECURITY_CONFIG_PATH: configPath,
        CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH: undefined,
        CODEX_SECURITY_PLUGIN_ROOT: "ambient-plugin",
        CODEX_SECURITY_PYTHON_COMMAND: "stale-python",
        FAKE_CODEX_CAPTURE_VARIABLES: JSON.stringify([
          "CODEX_SECURITY_PLUGIN_ROOT",
          "CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH",
        ]),
      });
      try {
        for (const usage of [nested, sibling]) {
          await executor.run(
            workerRequest(prompt, output, {
              workerUsageDirectory: usage,
              artifactContext: {
                root: output,
                layout: "worker",
                discoveryBoard: { root, author: "discovery-1" },
              },
            }),
          );
          const probe = await readJson(preflightMarkerPath);
          const request = await readJson(markerPath);
          for (const child of [probe, request]) {
            assert.equal(
              child.environment.CODEX_SECURITY_PLUGIN_ROOT,
              pluginRoot,
            );
            assert.equal(
              child.environment.CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH,
              request.deepConfigPath,
            );
            assertReadOnlyWorkerPolicy(child.argv);
            const config = configFromArgs(child.argv);
            for (const key of [
              "projects",
              "sandbox_mode",
              "sandbox_workspace_write",
              "permissions",
            ])
              assert.equal(config[key], undefined, key);
          }
          assert.deepEqual(
            { ...(parseToml(request.deepConfig).deep_scan as object) },
            {
              workers: 2,
              subagents: 0,
              stop_after_no_new: 2,
              stop_after_consecutive_errors: 3,
              max_discovery_runs: 9,
              max_time_hours: 0.5,
            },
          );
          await assert.rejects(readFile(request.deepConfigPath), {
            code: "ENOENT",
          });
          const filesystem: Record<string, unknown> = {
            ...deniedWorkerPermissionProfile.filesystem,
            [sourceReadRoot]: { ".": "read" },
            [pluginRoot]: { ".": "read" },
            [home]: { ".": "deny" },
            [literal]: "deny",
            [sibling]: "deny",
          };
          if (usage === nested && process.platform !== "linux")
            filesystem[nested] = { ".": "deny" };
          if (usage === sibling) {
            const volume = path.parse(sibling).root;
            filesystem[sibling] = { ".": "deny" };
            filesystem[volume] = {
              ...(filesystem[volume] as object),
              [sibling.slice(volume.length)]: "deny",
            };
          }
          assertWorkerPermissionProfile(request.argv, {
            ...deniedWorkerPermissionProfile,
            filesystem,
          });
          assert.ok(!parentSandbox.literalFilesystemDenies.includes(usage));
          const { mcp_servers } = configFromArgs(request.argv);
          assert.deepEqual(Object.keys(mcp_servers).sort(), [
            "codex-security",
            "cs_artifacts",
          ]);
          assert.equal(mcp_servers["codex-security"].enabled, false);
          assert.partialDeepStrictEqual(mcp_servers.cs_artifacts, {
            command: process.execPath,
            args: [
              path.join(pluginRoot, "mcp", "server.mjs"),
              "--artifact-writer",
              "--stdio",
            ],
            required: true,
            startup_timeout_sec: 180,
            tool_timeout_sec: 86400,
            env: {
              CODEX_SECURITY_PYTHON_COMMAND: pythonCommand,
              CODEX_SECURITY_PLUGIN_ROOT: pluginRoot,
              CODEX_SECURITY_ARTIFACT_LAYOUT: "worker",
              CODEX_SECURITY_DISCOVERY_BOARD_ROOT: root,
              CODEX_SECURITY_DISCOVERY_WORKER: "discovery-1",
            },
          });
        }
      } finally {
        restore();
      }
    },
    null,
  );
}
