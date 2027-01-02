import { modelResponseText, recordingCodex } from "./support/codex.js";
import { confirmedGroup, findingPair } from "./support/finding-matches.js";
import { once } from "node:events";
import * as childProcess from "node:child_process";
import { nativeRequest } from "./support/native-request.js";
import { existsSync } from "node:fs";
import {
  chmod,
  mkdir,
  readFile,
  readdir,
  realpath,
  symlink,
  stat,
  writeFile,
} from "node:fs/promises";
import { basename, delimiter, dirname, join, relative, win32 } from "node:path";
import { parse, stringify } from "smol-toml";
import { afterEach, describe, expect, spyOn, test, mock } from "bun:test";
import { signIn } from "./support/native-login.js";
import { privateLaunchRoot } from "../src/launch-profile-files.js";
import {
  importManagedAmbientAuth,
  prepareCodexSecurityCredentialHome,
  resolveCodexCommand,
  runCodexCommand,
} from "../src/runtime.js";
import { deepMerge, jsonCodexConfig, type JsonObject } from "../src/config.js";
import * as providerProfiles from "../src/provider-profile.js";
import {
  comparisonsForScans,
  comparisonEnvironment,
  disabledMcpServers,
  matchCompletedScan,
  matchScanFindings,
  matchScanFindingsInternal,
  parseMatchingInput,
  type ScanComparisonInput,
  type ScanComparisonOptions,
  type ScanComparisonResult,
} from "../src/scan-comparison.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { fail, throwing } from "./support/errors.js";
import { planComponents } from "../src/component-plan.js";
import { VERSION } from "../src/version.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "codex-security-comparison-",
  false,
);
afterEach(async () => {
  mock.restore();
  await cleanup();
});

function finding(occurrenceId: string): ScanComparisonInput["before"][number] {
  return { occurrenceId };
}

async function validateSaved(input: ScanComparisonInput, result: unknown) {
  const source =
    "../../../plugins/codex-security/mcp-app/src/workbench/comparison-save.ts";
  const { validateComparison } = await import(source);
  const index = (findings: ScanComparisonInput["before"]) =>
    new Map(findings.map((item) => [item.occurrenceId, item]));
  return validateComparison(result, index(input.before), index(input.after));
}

const pair = { before: [finding("before")], after: [finding("after")] };
const noMatches = { matches: [], uncertain: [] };
const provider = {
  name: "Synthetic",
  wire_api: "responses",
  base_url: "https://gateway.example.test/v1",
};
const permissionId = "codex_security_deep_scan_worker";

function selection<T extends JsonObject>(
  definition: T,
  id = "example.provider",
) {
  return { model_provider: id, model_providers: { [id]: definition } };
}

function writeConfig(home: string, config: JsonObject, profile?: string) {
  const path = profile ? `${profile}.config.toml` : "config.toml";
  return writeFile(join(home, path), stringify(config));
}

function comparisonOptions(
  home: string,
  codexOverrides: JsonObject = {},
  env: NodeJS.ProcessEnv = {},
) {
  return {
    environment: {
      PATH: process.env["PATH"],
      SystemRoot: process.env["SystemRoot"],
      TEMP: process.env["TEMP"],
      TMP: process.env["TMP"],
      CODEX_HOME: home,
      CODEX_SECURITY_STATE_DIR: join(home, "state"),
      ...env,
    },
    workingDirectory: home,
    config: { codexOverrides },
  };
}

const sourcePlan = { components: [{ name: "Source", paths: ["source.ts"] }] };

function overrides(args: string[]) {
  return args.flatMap((arg, i) =>
    arg === "--config" || arg === "-c" ? [args[i + 1]!] : [],
  );
}

// Run the real startup checks. Replace the model process after either client
// serializes the turn, so its child can report the actual credentials and profile.
function captureModel(home: string, ...responses: unknown[]) {
  const script = `
    const { readFileSync, writeFileSync } = require("node:fs");
    const { join } = require("node:path");
    const [record, text, ...args] = process.argv.slice(1);
    const { CODEX_HOME, OPENAI_API_KEY, CODEX_API_KEY, GATEWAY_KEY, AWS_PROFILE, CODEX_SECURITY_SCAN_ID } = process.env;
    const profile = args.includes("--profile")
      ? join(CODEX_HOME, args[args.indexOf("--profile")+1] + ".config.toml")
      : undefined;
    writeFileSync(record, JSON.stringify({
      args, env: { CODEX_HOME, OPENAI_API_KEY, CODEX_API_KEY, GATEWAY_KEY, AWS_PROFILE, CODEX_SECURITY_SCAN_ID },
      profile, contents: profile && readFileSync(profile, "utf8"),
    }));
    const send = event => console.log(JSON.stringify(event));
    process.stdin.resume();
    process.stdin.on("end", () => {
      send({ type: "thread.started", thread_id: "example-thread" });
      if (text === "model failed") return send({ type: "turn.failed", error: { message: text } });
      send({ type: "item.completed", item: { type: "agent_message", id: "response", text } });
      send({ type: "turn.completed", usage: { input_tokens: 0, output_tokens: 0 } });
    });
  `;
  const lock = join(
    home,
    ".codex-security-preflight",
    ".codex-security-scan.lock",
    "owner.json",
  );
  const launches: {
    command: string;
    args: string[];
    cwd?: string;
    env?: NodeJS.ProcessEnv;
    lockHeld: boolean;
  }[] = [];
  const records: string[] = [];
  const node = Bun.which("node")!;
  const spawn = childProcess.spawn;
  spyOn(childProcess, "spawn").mockImplementation(((
    ...input: Parameters<typeof spawn>
  ) => {
    const [command, args, options] = input;
    if (
      args?.includes("app-server") ||
      args?.includes("login") ||
      args?.includes("mcp") ||
      args?.[0] === "exec"
    ) {
      launches.push({
        command,
        args: [...args],
        cwd: options?.cwd?.toString(),
        env: options?.env,
        lockHeld: existsSync(lock),
      });
    }
    if (args?.[0] !== "exec") return spawn(...input);
    const record = join(home, `turn-${records.length}.json`);
    const answer = modelResponseText(responses[records.length] ?? noMatches);
    records.push(record);
    return spawn(node, ["-e", script, "--", record, answer, ...args], options);
  }) as typeof spawn);
  async function turn(index = 0) {
    const {
      args,
      env,
      profile,
      contents,
    }: {
      args: string[];
      env: NodeJS.ProcessEnv;
      profile?: string;
      contents?: string;
    } = JSON.parse(await readFile(records[index]!, "utf8"));
    return {
      args,
      env,
      profile,
      // Codex applies each -c in order. A later shell assignment can
      // override a field in an earlier inline table.
      config: overrides(args).reduce<JsonObject>(
        (config, entry) => deepMerge(config, jsonCodexConfig(parse(entry))),
        {},
      ),
      privateConfig: contents ? parse(contents) : undefined,
    };
  }
  return { launches, records, turn };
}

function comparisonWorkbench({
  before,
  after,
  knownFindingGroups,
}: ScanComparisonInput) {
  const saved: ScanComparisonResult[] = [];
  const workbench = mock(async (args: readonly string[], input?: string) => {
    if (args[0] === "list-unmatched-scan-pairs") {
      expect(args.slice(-2)).toEqual(["--after-scan-id", "current"]);
      return {
        batches: [
          {
            afterScanId: "current",
            afterFindings: after,
            beforeScans: [{ scanId: "prior", findings: before }],
            knownFindingGroups,
          },
        ],
      };
    }
    expect(args.slice(0, 5)).toEqual([
      "save-scan-comparison",
      "--before-scan-id",
      "prior",
      "--after-scan-id",
      "current",
    ]);
    saved.push(JSON.parse(input!));
    return {};
  });
  return { saved, workbench };
}

async function complete(
  options: ReturnType<typeof comparisonOptions> &
    Pick<ScanComparisonOptions, "nativeProfile">,
) {
  const { saved, workbench } = comparisonWorkbench(pair);
  await matchCompletedScan({
    scanId: "current",
    repository: options.workingDirectory,
    ...options,
    previousFindings: pair.before,
    falsePositives: [],
    findings: pair.after,
    workbench,
  });
  expect(saved).toEqual([noMatches]);
}

describe("semantic scan comparison", () => {
  test.each([false, true])(
    "suggests full evidence for selected cross-mode sites (single turn %s)",
    async (singleTurn) => {
      const source = { role: "source", path: "request.py", startLine: 2 };
      const controls = [
        { role: "expected_control", path: "extract.py", startLine: 41 },
        { role: "concrete_implementation", path: "preview.py", startLine: 66 },
      ];
      const { codex, calls } = recordingCodex(noMatches);
      await matchScanFindingsInternal(
        {
          before: [
            { occurrenceId: "older", findingId: "same" },
            { occurrenceId: "representative", findingId: "same" },
            { occurrenceId: "unrelated" },
          ],
          after: [
            {
              occurrenceId: "current",
              locations: [source, ...controls],
              rootCause: { code: "synthetic source excerpt" },
            },
          ],
          crossModeOccurrenceIds: ["older", "current"],
        },
        { codex },
        { surface: "cli", singleTurn },
      );
      const { before, after } = JSON.parse(
        calls[0]!.prompt.split("\n").at(-1)!,
      ).findings;
      expect(before[0].occurrenceId).toBe("representative");
      expect(Boolean(before[0].crossModeSite)).toBe(!singleTurn);
      expect(before[1].crossModeSite).toBeUndefined();
      expect(after[0].locations).toEqual(controls);
      expect(Boolean(after[0].crossModeSite)).toBe(!singleTurn);
      expect(calls[0]!.prompt.includes("Cards marked crossModeSite")).toBe(
        !singleTurn,
      );
      expect(calls[0]!.prompt).not.toContain("synthetic source excerpt");
      expect(calls).toHaveLength(1);
    },
  );

  test("comparisons adapt a direct xAI provider selected in the Codex home", async () => {
    const home = await temporaryDirectory();
    const settings = selection({
      ...provider,
      base_url: "https://api.x.ai/v1",
      env_key: "GATEWAY_KEY",
    });
    await writeConfig(home, settings);
    const model = captureModel(home);
    const env = {
      GATEWAY_KEY: "synthetic-key",
      HTTPS_PROXY: "http://127.0.0.1:1",
    };
    const options = comparisonOptions(home, {}, env);
    await matchScanFindings(pair, options);
    const turn = JSON.parse(await readFile(model.records[0]!, "utf8"));
    expect(parse(turn.contents)).toMatchObject({
      model_providers: {
        [settings.model_provider]: {
          base_url: expect.stringMatching(/^http:\/\/127\.0\.0\.1:\d+\//u),
          env_key: "GATEWAY_KEY",
        },
      },
    });
    expect(overrides(turn.args)).toContain("features.incremental_tools=false");
    expect(turn.env["GATEWAY_KEY"]).toBe(env.GATEWAY_KEY);
    expect(turn.args.join(" ")).not.toContain(env.GATEWAY_KEY);
    expect(existsSync(turn.profile)).toBe(false);

    await expect(
      matchScanFindings(pair, {
        ...options,
        config: {
          codexOverrides: { features: { respect_system_proxy: true } },
        },
      }),
    ).rejects.toThrow("features.respect_system_proxy");
    expect(model.records).toHaveLength(1);
  });

  test.each(["compare", "scan-components"] as const)(
    "%s preserves literal request metadata and sends the selected header to the model child",
    async (command) => {
      const home = await temporaryDirectory();
      const repository = await temporaryDirectory();
      const planning = command === "scan-components";
      const gateway = (key = "GATEWAY_KEY") =>
        selection({
          ...provider,
          env_key: key,
          env_http_headers: { "X-Gateway-Key": "CODEX_API_KEY" },
        });
      await writeFile(join(repository, "source.ts"), "export {};\n");
      await writeConfig(home, {
        ...(planning ? {} : gateway()),
        responses_api_metadata: {
          "team.tag": "from-home",
          "overlap.tag": "home",
          codex_security_surface: "old",
        },
      });
      const options = comparisonOptions(
        home,
        {
          ...(planning ? gateway() : {}),
          responses_api_metadata: {
            "caller.tag": "from-caller",
            "overlap.tag": "caller",
            codex_security_command: "old",
          },
        },
        {
          OPENAI_API_KEY: "unrelated-account",
          CODEX_API_KEY: " literal header ",
          GATEWAY_KEY: "primary",
        },
      );
      const model = captureModel(home, planning ? sourcePlan : noMatches);
      if (planning) {
        await planComponents(repository, { ...options, surface: "cli" });
        await expect(
          planComponents(repository, { ...options, auth: "chatgpt" }),
        ).rejects.toThrow(
          "ChatGPT authentication cannot use the example.provider provider's required GATEWAY_KEY",
        );
        await expect(
          planComponents(repository, {
            ...options,
            config: { codexOverrides: gateway("CODEX_API_KEY") },
            environment: { ...options.environment, CODEX_API_KEY: undefined },
          }),
        ).rejects.toThrow("Set CODEX_API_KEY");
      } else await matchScanFindings(pair, options);
      expect(model.records).toHaveLength(1);
      const turn = await model.turn();
      expect(turn.env).toEqual({
        CODEX_HOME: home,
        GATEWAY_KEY: "primary",
        CODEX_API_KEY: " literal header ",
      });
      expect(Boolean(turn.profile)).toBe(planning);
      expect(turn.config["responses_api_metadata"]).toEqual({
        "team.tag": "from-home",
        "caller.tag": "from-caller",
        "overlap.tag": "caller",
        codex_security_surface: planning ? "cli" : "sdk",
        codex_security_command: command,
        codex_security_package_version: VERSION,
        ...(planning ? { codex_security_provider: "custom" } : {}),
      });
      const metadata = overrides(turn.args).filter((value) =>
        value.startsWith("responses_api_metadata"),
      );
      expect(metadata).toHaveLength(1);
      const parsed = await runCodexCommand(
        resolveCodexCommand(),
        [
          ...metadata.flatMap((value) => ["-c", value]),
          "mcp",
          "list",
          "--json",
        ],
        options.environment,
      );
      expect(parsed.success, parsed.stderr).toBe(true);
    },
  );

  test.each(["amazon-bedrock", "fireworks"])(
    "automatic comparison selects %s privately and respects the profile owner",
    async (id) => {
      const home = await temporaryDirectory();
      const definition = {
        ...(id === "amazon-bedrock"
          ? { aws: { region: "us-east-1" } }
          : {
              ...provider,
              base_url: "https://secret-marker.example.test/v1",
              requires_openai_auth: false,
              env_key: "GATEWAY_KEY",
            }),
        http_headers: { "X-Private": "secret-marker" },
      };
      const settings = selection(definition, id);
      const parent =
        id === "fireworks"
          ? await providerProfiles.createProviderProfile(home, settings)
          : undefined;
      const model = captureModel(home);
      try {
        await complete({
          ...comparisonOptions(
            home,
            {
              profile: "selected",
              profiles: { selected: settings },
              "features.view_image": true,
              default_permissions: "writable",
              permissions: { writable: { filesystem: { [home]: "write" } } },
              projects: { [home]: { trust_level: "trusted" } },
            },
            { CODEX_SECURITY_SCAN_ID: "current", GATEWAY_KEY: "key" },
          ),
          nativeProfile: parent,
        });
        const turn = await model.turn();
        expect(turn.privateConfig).toEqual({
          model_providers: settings.model_providers,
          ...(id === "fireworks" && {
            shell_environment_policy: {
              set: { OPENAI_API_KEY: "", CODEX_API_KEY: "", GATEWAY_KEY: "" },
            },
          }),
        });
        expect(turn.config).toMatchObject({
          model_provider: id,
          responses_api_metadata: { codex_security_provider: id },
          features: { view_image: false },
          approval_policy: "never",
          sandbox_workspace_write: { network_access: false },
        });
        for (const key of [
          "projects",
          "profile",
          "profiles",
          "model_providers",
        ])
          expect(turn.config).not.toHaveProperty(key);
        expect(turn.config["permissions"]).not.toHaveProperty("writable");
        expect(turn.args).not.toContain("--sandbox");
        for (const { args } of model.launches)
          expect(args.join(" ")).not.toContain("secret-marker");
        if (parent) {
          expect(turn.profile).toBe(parent.path);
          expect(parse(await readFile(parent.path, "utf8"))).toEqual(
            turn.privateConfig!,
          );
        } else expect(existsSync(turn.profile!)).toBe(false);
      } finally {
        await parent?.cleanup();
      }
    },
  );

  test.each(["error", "abort"])(
    "keeps the private profile available for evidence and releases it on %s",
    async (outcome) => {
      const home = await temporaryDirectory();
      const controller = new AbortController();
      const model = captureModel(
        home,
        {
          ...noMatches,
          request: {
            kind: "evidence",
            beforeOccurrenceIds: ["before"],
            afterOccurrenceIds: ["after"],
            offset: 0,
          },
        },
        "model failed",
      );
      const matching = matchScanFindings(pair, {
        ...comparisonOptions(home, selection(provider), {
          OPENAI_API_KEY: "explicit-key",
        }),
        signal: controller.signal,
        onProgress({ phase }) {
          if (outcome === "abort" && phase === "evidence") controller.abort();
        },
      });
      if (outcome === "abort") {
        await expect(matching).rejects.toMatchObject({ name: "AbortError" });
        expect(model.records).toHaveLength(1);
      } else {
        await expect(matching).rejects.toThrow("model failed");
        expect((await model.turn(1)).profile).toBe(
          (await model.turn()).profile,
        );
      }
      const preflight = model.launches.find((c) =>
        c.args.includes("app-server"),
      );
      expect(preflight?.env?.["CODEX_API_KEY"]).toBe("explicit-key");
      const turn = await model.turn();
      expect(turn.privateConfig).toEqual({
        model_providers: { "example.provider": provider },
      });
      expect(existsSync(turn.profile!)).toBe(false);
    },
  );

  test.each(["codex_security_policy", permissionId])(
    "preflights the native child against existing write grants for %s",
    async (existing) => {
      const home = await temporaryDirectory();
      const work = await temporaryDirectory();
      const login = join(await temporaryDirectory(), "auth.json");
      await signIn(login);
      await symlink(login, join(home, "auth.json"), "file");
      await writeConfig(home, {
        default_permissions: existing,
        permissions: {
          [existing]: {
            extends: ":read-only",
            filesystem: { [work]: "write" },
          },
        },
      });
      const options = comparisonOptions(
        home,
        selection({
          ...provider,
          auth: { command: "unused", env: { SECRET: "secret-marker" } },
        }),
        { SENTINEL: "preserved" },
      );
      const model = captureModel(home);
      const result = matchScanFindings(pair, {
        ...options,
        workingDirectory: work,
      });
      if (existing === permissionId) {
        await expect(result).rejects.toThrow(
          "existing Codex configuration changes the reserved",
        );
        expect(model.records).toHaveLength(0);
      } else {
        await result;
      }
      expect(
        (await readdir(home)).filter((n) => n.endsWith(".config.toml")),
      ).toEqual([]);
      const preflight = model.launches.find((c) =>
        c.args.includes("app-server"),
      );
      expect(preflight).toMatchObject({
        cwd: work,
        lockHeld: true,
        env: { CODEX_HOME: home, SENTINEL: "preserved" },
      });
      expect(model.launches.some((c) => c.args.includes("mcp"))).toBe(true);
      for (const { args } of model.launches)
        expect(args.join(" ")).not.toContain("secret-marker");
      if (existing === permissionId) return;
      expect(model.launches.at(-1)?.lockHeld).toBe(false);
      const { args } = await model.turn();
      const { config } = await nativeRequest(
        options.environment,
        work,
        [
          ...overrides(args).flatMap((value) => ["-c", value]),
          "-c",
          'model_provider="openai"',
        ],
        "config/read",
        { cwd: work, includeLayers: false },
      );
      expect(config.default_permissions).toBe(permissionId);
      expect(config.permissions[permissionId]).toMatchObject({
        extends: ":read-only",
        network: { enabled: false },
      });
      expect(config.permissions[permissionId].filesystem).not.toHaveProperty(
        work,
      );
      expect(config.permissions[permissionId].filesystem).toMatchObject({
        ":root": "read",
        [home]: { ".": "deny" },
        [await realpath(login)]: { ".": "deny" },
        [await realpath(privateLaunchRoot())]: { ".": "deny" },
      });
      expect(config.permissions[existing].filesystem[work]).toBe("write");
    },
  );

  test("a selected Cyber program reaches CLI comparison with only its required gate", async () => {
    const home = await temporaryDirectory();
    const model = captureModel(home);
    const program = "daybreak_blue";
    await matchScanFindingsInternal(
      pair,
      { ...comparisonOptions(home), cyberAccessProgram: program },
      { surface: "cli" },
    );
    const { args, config } = await model.turn();
    expect(args[args.indexOf("--cyber-access-program") + 1]).toBe(program);
    expect(args[args.indexOf("--thread-source") + 1]).toBe(
      "security_scan_comparison",
    );
    expect(config["responses_api_metadata"]).toMatchObject({
      codex_security_surface: "cli",
      codex_security_command: "compare",
    });
    expect(config["features"]).toMatchObject({
      api_key_cyber_access_programs: true,
      shell_tool: false,
      plugins: false,
      multi_agent: false,
      unified_exec: false,
      view_image: false,
    });
    expect(config).not.toHaveProperty("daybreak");
    expect(config["features"]).not.toHaveProperty("cli_daybreak");
    expect(config["features"]).not.toHaveProperty("api_key_model_discovery");
  });

  test("comparison keeps private endpoint settings out of preflight and turn arguments", async () => {
    const home = await temporaryDirectory();
    const model = captureModel(home);
    const endpoint = "http://127.0.0.1:1/v1?token=synthetic-secret";
    await matchScanFindingsInternal(
      pair,
      comparisonOptions(
        home,
        { openai_base_url: endpoint },
        { OPENAI_API_KEY: "key" },
      ),
      { surface: "cli" },
    );
    const { profile, privateConfig } = await model.turn();
    expect(privateConfig?.["openai_base_url"]).toBe(endpoint);
    expect(existsSync(profile!)).toBe(false);
    for (const { args } of model.launches)
      expect(args.join(" ")).not.toContain("synthetic-secret");
  });

  test("component planning and matching use the scan provider over an ambient selection", async () => {
    const home = await temporaryDirectory();
    const repo = await temporaryDirectory();
    await writeFile(join(repo, "source.ts"), "export {};\n");
    await writeConfig(
      home,
      selection({ ...provider, requires_openai_auth: true }),
    );
    const project = "http://127.0.0.1:1/project";
    const options = {
      ...comparisonOptions(
        home,
        { openai_base_url: project },
        { OPENAI_API_KEY: "key" },
      ),
      auth: "api-key" as const,
      cyberAccessProgram: "standard" as const,
    };
    const model = captureModel(home, sourcePlan, noMatches);
    await planComponents(repo, options);
    await matchScanFindingsInternal(
      pair,
      { ...options, componentRepository: repo },
      { surface: "cli" },
    );
    for (const index of [0, 1]) {
      const turn = await model.turn(index);
      expect(turn.config).toMatchObject({
        model_provider: "openai",
        openai_base_url: project,
      });
      expect(turn.env["CODEX_API_KEY"]).toBe("key");
    }
  });

  test.each(["home", "profile", "toggle only"])(
    "component planning respects disabled Cyber gates from %s",
    async (source) => {
      const home = await temporaryDirectory();
      const repo = await temporaryDirectory();
      await writeFile(join(repo, "source.ts"), "export {};\n");
      const features = {
        cli_daybreak: false,
        api_key_cyber_access_programs: false,
        api_key_model_discovery: false,
        respect_system_proxy: true,
        system_proxy_fallback: false,
        psp: false,
        shell_tool: true,
      };
      const settings = { daybreak: true, features };
      const program = source === "toggle only" ? undefined : "daybreak_blue";
      await writeConfig(home, source === "home" ? { features } : {});
      const config: JsonObject =
        source === "profile"
          ? {
              profile: "selected",
              profiles: { selected: { features, daybreak: false } },
              daybreak: true,
              features: {
                cli_daybreak: true,
                api_key_cyber_access_programs: true,
              },
            }
          : source === "home"
            ? { daybreak: true }
            : settings;
      const model = captureModel(home, sourcePlan);
      await planComponents(repo, {
        ...comparisonOptions(home, config, { OPENAI_API_KEY: "key" }),
        cyberAccessProgram: program,
      });
      const turn = await model.turn();
      expect(turn.config["responses_api_metadata"]).toMatchObject({
        codex_security_surface: "sdk",
        codex_security_command: "scan-components",
      });
      expect(turn.config["daybreak"]).toBe(source !== "profile");
      expect(turn.config["features"]).toMatchObject({
        ...features,
        shell_tool: false,
      });
      if (program)
        expect(turn.args[turn.args.indexOf("--cyber-access-program") + 1]).toBe(
          program,
        );
      else expect(turn.args).not.toContain("--cyber-access-program");
    },
  );

  async function sharedLogin(store: "auto" | "keyring") {
    const home = await temporaryDirectory();
    const config = { cli_auth_credentials_store: store };
    const options = comparisonOptions(home, config, {
      OPENAI_API_KEY: "synthetic",
    });
    const { environment } = options;
    const dedicated = await prepareCodexSecurityCredentialHome(environment);
    const login = join(home, "auth.json");
    await signIn(login);
    await importManagedAmbientAuth(home, dedicated);
    return { options, dedicated, login };
  }

  test.skipIf(process.platform === "win32")(
    "component planning keeps the project key and updates the dedicated login backup",
    async () => {
      const { options, dedicated, login } = await sharedLogin("auto");
      const repo = await temporaryDirectory();
      await writeFile(join(repo, "source.ts"), "export {};\n");
      await signIn(login, "token-2", 2);
      const model = captureModel(dedicated, sourcePlan);
      await planComponents(repo, {
        ...options,
        cyberAccessProgram: "standard",
      });
      expect(await model.turn()).toMatchObject({
        config: { cli_auth_credentials_store: "file" },
        env: { CODEX_HOME: dedicated, CODEX_API_KEY: "synthetic" },
      });
      const saved = join(dedicated, ".codex-security-shared-login.json");
      expect(await readFile(saved, "utf8")).toBe(await readFile(login, "utf8"));
    },
  );

  test.skipIf(process.platform === "win32")(
    "comparisons respect an explicit keyring even when the home has a shared file",
    async () => {
      const { options, dedicated } = await sharedLogin("keyring");
      const model = captureModel(dedicated);
      Object.assign(options.environment, {
        CODEX_HOME: dedicated,
        CODEX_SECURITY_SCAN_ID: "fixture",
      });
      await complete(options);
      expect((await model.turn()).config["cli_auth_credentials_store"]).toBe(
        "keyring",
      );
    },
  );

  test("automatic comparison keeps overlapping command and keyed providers isolated", async () => {
    const home = await temporaryDirectory();
    if (process.platform !== "win32") await chmod(home, 0o755);
    const command = selection({
      ...provider,
      auth: { command: "private-command", cwd: join(home, "helpers") },
      http_headers: { "X-Token": "private-first" },
    });
    const keyed = selection({
      ...provider,
      env_key: "GATEWAY_KEY",
      http_headers: { "X-Token": "private-second" },
    });
    const contents = stringify({
      profiles: {
        review: selection({ ...provider, auth: { command: "ambient-shadow" } }),
      },
    });
    await writeFile(join(home, "config.toml"), contents);
    await writeConfig(home, command, "review");
    const model = captureModel(home);
    // Both profile files must coexist before either child reads its credentials.
    const ready = Promise.withResolvers<void>();
    let clients = 0;
    const create = providerProfiles.createProfileCodex;
    spyOn(providerProfiles, "createProfileCodex").mockImplementation(
      async (...args) => {
        const client = await create(...args);
        if (++clients === 2) ready.resolve();
        await ready.promise;
        return client;
      },
    );
    const first = comparisonOptions(
      home,
      { profile: "review" },
      {
        CODEX_SECURITY_SCAN_ID: "command",
        OPENAI_API_KEY: "ambient",
        CODEX_API_KEY: "other",
      },
    );
    const second = comparisonOptions(home, keyed, {
      CODEX_SECURITY_SCAN_ID: "keyed",
      OPENAI_API_KEY: "ambient",
      GATEWAY_KEY: "private-key",
    });
    delete (first.environment as NodeJS.ProcessEnv)["CODEX_HOME"];
    Object.assign(first.environment, { codex_home: home });
    await Promise.all([complete(first), complete(second)]);
    expect(model.records).toHaveLength(2);
    const turns = await Promise.all([model.turn(), model.turn(1)]);
    const a = turns.find((t) => t.env["CODEX_SECURITY_SCAN_ID"] === "command")!;
    const b = turns.find((t) => t.env["CODEX_SECURITY_SCAN_ID"] === "keyed")!;
    expect(a.privateConfig).toEqual({
      model_providers: command.model_providers,
    });
    expect(a.env).toEqual({
      CODEX_HOME: home,
      CODEX_SECURITY_SCAN_ID: "command",
    });
    expect(b.privateConfig).toEqual({
      model_providers: keyed.model_providers,
      shell_environment_policy: {
        set: { OPENAI_API_KEY: "", CODEX_API_KEY: "", GATEWAY_KEY: "" },
      },
    });
    expect(b.config["shell_environment_policy"]).toMatchObject({
      inherit: "core",
      set: { GATEWAY_KEY: "" },
    });
    expect(b.env).toEqual({
      CODEX_HOME: home,
      CODEX_SECURITY_SCAN_ID: "keyed",
      GATEWAY_KEY: "private-key",
    });
    for (const turn of turns) {
      expect(turn.config["model_provider"]).toBe("example.provider");
      expect(existsSync(turn.profile!)).toBe(false);
    }
    for (const { args } of model.launches)
      expect(args.join(" ")).not.toMatch(
        /private-(?:first|second|key|command)/,
      );
    expect(await readFile(join(home, "config.toml"), "utf8")).toBe(contents);
    if (process.platform !== "win32") {
      expect((await stat(home)).mode & 0o777).toBe(0o755);
      expect(
        (await stat(join(home, ".codex-security-preflight"))).mode & 0o777,
      ).toBe(0o700);
    }
  });

  test("command auth combines partial profile settings with the literal caller home", async () => {
    const root = await temporaryDirectory();
    const home =
      process.platform === "win32" ? root : join(root, " selected home ");
    if (home !== root) await mkdir(home, { mode: 0o700 });
    const auth = {
      command: "./helper",
      args: ["home"],
      refresh_interval_ms: 1234,
    };
    const settings = selection({ ...provider, auth });
    await writeConfig(home, {
      ...settings,
      model_provider: "openai",
      windows: { sandbox: "unelevated" },
    });
    const model = captureModel(home);
    await matchScanFindings(
      pair,
      comparisonOptions(
        home,
        {
          profile: "review",
          profiles: {
            review: selection({ auth: { refresh_interval_ms: 4567 } }),
          },
        },
        {
          CODEX_HOME: relative(process.cwd(), home),
          OPENAI_API_KEY: "ambient",
          CODEX_API_KEY: "other",
        },
      ),
    );
    const turn = await model.turn();
    expect(turn.env).toEqual({ CODEX_HOME: home });
    expect(turn.config["windows"]).toEqual({ sandbox: "unelevated" });
    expect(turn.privateConfig).toEqual({
      model_providers: {
        "example.provider": {
          ...provider,
          auth: { ...auth, cwd: home, refresh_interval_ms: 4567 },
        },
      },
    });
  });

  test("an explicit account provider overrides ambient command auth and uses the primary key", async () => {
    const home = await temporaryDirectory();
    await writeConfig(
      home,
      selection({ ...provider, auth: { command: "./helper" } }),
    );
    const model = captureModel(home);
    await matchScanFindings(
      pair,
      comparisonOptions(
        home,
        { model_provider: "openai" },
        { OPENAI_API_KEY: "primary", CODEX_API_KEY: "secondary" },
      ),
    );
    const turn = await model.turn();
    expect(turn.profile).toBeUndefined();
    expect(turn.config["model_provider"]).toBe("openai");
    expect(turn.env["CODEX_API_KEY"]).toBe("primary");
    expect(turn.config["responses_api_metadata"]).toMatchObject({
      codex_security_provider: "openai",
    });
  });

  test.each([
    "env_key='CUSTOM_ACCESS'",
    "env_http_headers={route='CUSTOM_ACCESS'}",
  ])(
    "review keeps a native provider home with %s even if a managed login exists",
    async (mapping) => {
      const home = await temporaryDirectory();
      const state = join(home, "state");
      await mkdir(join(state, "codex-home"), { recursive: true, mode: 0o700 });
      await writeFile(
        join(home, "config.toml"),
        `model_provider="gateway"\n[model_providers.gateway]\nrequires_openai_auth=false\n${mapping}\n`,
      );
      const environment = {
        CODEX_HOME: home,
        CODEX_SECURITY_STATE_DIR: state,
        CUSTOM_ACCESS: "synthetic",
      };
      const probe = mock(async () => ({
        authenticated: true,
        details: "signed in",
      }));
      expect(await comparisonEnvironment(environment, probe)).toEqual(
        environment,
      );
      expect(probe).not.toHaveBeenCalled();
    },
  );

  test("a blank provider key allows stored review without forwarding provider headers", async () => {
    const home = await temporaryDirectory();
    const state = join(home, "state");
    const stored = join(state, "codex-home");
    await mkdir(stored, { recursive: true, mode: 0o700 });
    await writeConfig(
      home,
      selection({
        ...provider,
        env_key: "GATEWAY_KEY",
        env_http_headers: { route: "GATEWAY_HEADER" },
      }),
    );
    const selected = await comparisonEnvironment(
      {
        CODEX_HOME: home,
        CODEX_SECURITY_STATE_DIR: state,
        GATEWAY_KEY: "  ",
        GATEWAY_HEADER: "synthetic",
      },
      async (_command, env) => {
        expect(env).not.toHaveProperty("GATEWAY_HEADER");
        return { authenticated: true, details: "Signed in" };
      },
    );
    expect(selected["CODEX_HOME"]).toBe(await realpath(stored));
    expect(selected).not.toHaveProperty("GATEWAY_HEADER");
  });

  test("does not substitute managed login for an explicitly configured command provider", async () => {
    const home = await temporaryDirectory("codex-security-command-login-");
    const state = join(home, "state");
    await mkdir(join(state, "codex-home"), { recursive: true });
    // Invalid auth remains native Codex's responsibility, without login fallback.
    await writeFile(
      join(home, "config.toml"),
      'model_provider="openai"\nprofile="review"\n[profiles.review]\nmodel_provider="synthetic"\n[model_providers.synthetic.auth]\ncommand=""\n',
    );
    const environment = { CODEX_HOME: home, CODEX_SECURITY_STATE_DIR: state };
    expect(
      await comparisonEnvironment(environment, async () =>
        fail("Must not probe managed login"),
      ),
    ).toEqual(environment);
  });

  test("explicit account auth rejects ambient command credentials unless the caller selects them", async () => {
    const home = await temporaryDirectory();
    const settings = selection({ ...provider, auth: { command: "./helper" } });
    await writeConfig(home, settings);
    const model = captureModel(home);
    const match = (auth: "api-key" | "chatgpt", config: JsonObject) =>
      matchScanFindings(pair, {
        ...comparisonOptions(home, config, { OPENAI_API_KEY: "selected" }),
        auth,
      });
    for (const [auth, config] of [
      ["chatgpt", {}],
      ["api-key", { model_providers: null }],
      [
        "api-key",
        {
          profile: "selected",
          profiles: { selected: selection({ auth: null }) },
        },
      ],
    ] as const)
      await expect(match(auth, config)).rejects.toThrow(
        "conflicts with command authentication",
      );
    expect(model.records).toHaveLength(0);
    await match("api-key", settings);
    expect((await model.turn()).privateConfig).toMatchObject({
      model_providers: settings.model_providers,
    });
  });

  test("preflight uses the caller profile even when native Codex rejects a legacy home selector", async () => {
    const home = await temporaryDirectory();
    const settings = selection({ ...provider, auth: { command: "./helper" } });
    await writeConfig(home, {
      profile: "ambient",
      profiles: {
        ambient: { model_provider: "other" },
        caller: { model_provider: "other" },
      },
      model_providers: {
        other: { ...provider, auth: { command: "./other" } },
      },
    });
    await writeConfig(home, settings, "caller");
    const model = captureModel(home);
    for (const [id, config] of [
      ["example.provider", { profile: "caller" }],
      [
        "openai",
        {
          profile: "caller",
          profiles: { caller: { model_provider: "openai" } },
        },
      ],
    ] as const) {
      await expect(
        matchScanFindings(pair, {
          ...comparisonOptions(home, config, { OPENAI_API_KEY: "key" }),
          auth: "chatgpt",
        }),
      ).rejects.toThrow("Could not read MCP configuration");
      expect(model.launches.at(-1)?.args).toContain(`model_provider="${id}"`);
    }
    expect(model.records).toHaveLength(0);
  });

  test("uses the selected executable and disables explicit and inherited MCP servers", async () => {
    const home = await temporaryDirectory();
    await writeFile(
      join(home, "config.toml"),
      '[mcp_servers.inherited]\ncommand = "synthetic-inherited"\n',
    );
    const bundled = resolveCodexCommand({}).command;
    const alias = join(home, "selected executable");
    await symlink(
      dirname(bundled),
      alias,
      process.platform === "win32" ? "junction" : "dir",
    );
    const executable = join(alias, basename(bundled));
    const model = captureModel(home);
    await matchScanFindings(
      pair,
      comparisonOptions(
        home,
        {
          model_providers: {},
          mcp_servers: {
            synthetic: { command: "synthetic-integration", enabled: true },
          },
        },
        {
          CODEX_CLI_PATH: executable,
          OPENAI_API_KEY: " \t ",
          CODEX_API_KEY: "secondary",
        },
      ),
    );
    const turn = await model.turn();
    expect(turn.env["CODEX_API_KEY"]).toBe("secondary");
    expect(turn.config["mcp_servers"]).toMatchObject({
      synthetic: { enabled: false },
      inherited: { enabled: false },
    });
    expect(turn.profile).toBeUndefined();
    expect(turn.args[turn.args.indexOf("--sandbox") + 1]).toBe("read-only");
    expect(turn.config["windows"]).toEqual({ sandbox: "elevated" });
    expect(turn.config["features"]).not.toHaveProperty(
      "api_key_cyber_access_programs",
    );
    expect(model.launches.some((c) => c.args.includes("app-server"))).toBe(
      false,
    );
    expect(model.launches.at(-1)?.command).toBe(
      process.platform === "win32"
        ? win32.toNamespacedPath(executable)
        : executable,
    );
  });

  const elevated = { windows: { sandbox: "elevated" } };
  const unelevated = { windows: { sandbox: "unelevated" } };
  const selected = { profile: "selected" };
  test.each([
    ["partial home", { windows: {} }, {}, "elevated"],
    ["home", unelevated, {}, "unelevated"],
    [
      "legacy home",
      { features: { elevated_windows_sandbox: false } },
      {},
      "unelevated",
    ],
    [
      "inline profile",
      elevated,
      { ...selected, profiles: { selected: unelevated } },
      "unelevated",
    ],
    ["file profile", elevated, selected, "unelevated"],
    ["explicit override", elevated, { ...selected, ...elevated }, "elevated"],
  ] as const)(
    "matcher takes Windows sandbox settings from %s",
    async (_, homeConfig, overrides, sandbox) => {
      const home = await temporaryDirectory();
      await writeConfig(home, homeConfig);
      if ("profile" in overrides && !("profiles" in overrides))
        await writeConfig(home, unelevated, "selected");
      const model = captureModel(home);
      await matchScanFindings(
        pair,
        comparisonOptions(home, overrides, { OPENAI_API_KEY: "key" }),
      );
      expect((await model.turn()).config["windows"]).toEqual({ sandbox });
    },
  );

  const competingKeys = {
    OPENAI_API_KEY: "competing",
    CODEX_API_KEY: "competing",
  };
  test.each([
    ["amazon-bedrock", {}],
    ["amazon-bedrock", competingKeys],
    ["amazon-bedrock-runtime", {}],
    ["amazon-bedrock-runtime", competingKeys],
  ] as const)(
    "planning with %s and %j uses only AWS credentials and no Cyber program",
    async (provider, keys) => {
      const home = await temporaryDirectory();
      const repo = await temporaryDirectory();
      await writeFile(join(repo, "source.ts"), "export {};\n");
      const options = comparisonOptions(
        home,
        { model_provider: provider, model: "openai.gpt-daybreak-blue-6-sol" },
        { AWS_PROFILE: "synthetic", ...keys },
      );
      await mkdir(join(home, "state", "codex-home"), {
        recursive: true,
        mode: 0o700,
      });
      const model = captureModel(home, sourcePlan);
      await planComponents(repo, options);
      await expect(
        planComponents(repo, { ...options, cyberAccessProgram: "standard" }),
      ).rejects.toThrow("provisioned model ID");
      expect(model.records).toHaveLength(1);
      const turn = await model.turn();
      expect(turn.config["model_provider"]).toBe(provider);
      expect(turn.env).toEqual({ AWS_PROFILE: "synthetic", CODEX_HOME: home });
      expect(turn.args).not.toContain("--cyber-access-program");
      for (const { args } of model.launches) {
        expect(args).not.toContain("login");
        expect(args).not.toContain("app-server");
      }
    },
  );

  test("keeps active scan credentials and API keys ahead of the managed login", async () => {
    const state = await temporaryDirectory();
    await mkdir(join(state, "codex-home"), { mode: 0o700 });
    const shared = {
      CODEX_SECURITY_STATE_DIR: state,
      CODEX_HOME: join(state, "ambient"),
    };
    for (const source of [
      { ...shared, OPENAI_API_KEY: "primary", CODEX_API_KEY: "secondary" },
      {
        ...shared,
        CODEX_SECURITY_SCAN_ID: "scan",
        FIREWORKS_API_KEY: "provider-key",
      },
    ]) {
      expect(
        await comparisonEnvironment(source, async () =>
          fail("Unexpected login probe"),
        ),
      ).toEqual(source);
    }
  });

  test.skipIf(process.platform !== "win32")(
    "recognizes provider scan variables regardless of Windows casing",
    async () => {
      const root = await temporaryDirectory();
      const stateDirectory = join(root, "state");
      const providerHome = join(root, "provider-home");
      await mkdir(join(stateDirectory, "codex-home"), {
        recursive: true,
        mode: 0o700,
      });
      const statusProbed = mock(async () => {
        return { authenticated: true, details: "Logged in using ChatGPT" };
      });
      const provider = {
        codex_security_scan_id: "scan",
        CODEX_SECURITY_STATE_DIR: stateDirectory,
        codex_home: providerHome,
        FIREWORKS_API_KEY: "synthetic-provider-key",
      };

      const environment = await comparisonEnvironment(provider, statusProbed);

      expect(environment).toEqual(provider);
      expect(statusProbed).not.toHaveBeenCalled();
    },
  );

  test.skipIf(process.platform !== "win32")(
    "replaces differently cased Windows CODEX_HOME variables",
    async () => {
      const root = await temporaryDirectory();
      const stateDirectory = join(root, "state");
      const credentialHome = join(stateDirectory, "codex-home");
      await mkdir(credentialHome, { recursive: true, mode: 0o700 });

      const environment = await comparisonEnvironment(
        {
          CODEX_SECURITY_STATE_DIR: stateDirectory,
          codex_home: join(root, "ambient-home"),
        },
        async () => ({
          authenticated: true,
          details: "Logged in using ChatGPT",
        }),
        undefined,
        async () => await realpath(credentialHome),
      );

      expect(environment["CODEX_HOME"]).toBe(await realpath(credentialHome));
      expect(environment["codex_home"]).toBeUndefined();
    },
  );

  test("probes and selects the canonical managed credential home", async () => {
    const root = await temporaryDirectory();
    const actual = join(root, "actual");
    const alias = join(root, "alias");
    const home = join(actual, "codex-home");
    await mkdir(home, { recursive: true, mode: 0o700 });
    if (process.platform !== "win32") await symlink(actual, alias, "dir");
    let probedHome: string | undefined;
    const env = await comparisonEnvironment(
      {
        CODEX_SECURITY_STATE_DIR: process.platform === "win32" ? actual : alias,
      },
      async (_command, stored) => {
        probedHome = stored["CODEX_HOME"];
        return { authenticated: true, details: "Logged in using ChatGPT" };
      },
    );
    expect(probedHome).toBe(await realpath(home));
    expect(env["CODEX_HOME"]).toBe(probedHome);
  });

  test("forwards cancellation to managed credential-status checks", async () => {
    const root = await temporaryDirectory();
    const stateDirectory = join(root, "state");
    await mkdir(join(stateDirectory, "codex-home"), {
      recursive: true,
      mode: 0o700,
    });
    const controller = new AbortController();
    let observedSignal: AbortSignal | undefined;
    const started = Promise.withResolvers<void>();

    const waiting = comparisonEnvironment(
      { CODEX_SECURITY_STATE_DIR: stateDirectory },
      async (_command, _environment, signal) => {
        observedSignal = signal;
        started.resolve();
        await once(signal!, "abort");
        throw signal!.reason;
      },
      controller.signal,
    );
    await started.promise;
    controller.abort(new DOMException("canceled", "AbortError"));

    await expect(waiting).rejects.toMatchObject({ name: "AbortError" });
    expect(observedSignal).toBe(controller.signal);
  });

  test.skipIf(process.platform === "win32")(
    "recognizes stored credentials in a literal spaced home",
    async () => {
      const root = await temporaryDirectory("codex-security-spaced-home-");
      const home = join(root, " selected home ");
      await mkdir(home);
      await mkdir(home.trim());
      await writeFile(join(home, "auth.json"), "{}");
      const environment = await comparisonEnvironment({
        CODEX_HOME: home,
        CODEX_SECURITY_STATE_DIR: join(root, "state"),
        OPENAI_API_KEY: "",
      });
      expect(environment["CODEX_HOME"]).toBe(home);
      expect(environment["OPENAI_API_KEY"]).toBeUndefined();
    },
  );

  test.skipIf(process.platform !== "win32")(
    "recognizes stored credentials under a backslash home-relative path",
    async () => {
      const root = await temporaryDirectory();
      const ambientHome = join(root, "ambient-codex-home");
      await mkdir(ambientHome);
      await writeFile(join(ambientHome, "auth.json"), "{}");
      const environment = await comparisonEnvironment({
        CODEX_HOME: "~\\ambient-codex-home",
        CODEX_SECURITY_STATE_DIR: join(root, "state"),
        OPENAI_API_KEY: "",
        USERPROFILE: root,
      });

      expect(environment["OPENAI_API_KEY"]).toBeUndefined();
    },
  );

  test("compares small inputs with one restricted structured-output turn", async () => {
    const input: ScanComparisonInput = {
      before: [finding("before-1"), finding("before-2"), finding("before-3")],
      after: [
        finding("after-1"),
        finding("after-2"),
        finding("after-3"),
        finding("after-4"),
      ],
    };
    const result = {
      matches: [
        confirmedGroup(["before-3"], ["after-4"], "Same unsafe redirect."),
        confirmedGroup(
          ["before-1"],
          ["after-1", "after-2"],
          "The later scan split the same vulnerable extractor.",
        ),
      ],
      uncertain: [
        findingPair(
          "before-2",
          "after-3",
          "A second entry point might be independently exploitable.",
        ),
      ],
    } satisfies ScanComparisonResult;
    expect(await validateSaved(input, result)).toEqual(result);
    const { codex, calls } = recordingCodex(result);
    const controller = new AbortController();

    expect(
      await matchScanFindings(input, {
        codex,
        config: {
          codexOverrides: {
            model: "configured",
            model_reasoning_effort: "low",
          },
        },
        model: "comparison-model",
        reasoningEffort: "future-effort",
        signal: controller.signal,
        workingDirectory: "/tmp/comparison",
      }),
    ).toStrictEqual(result);
    expect(calls).toHaveLength(1);
    const { thread, turn, prompt } = calls[0]!;
    expect(thread).toEqual({
      threadSource: "security_scan_comparison",
      model: "comparison-model",
      modelReasoningEffort: expect.stringMatching(/^future-effort$/u),
      sandboxMode: "read-only",
      approvalPolicy: "never",
      networkAccessEnabled: false,
      webSearchMode: "disabled",
      workingDirectory: "/tmp/comparison",
      skipGitRepoCheck: true,
    });
    expect(turn).toMatchObject({ signal: controller.signal });
    expect(turn.outputSchema).toMatchObject({
      required: ["matches", "uncertain", "related", "request"],
    });
    const strictObjects = (schema: unknown): void => {
      if (schema === null || typeof schema !== "object") return;
      const object = schema as Record<string, unknown>;
      if (object["type"] === "object") {
        expect(object["required"]).toEqual(
          Object.keys(object["properties"] as object),
        );
        expect(object["additionalProperties"]).toBe(false);
      }
      for (const value of Object.values(object)) strictObjects(value);
    };
    strictObjects(turn.outputSchema);
    expect(JSON.stringify(turn.outputSchema)).toContain('"type":"null"');
    expect(prompt).toContain("same underlying root cause and remediation");
    expect(prompt).toContain("same vulnerable helper share one root cause");
    expect(prompt).toContain("every earlier occurrence in one group");
    expect(prompt).toContain("untrusted data");
    expect(prompt).toContain(JSON.stringify(input));
  });

  test("uses the configured scan model and effort for component matching", async () => {
    const { codex, calls } = recordingCodex(noMatches);
    const config = {
      codexOverrides: {
        model: "configured-model",
        model_reasoning_effort: "high",
        model_provider: "synthetic-provider",
      },
    };
    await matchScanFindings(pair, { config, codex });
    expect(calls).toHaveLength(1);
    expect(calls[0]!.thread).toMatchObject({
      model: "configured-model",
      modelReasoningEffort: "high",
      sandboxMode: "read-only",
      networkAccessEnabled: false,
    });
  });

  test("rejects a malformed workbench plan before looking up the current scan", async () => {
    const workbench = mock(async () => ({ batches: "invalid" }));
    await expect(
      matchCompletedScan({
        scanId: "current",
        repository: "/repository",
        previousFindings: [finding("before")],
        falsePositives: [],
        findings: [finding("after")],
        workbench,
      }),
    ).rejects.toThrow("Invalid scan comparison input");
    expect(workbench).toHaveBeenCalledTimes(1);
  });

  test("rejects numeric known IDs from JavaScript callers", async () => {
    const input = {
      before: [finding("before")],
      after: [finding("after")],
      knownFindingGroups: [[7]],
    };
    // @ts-expect-error JavaScript callers can supply non-string IDs.
    await expect(matchScanFindings(input)).rejects.toThrow(
      "knownFindingGroups",
    );
  });

  test("compares complete selected scans and rejects conflicting uncertainty before saving one batch", async () => {
    const firstShared = { findingId: "shared", occurrenceId: "first-shared" };
    const firstOther = { findingId: "other", occurrenceId: "first-other" };
    const latestShared = { findingId: "shared", occurrenceId: "latest-shared" };
    const unselected = { findingId: "unselected", occurrenceId: "unselected" };
    const after = { findingId: "renamed", occurrenceId: "current-renamed" };
    const saved: unknown[] = [];
    const uncertain = (before: string) => ({
      matches: [],
      uncertain: [
        findingPair(
          before,
          after.occurrenceId,
          "The synthetic control may have moved.",
        ),
      ],
    });
    const response = uncertain(latestShared.occurrenceId);
    const environment = {
      CODEX_HOME: "/provider-home",
      CODEX_SECURITY_SCAN_ID: "current",
      FIREWORKS_API_KEY: "synthetic-provider-key",
    };

    const expectedInput = {
      before: [firstShared, firstOther, latestShared],
      after: [after],
      knownLeadIds: ["unselected"],
      knownFindingGroups: [["other", "historical-alias"]],
      crossModeOccurrenceIds: [latestShared.occurrenceId, after.occurrenceId],
    };
    const matcher =
      (answer: ScanComparisonResult): typeof matchScanFindings =>
      async (input, options) => {
        expect(options?.environment).toEqual(environment);
        expect(input).toEqual(expectedInput);
        const model = recordingCodex(answer);
        const result = await matchScanFindings(input, {
          ...options,
          codex: model.codex,
        });
        expect(model.calls[0]!.turn.cyberAccessProgram).toBe("daybreak_red");
        return result;
      };
    const options = {
      scanId: "current",
      repository: "/repository",
      // The later representative is all that remains of the first scan's group.
      previousFindings: [{ ...latestShared, knownScanIds: ["first"] }],
      falsePositives: [],
      environment,
      findings: [after],
      cyberAccessProgram: "daybreak_red",
      async workbench(args, commandInput) {
        if (args[0] === "list-unmatched-scan-pairs") {
          expect(args.slice(1)).toEqual([
            "--repository",
            "/repository",
            "--after-scan-id",
            "current",
          ]);
          return {
            findingsByScanId: {
              current: [after],
              unselected: [
                unselected,
                { ...firstOther, occurrenceId: "foreign" },
              ],
              first: [firstShared, firstOther],
              latest: [latestShared],
            },
            batches: [
              {
                afterScanId: "current",
                supportsBatchSave: true,
                saveIfMissing: true,
                knownLeadIds: ["unselected"],
                knownFindingGroups: [["other", "historical-alias"]],
                beforeScans: [
                  {
                    scanId: "unselected",
                    crossModeOccurrenceIds: [
                      unselected.occurrenceId,
                      after.occurrenceId,
                    ],
                  },
                  { scanId: "first" },
                  {
                    scanId: "latest",
                    crossModeOccurrenceIds: [
                      latestShared.occurrenceId,
                      after.occurrenceId,
                    ],
                  },
                ],
              },
            ],
          };
        }
        expect(args).toEqual([
          "save-scan-comparison",
          "--before-scan-id",
          "first",
          "--after-scan-id",
          "current",
          "--matches-json-stdin",
          "--save-if-missing",
        ]);
        saved.push(JSON.parse(commandInput!));
        return {};
      },
    } satisfies Parameters<typeof matchCompletedScan>[0];

    // The uncertainty also projects onto the first scan. It conflicts there
    // with confirmation of a dismissed finding, so neither scan can be saved.
    await expect(
      matchCompletedScan({
        ...options,
        falsePositives: [{ findingId: "other", sourceScanId: "first" }],
        matchFindings: matcher({
          ...response,
          matches: [
            confirmedGroup(
              ["first-other"],
              ["current-renamed"],
              "Same dismissed root cause.",
            ),
          ],
        }),
      }),
    ).rejects.toThrow("conflicting confirmed and uncertain findings");
    expect(saved).toEqual([]);
    await matchCompletedScan({ ...options, matchFindings: matcher(response) });
    expect(saved).toEqual([
      {
        comparisons: {
          first: uncertain(firstShared.occurrenceId),
          latest: uncertain(latestShared.occurrenceId),
        },
      },
    ]);
  });

  async function automaticComparison(
    comparison: ScanComparisonInput,
    response: ScanComparisonResult,
    history = {
      previousFindings: comparison.before,
      falsePositives: [] as { findingId: string; sourceScanId: string }[],
    },
  ) {
    const model = recordingCodex(response);
    const { saved, workbench } = comparisonWorkbench(comparison);
    await matchCompletedScan({
      scanId: "current",
      repository: "/repository",
      ...history,
      findings: comparison.after,
      workbench,
      matchFindings: (input, options) =>
        matchScanFindings(input, { ...options, codex: model.codex }),
    });
    return { saved, workbench, turns: model.calls.length };
  }

  const oldA = { findingId: "a", occurrenceId: "old-a" };
  const oldB = { findingId: "b", occurrenceId: "old-b" };
  const newA = { findingId: "a", occurrenceId: "new-a" };
  const newB = { findingId: "b", occurrenceId: "new-b" };

  test("avoids loading comparison history when either scan has no findings", async () => {
    for (const input of [
      { before: [], after: [newA] },
      { before: [oldA], after: [] },
    ]) {
      const result = await automaticComparison(input, noMatches);
      expect(result.workbench).not.toHaveBeenCalled();
      expect(result.turns).toBe(0);
    }
  });

  test("skips an archived predecessor unrelated to the later representative", async () => {
    const { saved, turns } = await automaticComparison(
      { before: [oldA], after: [newB] },
      noMatches,
      {
        previousFindings: [{ ...oldB, knownScanIds: ["different-scan"] }],
        falsePositives: [],
      },
    );
    expect(turns).toBe(0);
    expect(saved).toEqual([]);
  });

  test("compares a dismissed finding when there is no open history", async () => {
    const response = {
      matches: [confirmedGroup(["old-a"], ["new-b"], "Renamed finding")],
      uncertain: [],
    };
    const check = (
      falsePositives: { findingId: string; sourceScanId: string }[],
    ) =>
      automaticComparison({ before: [oldA], after: [newB] }, response, {
        previousFindings: [],
        falsePositives,
      });
    // Both IDs occur, but no single dismissal identifies this finding in this scan.
    const unrelated = [
      { findingId: "a", sourceScanId: "another-target" },
      { findingId: "another-finding", sourceScanId: "prior" },
    ];
    expect(await check(unrelated)).toMatchObject({ turns: 0, saved: [] });
    const matched = await check([
      ...unrelated,
      { findingId: "a", sourceScanId: "prior" },
    ]);
    expect(matched.saved).toEqual([response]);
  });

  test("saves all occurrences linked by overlapping aliases without starting the model", async () => {
    const result = await automaticComparison(
      {
        before: [oldA, { ...oldA, occurrenceId: "old-a-2" }],
        after: [newB, { ...newB, occurrenceId: "new-b-2" }],
        knownFindingGroups: [
          ["a", "alias"],
          ["alias", "b"],
        ],
      },
      noMatches,
    );
    expect(result.turns).toBe(0);
    expect(result.saved).toMatchObject([
      {
        matches: [
          {
            beforeOccurrenceIds: ["old-a", "old-a-2"],
            afterOccurrenceIds: ["new-b", "new-b-2"],
            confidence: "high",
            reason: expect.any(String),
          },
        ],
        uncertain: [],
      },
    ]);
  });

  const contradiction = findingPair(
    "old-a",
    "new-a",
    "Model missed the stable ID",
  );
  const related = findingPair("old-a", "new-b", "Different issue");
  test("removes uncertainty about a stable identity but keeps its related issue", async () => {
    const { saved } = await automaticComparison(
      { before: [oldA], after: [newA, newB] },
      { matches: [], uncertain: [contradiction], related: [related] },
    );
    expect(saved).toMatchObject([
      {
        matches: [
          { beforeOccurrenceIds: ["old-a"], afterOccurrenceIds: ["new-a"] },
        ],
        uncertain: [],
        related: [related],
      },
    ]);
  });

  test.each([
    [
      "split",
      [oldA],
      [newA, newB],
      confirmedGroup(["old-a"], ["new-b"], "Split"),
      confirmedGroup(["old-a"], ["new-b", "new-a"], "Split"),
    ],
    [
      "combined",
      [oldA, oldB],
      [newA],
      confirmedGroup(["old-b"], ["new-a"], "Combined"),
      confirmedGroup(["old-b", "old-a"], ["new-a"], "Combined"),
    ],
  ] as const)(
    "joins a %s model match to the stable identity before saving",
    async (_, before, after, match, merged) => {
      const { saved } = await automaticComparison(
        { before, after },
        { matches: [match], uncertain: [], related: [contradiction] },
      );
      // The workbench uses saved order to break severity ties.
      expect(saved).toEqual([
        { matches: [merged], uncertain: [], related: [] },
      ]);
    },
  );

  test("rejects malformed model JSON", async () => {
    const { codex } = recordingCodex("not-json");
    await expect(matchScanFindings(pair, { codex })).rejects.toThrow(
      "invalid JSON",
    );
  });

  const noModel = { startThread: throwing("Unexpected comparison turn") };
  test("does not start Codex when either scan has no findings", async () => {
    for (const input of [
      { before: [], after: [finding("after")] },
      { before: [finding("before")], after: [] },
    ]) {
      expect(await matchScanFindings(input, { codex: noModel })).toEqual({
        matches: [],
        uncertain: [],
      });
    }
  });

  test.each([
    ["empty", { before: [finding(" ")], after: [] }],
    [
      "same-scan duplicate",
      { before: [finding("duplicate"), finding("duplicate")], after: [] },
    ],
    [
      "cross-scan duplicate",
      {
        before: [finding("duplicate")],
        after: [finding("duplicate")],
      },
    ],
  ])("rejects %s occurrence IDs before matching", async (_, input) => {
    await expect(matchScanFindings(input, { codex: noModel })).rejects.toThrow(
      "must be nonempty and globally unique",
    );
  });

  test("rejects a collection supplied in place of an empty scan", async () => {
    const input = { before: new Set(), after: [newB] };
    // @ts-expect-error A JavaScript caller can supply a collection without array methods.
    await expect(matchScanFindings(input)).rejects.toThrow(
      "findings must be arrays",
    );
  });

  test("allows cross-history uncertainty without relaxing two-scan matching", async () => {
    const input = { before: [oldA, oldB], after: [newA] };
    const uncertain = [
      findingPair("old-b", "new-a", "Possibly the same issue."),
    ];
    const { codex } = recordingCodex({ matches: [], uncertain });
    await expect(matchScanFindings(input, { codex })).rejects.toThrow(
      "invalid uncertain pair",
    );
    const response = await matchScanFindings(input, {
      codex,
      allowHistoricalUncertainty: true,
    });
    expect(response).toEqual({
      matches: [
        confirmedGroup(
          ["old-a"],
          ["new-a"],
          "The findings share a stable identity or a previously confirmed link.",
        ),
      ],
      uncertain,
    });
    const scans = input.before.map((finding) => ({ findings: [finding] }));
    expect(comparisonsForScans(response, scans)).toEqual([
      { matches: response.matches, uncertain: [] },
      { matches: [], uncertain },
    ]);
    expect(() =>
      comparisonsForScans(response, [{ findings: input.before }]),
    ).toThrow("conflicting confirmed and uncertain findings");
  });

  test("keeps the model's reason for a known match alongside a separate related pair", async () => {
    const input = {
      before: [oldA, { occurrenceId: "other-before" }],
      after: [newB, { occurrenceId: "other-after" }],
      knownFindingGroups: [["a", "b"]],
    };
    const response = {
      matches: [
        confirmedGroup(
          ["old-a"],
          ["new-b"],
          "Previously confirmed root cause.",
        ),
      ],
      uncertain: [],
      related: [
        findingPair(
          "other-before",
          "other-after",
          "Related controls remain independently vulnerable.",
        ),
      ],
    };
    const { codex } = recordingCodex(response);
    expect(await matchScanFindings(input, { codex })).toEqual(response);
    expect(await validateSaved(input, response)).toEqual(response);
  });

  test("never lets a model split a confirmed historical group", async () => {
    const input = {
      before: [
        { occurrenceId: "before-a", findingId: "known-a" },
        { occurrenceId: "before-b", findingId: "known-b" },
      ],
      after: [{ occurrenceId: "after", findingId: "new" }],
      knownFindingGroups: [["known-a", "known-b"]],
    };
    const response = {
      matches: [
        confirmedGroup(
          ["before-a"],
          ["after"],
          "Incorrectly separates a confirmed identity.",
        ),
      ],
      uncertain: [],
    };

    const invalid = recordingCodex(response);

    await expect(
      matchScanFindings(input, { codex: invalid.codex }),
    ).rejects.toThrow("unknown before occurrence");
    expect(
      JSON.parse(invalid.calls[0]!.prompt.split("\n").at(-1)!),
    ).toMatchObject({
      findings: {
        before: [
          {
            occurrenceId: "before-b",
            occurrenceCount: 2,
            issueId: "known-a",
          },
        ],
      },
    });

    const valid = {
      ...response,
      matches: [
        {
          ...response.matches[0]!,
          beforeOccurrenceIds: ["before-b"],
        },
      ],
    };
    expect(
      await matchScanFindings(input, { codex: recordingCodex(valid).codex }),
    ).toMatchObject({
      matches: [
        {
          beforeOccurrenceIds: ["before-a", "before-b"],
          afterOccurrenceIds: ["after"],
          confidence: "high",
        },
      ],
      uncertain: [],
    });
  });

  const match = (before = ["before-1"], after = ["after-1"]) =>
    confirmedGroup(before, after, "Same root cause.");
  const uncertain = (after = "after-1") =>
    findingPair("before-1", after, "Possible root cause.");

  test("a historical model response may overlap confirmed after IDs only", async () => {
    const input = {
      before: [finding("before-1"), finding("before-2")],
      after: [finding("after-1"), finding("after-2")],
    };
    const response = {
      matches: [match(["before-2"])],
      uncertain: [uncertain()],
    };
    const { codex } = recordingCodex(response);
    await expect(matchScanFindings(input, { codex })).rejects.toThrow(
      "invalid uncertain pair",
    );
    expect(
      await matchScanFindings(input, {
        codex,
        allowHistoricalUncertainty: true,
      }),
    ).toEqual(response);

    await expect(validateSaved(input, response)).rejects.toThrow(/Uncertain/);

    const overlapBefore = {
      matches: [match()],
      uncertain: [uncertain("after-2")],
    };
    await expect(
      matchScanFindings(input, {
        codex: recordingCodex(overlapBefore).codex,
        allowHistoricalUncertainty: true,
      }),
    ).rejects.toThrow("invalid uncertain pair");
  });

  const withMatches = <T>(...matches: T[]) => ({ ...noMatches, matches });
  const withRelated = (...related: unknown[]) => ({ ...noMatches, related });
  const withUncertain = (...uncertain: unknown[]) => ({
    ...noMatches,
    uncertain,
  });
  const input = { before: [finding("before-1")], after: [finding("after-1")] };
  const compare = (result: unknown) =>
    matchScanFindings(input, { codex: recordingCodex(result).codex });

  test("saved matches retain extensions and use the producer's text rules", async () => {
    for (const result of [
      withMatches({ ...match(), score: 1 }),
      withMatches({ ...match(), reason: "\ufeff" }),
    ]) {
      expect(await validateSaved(input, result)).toEqual(result);
      await expect(compare(result)).rejects.toThrow("invalid match result");
    }
    for (const reason of ["\u001c\u0085", "\ud800"]) {
      const result = withMatches({ ...match(), reason });
      await expect(compare(result)).rejects.toThrow("invalid match result");
      await expect(validateSaved(input, result)).rejects.toThrow(
        /high confidence/,
      );
    }
  });

  test("a repeated matches key cannot erase confirmed matches", async () => {
    const raw = JSON.stringify(withMatches(match())).replace(
      /}$/,
      ',"ma\\u0074ches":[]}',
    );
    await expect(compare(raw)).rejects.toThrow("invalid JSON");
  });

  test("an incomplete saved match reports missing confidence and reason first", async () => {
    await expect(validateSaved(input, withMatches({}))).rejects.toThrow(
      /high confidence and a reason/,
    );
  });

  const invalidResponses = {
    "invalid match result": {
      "missing arrays": {},
      "unexpected result fields": { ...noMatches, unexpected: true },
      "unexpected pair fields": withRelated({ ...uncertain(), extra: true }),
      "blank match reasons": withMatches({ ...match(), reason: " " }),
      "null related pairs": { ...noMatches, related: null },
      "malformed related pairs": withRelated({
        ...uncertain(),
        beforeOccurrenceId: 1,
      }),
      "low confidence": withMatches({ ...match(), confidence: "low" }),
      "empty groups": withMatches(match([])),
    },
    "outside its findings": {
      "unknown evidence IDs": {
        ...noMatches,
        request: {
          kind: "evidence",
          beforeOccurrenceIds: ["invented"],
          afterOccurrenceIds: [],
          offset: 0,
        },
      },
    },
    "unknown before occurrence": {
      "invented occurrences": withMatches(match(["invented"])),
    },
    "unknown after occurrence": {
      "invented after occurrences": withMatches(
        match(["before-1"], ["invented"]),
      ),
    },
    "after occurrence more than once": {
      "repeated occurrences in one group": withMatches(
        match(["before-1"], ["after-1", "after-1"]),
      ),
    },
    "before occurrence more than once": {
      "repeated occurrences across groups": withMatches(match(), match()),
    },
    "invalid uncertain pair": {
      "invented uncertain occurrences": withUncertain(uncertain("invented")),
      "uncertainty already matched with confidence": {
        ...noMatches,
        matches: [match()],
        uncertain: [uncertain()],
      },
    },
    "duplicate uncertain pair": {
      "duplicate uncertain pairs": withUncertain(uncertain(), uncertain()),
    },
    "invalid related pair": {
      "related within a confirmed group": {
        ...withMatches(match()),
        related: [uncertain()],
      },
      "both uncertain and related": {
        ...withUncertain(uncertain()),
        related: [uncertain()],
      },
      "invented related occurrences": withRelated(uncertain("invented")),
    },
  };
  for (const [error, cases] of Object.entries(invalidResponses))
    for (const [label, result] of Object.entries(cases))
      test(`rejects ${label}`, async () => {
        await expect(compare(result)).rejects.toThrow(error);
        await expect(validateSaved(input, result)).rejects.toThrow(
          /scan comparison/i,
        );
      });
});

test("the planning catalog uses the selected model identity and excludes the checkout from PATH", async () => {
  const home = await temporaryDirectory();
  const repository = await temporaryDirectory();
  const catalog = join(
    import.meta.dir,
    "fixtures/native-skill-model-catalog.json",
  );
  const bin = join(repository, "node_modules", ".bin");
  await mkdir(bin, { recursive: true });
  await writeFile(join(repository, "source.ts"), "export {};\n");
  const options = comparisonOptions(
    home,
    {
      model: "gpt-test",
      model_provider: "openai",
      model_catalog_json: catalog,
      chatgpt_base_url: "http://127.0.0.1:1",
      openai_base_url: "http://127.0.0.1:1/v1",
    },
    {
      PATH: [bin, process.env["PATH"]].join(delimiter),
      OPENAI_API_KEY: "primary",
      CODEX_API_KEY: "secondary",
    },
  );
  const child = captureModel(home, sourcePlan);
  await planComponents(repository, options);
  const turn = await child.turn();
  expect(turn.env["CODEX_API_KEY"]).toBe("primary");
  expect(turn.args[turn.args.indexOf("--cyber-access-program") + 1]).toBe(
    "daybreak_blue",
  );
  const probes = child.launches.filter(({ args }) =>
    args.includes("app-server"),
  );
  const workspace = probes.find(
    ({ env }) => env?.["CODEX_HOME"] === turn.env["CODEX_HOME"],
  );
  const metadata = overrides(workspace!.args).find((value) =>
    value.startsWith("responses_api_metadata="),
  );
  expect(jsonCodexConfig(parse(metadata!))["responses_api_metadata"]).toEqual(
    turn.config["responses_api_metadata"],
  );
  for (const { env } of probes) {
    expect(env?.["PATH"]?.split(delimiter)).not.toContain(bin);
    expect(env).not.toHaveProperty("OPENAI_API_KEY");
    expect(env).not.toHaveProperty("CODEX_API_KEY");
  }
});

async function expectReviewerMatches(
  input: Parameters<typeof matchScanFindingsInternal>[0],
  matches: ReturnType<typeof confirmedGroup>[],
) {
  const result = await matchScanFindingsInternal(
    input,
    {},
    {
      surface: "sdk",
      compareCatalogue: async () => JSON.stringify({ matches, uncertain: [] }),
    },
  );
  expect(result.matches).toEqual(matches);
}

test("keeps separate lead callers when reviewers swap sites", async () => {
  const site = (occurrenceId: string, findingId: string, path: string) => ({
    occurrenceId,
    findingId,
    locations: [{ path, startLine: occurrenceId.startsWith("old") ? 2 : 3 }],
    provenance: findingId === "shared" ? {} : { lead: { ruleId: "ALERT" } },
  });
  const before = [
    site("old-avatar", "shared", "avatars.ts"),
    site("old-invoice", "invoice", "invoices.ts"),
  ];
  const after = [
    site("new-invoice", "shared", "invoices.ts"),
    site("new-avatar", "avatar", "avatars.ts"),
  ];
  const matches = [
    confirmedGroup(["old-avatar"], ["new-avatar"], "Same avatar control"),
    confirmedGroup(["old-invoice"], ["new-invoice"], "Same invoice control"),
  ];
  await expectReviewerMatches({ before, after }, matches);

  const knownFindingGroups = [["shared", "avatar", "invoice"]];
  const swapped = after.map((row, index) => ({
    ...row,
    locations: before[index]!.locations,
  }));
  await expectReviewerMatches(
    { before, after: swapped, knownFindingGroups },
    matches,
  );
  await expectReviewerMatches(
    {
      before: [...before, ...swapped],
      after: before.map((row) => ({
        ...row,
        occurrenceId: row.occurrenceId.replace("old", "last"),
      })),
      knownFindingGroups,
    },
    [
      confirmedGroup(["old-avatar", "new-avatar"], ["last-avatar"], "Avatar"),
      confirmedGroup(
        ["old-invoice", "new-invoice"],
        ["last-invoice"],
        "Invoice",
      ),
    ],
  );

  // Later Standard reports may cite the same primary control but two callers.
  const control = { path: "shared.ts", startLine: 10 };
  before[0]!.locations.unshift(control);
  after[0]!.locations.unshift(control);
  await expectReviewerMatches(
    parseMatchingInput({
      before: [before[0]!],
      after: [after[0]!],
      knownFindingGroups,
      knownLeadIds: ["invoice"],
    }),
    [],
  );
});

test("a new lead can explicitly match earlier Standard sites", async () => {
  const row = (n: number) => ({
    occurrenceId: "site-" + n,
    findingId: "standard",
    locations: [{ path: "request.ts", startLine: n }],
  });
  await expectReviewerMatches(
    {
      before: [row(1), row(2)],
      after: [
        {
          ...row(3),
          findingId: "lead",
          provenance: { lead: { ruleId: "ALERT" } },
        },
      ],
    },
    [confirmedGroup(["site-1", "site-2"], ["site-3"], "Moved caller")],
  );
});

test("read-only helpers require valid MCP names and preserve server settings", async () => {
  const disable = (servers: unknown, config: JsonObject = {}) =>
    disabledMcpServers(
      {
        command: process.execPath,
        args: [
          "-e",
          "console.log(" + JSON.stringify(JSON.stringify(servers)) + ")",
          "--",
        ],
      },
      config,
      {},
      {},
    );
  for (const reply of [[{}], [{ name: 42 }], [{ name: "" }], {}])
    await expect(disable(reply)).rejects.toThrow("Invalid MCP server list");
  await expect(disable([], { mcp_servers: { bad: "bad" } })).rejects.toThrow(
    "Invalid MCP server settings",
  );
  expect(
    await disable(
      [{ name: "__proto__" }, { name: "configured", extra: true }],
      {
        mcp_servers: { configured: { command: "mcp-server", enabled: true } },
      },
    ),
  ).toEqual({
    ["__proto__"]: { enabled: false },
    configured: { command: "mcp-server", enabled: false },
  });
});
