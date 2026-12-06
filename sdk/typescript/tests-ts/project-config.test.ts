import { TestClient } from "./support/api-client.js";
import assert from "node:assert/strict";
import { mkdir, symlink, writeFile } from "node:fs/promises";
import { join, relative } from "node:path";
import { afterEach, describe, expect, test } from "bun:test";
import Ajv from "ajv";
import packagedSchema from "../schemas/project-config.schema.json" with { type: "json" };
import {
  readProjectConfig,
  loadProjectConfig,
  resolveScanSettings,
} from "../src/project-config.js";
import {
  ProjectConfigInputSchema,
  type ProjectConfigInput,
} from "../src/project-config-schema.js";
import { mergedCodexConfig, type JsonValue } from "../src/config.js";
import { ConfigurationError } from "../src/errors.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } =
  createApiTestFixtures("project-config-");
afterEach(cleanup);

test("the explicit time unit overrides both file units", () => {
  const directory = process.cwd();
  const project = {
    directory,
    input: {
      scan: {
        mode: "deep" as const,
        max_time_minutes: 90,
        deep: { max_time_hours: 1.5 },
      },
    },
  };
  const time = (overrides: Parameters<typeof resolveScanSettings>[1]) => {
    const { options, sources } = resolveScanSettings(
      project,
      overrides,
      directory,
    );
    return {
      minutes: options.maxTimeMinutes,
      hours: options.maxTimeHours,
      minuteSource: sources["scan.max_time_minutes"],
      hourSource: sources["scan.deep.max_time_hours"],
    };
  };
  expect(time({})).toEqual({
    minutes: 90,
    hours: 1.5,
    minuteSource: "project",
    hourSource: "project",
  });
  expect(time({ maxTimeMinutes: 15 })).toEqual({
    minutes: 15,
    hours: undefined,
    minuteSource: "cli",
    hourSource: undefined,
  });
  expect(time({ maxTimeHours: 2 })).toEqual({
    minutes: undefined,
    hours: 2,
    minuteSource: "default",
    hourSource: "cli",
  });
  expect(time({ mode: "standard" })).toEqual({
    minutes: 90,
    hours: undefined,
    minuteSource: "project",
    hourSource: undefined,
  });
});

describe("project configuration input contract", () => {
  const validate = new Ajv({ strict: true }).compile(packagedSchema);

  test("the editor and SDK accept literal values and defer active-mode combinations until resolution", () => {
    for (const input of [
      {},
      {
        $schema: "./project-config.schema.json",
        scan: {
          mode: "deep",
          max_time_minutes: 0.5,
          owner_suggestions: false,
          cyber_access_program: "daybreak_blue",
          scope: { diff: { base: "HEAD" } },
          knowledge_base: [],
          validation_file: "validation.md",
          deep: { workers: 4, subagents_per_worker: 0, max_time_hours: 96 },
        },
        codex: {
          model: "synthetic",
          option: { enabled: false, names: [], value: null },
        },
      },
      {
        scan: {
          mode: "standard",
          max_time_minutes: 6000,
          scope: { paths: ["src"] },
          owner_suggestions: true,
        },
      },
      { scan: { scope: { working_tree: {} } } },
    ]) {
      expect<unknown>(ProjectConfigInputSchema.parse(input)).toEqual(input);
      expect(validate(input), JSON.stringify(validate.errors)).toBe(true);
    }
  });

  test("the editor and SDK reject malformed project settings before choosing overrides", () => {
    for (const input of [
      { repository: "." },
      { policy: null },
      { policy: { failOnSeverity: "high" } },
      { limits: { maxCostUsdPerScan: 5 } },
      { limits: { max_cost_usd_per_scan: 0 } },
      { codex: { model: 42 } },
      { exploitability: { sources: [{ function: "handle" }] } },
      { exploitability: { sinks: [{ function: "decode" }] } },
      { scan: { knowledgeBase: [] } },
      { scan: { owner_suggestions: "true" } },
      { scan: { max_time_minutes: 0 } },
      { scan: { max_time_minutes: "15" } },
      { scan: { cyber_access_program: "unknown" } },
      { scan: { scope: {} } },
      { scan: { scope: { workingTree: {} } } },
      { scan: { scope: { paths: ["src"], diff: { base: "HEAD" } } } },
      { scan: { scope: { paths: [] } } },
      { scan: { scope: { diff: {} } } },
      { scan: { deep: { stopAfterNoNew: 4 } } },
      { scan: { deep: { workers: 0 } } },
      { scan: { deep: { workers: 1.5 } } },
      { scan: { deep: { workers: "4" } } },
      { scan: { deep: { subagents_per_worker: -1 } } },
      { scan: { deep: { max_time_hours: 97 } } },
    ]) {
      expect(
        ProjectConfigInputSchema.safeParse(input).success,
        JSON.stringify(input),
      ).toBe(false);
      expect(validate(input), JSON.stringify(input)).toBe(false);
    }
  });

  test("YAML, JSON, and BOM-prefixed JSON load literal data without adding defaults", async () => {
    const root = await temporaryDirectory();
    const yaml = join(root, "scan.yaml");
    const json = join(root, "scan.json");
    const input = {
      scan: { deep: { subagents_per_worker: 0 } },
      codex: { synthetic_setting: "${LITERAL_VALUE}" },
    } satisfies ProjectConfigInput;
    await writeFile(
      yaml,
      "scan:\n  deep:\n    subagents_per_worker: 0\ncodex:\n  synthetic_setting: ${LITERAL_VALUE}\n",
    );
    await writeFile(json, JSON.stringify(input));
    expect((await readProjectConfig(yaml)).input).toEqual(input);
    expect((await readProjectConfig(json)).input).toEqual(input);

    const marked = { codex: { synthetic_setting: "preserve\uFEFFthis" } };
    await writeFile(json, `\uFEFF${JSON.stringify(marked)}`);
    expect((await readProjectConfig(json)).input).toEqual(marked);
  });

  test("loads 500 YAML profiles reusing a 20-field table", async () => {
    const root = await temporaryDirectory();
    const path = join(root, "profiles.yaml");
    const profile = {
      model: "synthetic-model",
      ...Object.fromEntries(
        Array.from({ length: 19 }, (_, index) => [`setting_${index}`, index]),
      ),
    };
    const names = Array.from({ length: 500 }, (_, index) => `profile_${index}`);
    await writeFile(
      path,
      [
        "codex:",
        "  profiles:",
        `    shared: &shared ${JSON.stringify(profile)}`,
        ...names.map((name) => `    ${name}: *shared`),
      ].join("\n"),
    );
    const project = await readProjectConfig(path);
    const profiles = resolveScanSettings(project, {}, root).config
      .codexOverrides["profiles"] as Record<string, unknown>;
    expect(Object.keys(profiles)).toHaveLength(501);
    expect(profiles["profile_499"]).toEqual(profile);
  });

  test("rejects excessive nested YAML alias expansion before resolving settings", async () => {
    const root = await temporaryDirectory();
    const path = join(root, "nested-aliases.yaml");
    await writeFile(
      path,
      [
        "codex:",
        "  shared_0: &shared_0 [value, value, value, value, value]",
        ...Array.from(
          { length: 6 },
          (_, index) =>
            `  shared_${index + 1}: &shared_${index + 1} [${Array(10).fill(`*shared_${index}`).join(", ")}]`,
        ),
      ].join("\n"),
    );
    await expect(readProjectConfig(path)).rejects.toThrow(
      "Cannot parse project configuration",
    );
  });

  test.each([
    ["duplicate.yaml", "scan: {}\nscan: {}\n", "Map keys must be unique"],
    ["stream.yaml", "scan: {}\n---\nscan: {}\n", "multiple documents"],
    ["invalid.ts", "{}", "must be a .yaml, .yml, or .json"],
    ["unknown.yaml", "scan:\n  workres: 2\n", "Unknown key workres"],
  ])(
    "rejects an invalid selected file: %s",
    async (name, contents, message) => {
      const root = await temporaryDirectory();
      const path = join(root, name);
      await writeFile(path, contents);
      await expect(readProjectConfig(path)).rejects.toThrow(message);
    },
  );

  test.each([
    ["scan.yaml", "scan: [\n"],
    ["scan.json", '{"scan":'],
  ])(
    "includes the parser message when %s cannot be parsed",
    async (name, contents) => {
      const path = join(await temporaryDirectory(), name);
      await writeFile(path, contents);
      const error = await readProjectConfig(path).catch(
        (cause: unknown) => cause,
      );
      assert(error instanceof ConfigurationError);
      assert(error.cause instanceof Error);
      expect(error.message).toBe(
        `Cannot parse project configuration at ${path}: ${error.cause.message}`,
      );
    },
  );

  test.each([
    ["missing.yaml", "ENOENT"],
    ["directory.yaml", "EISDIR"],
  ])("includes the system error for %s", async (name, code) => {
    const path = join(await temporaryDirectory(), name);
    if (code === "EISDIR") await mkdir(path);
    await expect(readProjectConfig(path)).rejects.toMatchObject({
      message: expect.stringContaining(`${path}: ${code}`),
      cause: expect.objectContaining({ code }),
    });
  });
});

describe("project configuration resolution", () => {
  test.skipIf(process.platform === "win32")(
    "follows a directory link before a parent component in the selected file",
    async () => {
      const root = await temporaryDirectory();
      const selected = join(root, "selected");
      const child = join(selected, "child");
      await mkdir(child, { recursive: true });
      await symlink(child, join(root, "link"));
      for (const [directory, minutes] of [
        [root, 2],
        [selected, 7],
      ] as const) {
        await writeFile(
          join(directory, "scan.json"),
          JSON.stringify({
            scan: { max_time_minutes: minutes },
            output: { directory: "reports" },
          }),
        );
      }
      for (const [file, directory] of [
        ["link/../scan.json", root],
        [`${root}/link/../scan.json`, root],
        ["scan.json", `${root}/link/..`],
        [`${relative(process.cwd(), root)}/link/../scan.json`, ""],
      ] as const) {
        const project = await readProjectConfig(file, directory);
        expect(project.path).toBe(join(selected, "scan.json"));
        expect(resolveScanSettings(project, {}, root).options).toMatchObject({
          maxTimeMinutes: 7,
          outputDir: join(selected, "reports"),
        });
      }
      await expect(
        readProjectConfig("missing/../scan.json", root),
      ).rejects.toMatchObject({
        cause: { code: "ENOENT" },
      });
      const alias = join(root, "alias.json");
      await symlink(join(selected, "scan.json"), alias);
      expect((await readProjectConfig(alias)).directory).toBe(root);
    },
  );

  test.skipIf(process.platform !== "linux")(
    "does not select a replacement-character directory for a non-UTF-8 parent",
    async () => {
      const root = await temporaryDirectory();
      const parent = Buffer.concat([
        Buffer.from(`${root}/`),
        Buffer.from([0xff]),
      ]);
      const child = Buffer.concat([parent, Buffer.from("/child")]);
      await mkdir(child, { recursive: true });
      await symlink(child, join(root, "link"));
      await writeFile(Buffer.concat([parent, Buffer.from("/scan.json")]), "{}");
      await mkdir(join(root, "\uFFFD"));
      await writeFile(join(root, "\uFFFD", "scan.json"), "{}");
      await expect(
        readProjectConfig("link/../scan.json", root),
      ).rejects.toThrow("valid UTF-8 path");
    },
  );

  test("resolves paths according to their layer and replaces lists", async () => {
    const root = await temporaryDirectory();
    const project = {
      path: join(root, "settings", "scan.yaml"),
      directory: join(root, "settings"),
      input: {
        scan: {
          scope: { paths: ["src"] },
          knowledge_base: ["context.md"],
          instructions_file: "scan.md",
          validation_file: "validate.md",
        },
        output: { directory: "../artifacts" },
      } satisfies ProjectConfigInput,
    };
    const { options: settings, projectConfig: provenance } =
      resolveScanSettings(
        project,
        {
          knowledgeBasePaths: ["cli-context.md"],
          validationPromptFile: "cli-validate.md",
        },
        join(root, "invocation"),
      );
    expect(settings).toMatchObject({
      target: ["src"],
      knowledgeBasePaths: [join(root, "invocation", "cli-context.md")],
      scanPromptFile: join(root, "settings", "scan.md"),
      validationPromptFile: join(root, "invocation", "cli-validate.md"),
      outputDir: join(root, "artifacts"),
    });
    expect(provenance?.sources).toMatchObject({
      "scan.knowledge_base": "cli",
      "scan.instructions_file": "project",
      "scan.validation_file": "cli",
      "output.directory": "project",
    });
    expect(project.input.scan.knowledge_base).toEqual(["context.md"]);
  });

  test("keeps native key spelling and false/zero values when merging overrides", async () => {
    const root = await temporaryDirectory();
    const project = {
      path: join(root, "scan.yaml"),
      directory: root,
      input: {
        scan: { mode: "deep", deep: { subagents_per_worker: 3, workers: 8 } },
        codex: {
          profile: "reviewCase",
          profiles: {
            reviewCase: {
              model: "gpt-5.6-terra",
              model_reasoning_effort: "high",
            },
          },
          synthetic_setting: { enabled: true, itemCount: 2, names: ["first"] },
        },
      } satisfies ProjectConfigInput,
    };
    const {
      config,
      options: settings,
      projectConfig: provenance,
    } = resolveScanSettings(
      project,
      {
        subagents: 0,
        codexOverrides: {
          model: "gpt-5.6-sol",
          synthetic_setting: { enabled: false, itemCount: 0, names: [] },
        },
      },
      root,
    );
    expect(settings).toMatchObject({
      subagents: 0,
      workers: 8,
    });
    expect(config).toEqual({
      executableSourcePaths: [project.path],
      codexOverrides: {
        model: "gpt-5.6-sol",
        profile: "reviewCase",
        profiles: project.input.codex.profiles,
        synthetic_setting: { enabled: false, itemCount: 0, names: [] },
      },
    });
    expect(provenance?.sources).toMatchObject({
      "scan.deep.subagents_per_worker": "cli",
      "scan.deep.workers": "project",
      "codex.model": "cli",
      "codex.profiles.reviewCase.model": "project",
      "codex.synthetic_setting.itemCount": "cli",
    });
  });

  test.each<{ value: JsonValue; source: "default" | "project" }>([
    { value: null, source: "default" },
    { value: [], source: "default" },
    { value: { enabled: true }, source: "project" },
  ])(
    "tracks restored native defaults after replacing $value with a CLI table",
    async ({ value, source }) => {
      const root = await temporaryDirectory();
      const input = { codex: { features: { multi_agent_v2: value } } };
      const original = structuredClone(input);
      const resolved = resolveScanSettings(
        { input, directory: root },
        {
          codexOverrides: {
            features: {
              multi_agent_v2: { max_concurrent_threads_per_session: 2 },
            },
          },
        },
        root,
      );
      expect(
        (await mergedCodexConfig(resolved.config))["features"],
      ).toMatchObject({
        multi_agent_v2: {
          enabled: true,
          max_concurrent_threads_per_session: 2,
        },
      });
      expect(resolved.sources).toMatchObject({
        "codex.features.multi_agent_v2.enabled": source,
        "codex.features.multi_agent_v2.max_concurrent_threads_per_session":
          "cli",
      });
      expect(
        Object.hasOwn(resolved.sources, "codex.features.multi_agent_v2"),
      ).toBe(false);
      expect(Object.isFrozen(resolved.sources)).toBe(true);
      expect(input).toEqual(original);
    },
  );

  test("preserves literal native keys and profile sources across empty-table and list replacements", async () => {
    const root = await temporaryDirectory();
    const { config, sources } = resolveScanSettings(
      {
        directory: root,
        input: {
          codex: {
            "setting.with.dot": { keep: true, retained: null, replace: [] },
            setting: { with: { dot: { keep: true } } },
            "literal.branch": { leaf: true },
            synthetic: { old: true },
            profile: "review",
            profiles: { review: { model: "gpt-5.6-terra" } },
          },
        },
      },
      {
        codexOverrides: {
          "setting.with.dot": { keep: false, replace: {} },
          literal: { branch: false },
          synthetic: [],
        },
      },
      root,
    );
    expect(config.codexOverrides["setting.with.dot"]).toEqual({
      keep: false,
      retained: null,
      replace: {},
    });
    expect(config.codexOverrides["synthetic"]).toEqual([]);
    expect(config.codexOverrides["literal.branch"]).toEqual({ leaf: true });
    expect(config.codexOverrides["literal"]).toEqual({ branch: false });
    expect(sources).toMatchObject({
      "codex.setting.with.dot.keep": "cli",
      "codex.setting.with.dot.retained": "project",
      "codex.literal.branch.leaf": "project",
      "codex.literal.branch": "cli",
      "codex.synthetic": "cli",
      "codex.profile": "project",
      "codex.profiles.review.model": "project",
    });
    expect(Object.hasOwn(sources, "codex.setting.with.dot.replace")).toBe(
      false,
    );
    expect(Object.hasOwn(sources, "codex.synthetic.old")).toBe(false);
  });

  test("ignores valid inactive deep defaults but rejects explicit deep CLI options in standard mode", async () => {
    const root = await temporaryDirectory();
    const project = {
      path: join(root, "scan.yaml"),
      directory: root,
      input: {
        scan: { mode: "deep", deep: { workers: 8 } },
      } satisfies ProjectConfigInput,
    };
    expect(
      resolveScanSettings(project, { mode: "standard" }, root).options.workers,
    ).toBeUndefined();
    expect(() =>
      resolveScanSettings(project, { mode: "standard", workers: 2 }, root),
    ).toThrow("require deep mode");
  });

  test("keeps existing unsafe native-key protections before merging", async () => {
    const root = await temporaryDirectory();
    for (const [filename, contents] of [
      ["scan.json", '{"codex":{"__proto__":{"syntheticPollution":true}}}'],
      ["scan.yaml", "codex:\n  __proto__:\n    syntheticPollution: true\n"],
    ] as const) {
      await writeFile(join(root, filename), contents);
      const project = await readProjectConfig(filename, root);
      expect(() => resolveScanSettings(project, {}, root)).toThrow(
        "Invalid Codex override key: __proto__.",
      );
    }
    expect(
      ({} as Record<string, unknown>)["syntheticPollution"],
    ).toBeUndefined();
  });

  test.each([
    '{"__proto__":{"synthetic":true}}',
    '{"scan":{"__proto__":{"synthetic":true}}}',
  ])(
    "rejects reserved unknown wrapper keys without dropping them: %s",
    async (contents) => {
      const root = await temporaryDirectory();
      const path = join(root, "scan.json");
      await writeFile(path, contents);
      await expect(readProjectConfig(path)).rejects.toThrow(
        "Unknown key __proto__.",
      );
    },
  );
});

test.skipIf(process.platform === "win32")(
  "project config resolves relative settings from its symlink-traversed parent",
  async () => {
    const root = await temporaryDirectory();
    const selected = join(root, "selected");
    const documents = join(root, "documents");
    await mkdir(documents);
    const physical = join(root, "physical");
    await mkdir(selected);
    await mkdir(join(physical, "nested"), { recursive: true });
    await symlink(join(physical, "nested"), join(selected, "link"));
    const file = "scan.json";
    await writeFile(
      join(selected, file),
      JSON.stringify({ scan: { instructions_file: "unrelated.md" } }),
    );
    await writeFile(
      join(documents, file),
      JSON.stringify({
        scan: {
          instructions_file: "instructions.md",
          knowledge_base: ["context.md"],
        },
      }),
    );
    await symlink(join(documents, file), join(physical, file));
    const loaded = await loadProjectConfig(`link/../${file}`, selected);
    expect<string | undefined>(loaded.options.scanPromptFile).toBe(
      join(physical, "instructions.md"),
    );
    expect<readonly string[] | undefined>(
      loaded.options.knowledgeBasePaths,
    ).toEqual([join(physical, "context.md")]);
    expect(loaded.config.executableSourcePaths).toEqual([
      join(selected, file),
      join(physical, file),
      join(documents, file),
    ]);
  },
);

test("Deep preflight excludes executables from each checkout supplying its config", async () => {
  const root = await temporaryDirectory();
  const repo = join(root, "target");
  await mkdir(repo);
  await writeFile(join(repo, "example.txt"), "fixture");
  const selected = join(root, "selected");
  const canonical =
    process.platform === "win32" ? selected : join(root, "canonical");
  const sources = [...new Set([selected, canonical])];
  for (const path of sources) {
    await mkdir(join(path, ".git"), { recursive: true });
    await mkdir(join(path, "settings"));
    await mkdir(join(path, "bin"));
  }
  const file = join(selected, "settings", "project.json");
  await writeFile(
    join(canonical, "settings", "project.json"),
    JSON.stringify({ scan: { mode: "deep" } }),
  );
  if (selected !== canonical)
    await symlink(join(canonical, "settings", "project.json"), file);
  const { config, options } = await loadProjectConfig(file);
  const commands = sources.map((path) => join(path, "bin", "codex.exe"));
  for (const command of commands)
    await writeFile(command, "inert fixture", { mode: 0o700 });
  async function expectProtected(source: typeof config, command: string) {
    await using client = new TestClient(source, {
      environment: {
        CODEX_HOME: join(root, "codex-home"),
        CODEX_SECURITY_STATE_DIR: join(root, "state"),
      },
      resolveCodexCommand: () => ({ command }),
    });
    const operation =
      source === config
        ? client.preflight(repo, options)
        : client.run(repo, options);
    await expect(operation).rejects.toThrow("protected configuration checkout");
  }
  if (process.platform !== "win32") {
    const alias = join(root, "config-link");
    await symlink(join(canonical, "settings"), alias);
    commands.push(`${alias}/../bin/codex.exe`);

    const instructions = join(root, "standalone-instructions");
    await writeFile(instructions, "inert fixture", { mode: 0o700 });
    await symlink(instructions, join(canonical, "model.txt"));
    const model = {
      codexOverrides: { model_instructions_file: `${alias}/../model.txt` },
    };
    await expectProtected(model, instructions);
    await expectProtected(model, join(canonical, "bin", "codex.exe"));
    await expectProtected(
      { codexOverrides: { skills: { config: [{ path: instructions }] } } },
      instructions,
    );

    const relay = join(canonical, "bin", "relay");
    const launcher = join(root, "launcher");
    await symlink(instructions, relay);
    await symlink(relay, launcher);
    commands.push(launcher);
  }
  const skill = {
    codexOverrides: { skills: { config: [{ path: file, enabled: true }] } },
  };
  for (const command of commands) {
    await expectProtected(config, command);
    await expectProtected(skill, command);
  }
});
