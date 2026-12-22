import { mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, expect, test, mock } from "bun:test";
import {
  CodexSecurity,
  type ScanOptions,
  type ValidationOptions,
} from "../src/api.js";
import { ScanResult } from "../src/result.js";
import { main, parseCodexOverrides } from "../src/cli.js";
import {
  OPENROUTER_CODEX_PROVIDER,
  scanModel,
  scanModelProvider,
  type CodexSecurityConfig,
  type JsonObject,
} from "../src/config.js";
import type { ProjectConfigInput } from "../src/project-config-schema.js";
import { readProjectConfig } from "../src/project-config.js";
import { git } from "./git-fixture.js";
import { dependencies, fakeResult, fakeSecurity } from "./cli-fixtures.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import { snykSarif } from "./support/snyk-import-fixtures.js";
import { rejecting, throwing } from "./support/errors.js";
import { registeredCampaignResult } from "./support/multiscan.js";
import {
  createCliTest,
  captureCli,
  failingOutput,
  runCapturedCli,
} from "./support/cli-run.js";

const temporaryDirectory = useTestDirectory(afterEach, "cli-project-config-");

type Fixture = Awaited<ReturnType<typeof fixture>>;

async function dryRun(
  input: Fixture,
  flags: string[] = [],
  environment: NodeJS.ProcessEnv = { CODEX_HOME: join(input.root, "ambient") },
  error?: string,
) {
  const env = {
    CODEX_SECURITY_STATE_DIR: join(input.root, "state"),
    ...environment,
  };
  const createCodex = mock(throwing("No inference in dry-run"));
  const prepareRuntime = mock(rejecting("No runtime in dry-run"));
  const deps = input.dependencies({ environment: env });
  deps.createSecurity = (config) =>
    new CodexSecurity(
      config,
      { environment: env, prepareRuntime, createCodex },
      { surface: "cli" },
    );
  const { runCli, stdout, stderr } = createCliTest(main);
  const status = await runCli(
    ["scan", "-c", input.config, "--dry-run", "--json", ...flags],
    deps,
  );
  expect(status, stderr.text()).toBe(error === undefined ? 0 : 2);
  expect(createCodex).not.toHaveBeenCalled();
  expect(prepareRuntime).not.toHaveBeenCalled();
  if (error) expect(stderr.text().toLowerCase()).toContain(error.toLowerCase());
  const plan = JSON.parse(stdout.text());
  if (flags.includes("--verbose") && status === 0) {
    for (const event of ["scan.configuration", "scan.preflight.completed"]) {
      const log = stderr
        .text()
        .split("\n")
        .find((line) =>
          line.startsWith("codex-security: debug: " + event + " "),
        );
      expect(log, event).toContain("model=" + JSON.stringify(plan.model));
      expect(log, event).toContain(
        "reasoning_effort=" + JSON.stringify(plan.reasoningEffort),
      );
    }
  }
  return plan;
}

async function fixture(input: ProjectConfigInput | string) {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  const configDirectory = join(root, "settings");
  await mkdir(repository);
  await mkdir(configDirectory);
  await mkdir(join(repository, "src"));
  await mkdir(join(repository, "lib"));
  const config = join(
    configDirectory,
    typeof input === "string" ? "scan.yaml" : "scan.json",
  );
  await writeFile(
    config,
    typeof input === "string" ? input : JSON.stringify(input),
  );
  type Options = Parameters<typeof dependencies>[0];
  function repositoryDependencies(options?: Options) {
    return dependencies({ currentDirectory: repository, ...options });
  }
  return {
    root,
    repository,
    configDirectory,
    config,
    dependencies: repositoryDependencies,
    run(args: string[], options: Options) {
      return runCapturedCli(main, args, repositoryDependencies(options));
    },
  };
}

async function bulkInventory(
  input: Fixture,
  rows: readonly [id: string, mode: string, scope?: string][],
) {
  git(input.repository, "init", "-q");
  git(input.repository, "config", "--local", "core.autocrlf", "false");
  git(input.repository, "add", ".");
  git(
    input.repository,
    "commit",
    "--no-gpg-sign",
    "--allow-empty",
    "-qm",
    "fixture",
  );
  const revision = git(input.repository, "rev-parse", "HEAD");
  const csv = join(input.root, "repositories.csv");
  await writeFile(
    csv,
    [
      "id,repository,revision,mode,scope",
      ...rows.map(
        ([id, mode, scope = ""]) =>
          `${id},${input.repository},${revision},${mode},${scope}`,
      ),
      "",
    ].join("\n"),
  );
  return csv;
}

test.each([undefined, "settings/starter.json", "link/../starter.json"])(
  "init writes a valid unpinned starter and refuses overwrites: %s",
  async (file) => {
    const { root, repository } = await fixture({});
    await symlink(join(repository, "src"), join(root, "link"), "junction");
    const args = ["init", ...(file === undefined ? [] : [file]), "--json"];
    const output = captureCli(main, "stdout");
    const deps = dependencies({
      currentDirectory: root,
      onConfig: throwing("No runtime for init"),
    });
    expect(await output.run(args, deps)).toBe(0);
    const path = `${root}/${file ?? "codex-security.yaml"}`;
    const selected = await readProjectConfig(path);
    expect(JSON.parse(output.text())).toEqual({ path: selected.path });
    expect(selected.input).toEqual({});
    const contents = await readFile(path, "utf8");
    expect(await runCapturedCli(main, args, deps)).toBe(2);
    expect(await readFile(path, "utf8")).toBe(contents);
  },
);

test.each(["sync", "async"] as const)(
  "init preserves the created path and overwrite error when stderr fails (%s)",
  async (kind) => {
    const deps = dependencies({ currentDirectory: await temporaryDirectory() });
    for (const [args, status, expected] of [
      [["init"], 0, "codex-security.yaml"],
      [["init", "--json", "--full-output"], 2, "EEXIST"],
    ] as const) {
      const { stdout } = createCliTest(main);
      const stderr = failingOutput(kind);
      const code = await main(args, stdout.stream, stderr.stream, deps);
      await stderr.check();
      expect(code).toBe(status);
      expect(stdout.text()).toContain(expected);
    }
  },
);

test("init shows how to select a custom config and info reports the same preview", async () => {
  const input = await fixture({});
  const file = "config for review.yaml";
  const deps = dependencies({ currentDirectory: input.root });
  const init = captureCli(main, "stdout", true);
  expect(await init.run(["init", file], deps)).toBe(0);
  const preview = "codex-security scan . -c 'config for review.yaml' --dry-run";
  expect(init.text()).toContain(preview);
  const info = captureCli(main, "stdout", true);
  expect(await info.run(["info", "-c", file], deps)).toBe(0);
  expect(info.text()).toContain(preview);
  expect(info.text()).toContain("Scope: repository");
  expect(info.text()).not.toContain("codex.reasoning");
});

test.each(["yaml", "json"])(
  "init preserves URI-sensitive directory names in the %s schema reference",
  async (extension) => {
    const input = await fixture({});
    const workspace = join(
      input.root,
      process.platform === "win32"
        ? "project #draft %25"
        : 'project #draft %25 ?review: "quoted"',
    );
    const schemaDirectory = join(
      workspace,
      "node_modules",
      "@openai",
      "codex-security",
      "schemas",
    );
    await mkdir(schemaDirectory, { recursive: true });
    const schema = join(schemaDirectory, "project-config.schema.json");
    const contents = '{"type":"object"}\n';
    await writeFile(schema, contents);
    const path = join(input.configDirectory, `starter.${extension}`);

    expect(
      await runCapturedCli(
        main,
        ["init", path, "--json"],
        dependencies({ currentDirectory: workspace }),
      ),
    ).toBe(0);

    const selected = await readProjectConfig(path);
    const reference = new URL(selected.input.$schema!, pathToFileURL(path));
    expect(reference.hash).toBe("");
    expect(reference.search).toBe("");
    expect(await readFile(reference, "utf8")).toBe(contents);
    expect(reference.href).toBe(pathToFileURL(schema).href);
  },
);

test("worker flags require their respective inputs and set one reviewer limit", async () => {
  const input = await fixture({});
  const deps = "--include-dependencies";
  const file = join(input.root, "report.sarif");
  await writeFile(file, JSON.stringify(snykSarif()));
  const sarif = ["--leads", file];
  for (const flags of [
    [deps, "--dependency-workers", "2"],
    [...sarif, "--lead-workers=2"],
  ]) {
    const plan = await dryRun(input, flags);
    expect(plan.leadWorkers).toBe(2);
    expect(plan.projectConfig.sources["scan.lead_workers"]).toBe("cli");
    expect(plan).not.toHaveProperty("dependencyWorkers");
  }
  await dryRun(input, [deps, "--lead-workers=2"], {}, "requires --leads");
  await dryRun(
    input,
    [...sarif, "--dependency-workers=2"],
    {},
    "requires --include-dependencies",
  );
  await dryRun(
    input,
    [deps, ...sarif, "--lead-workers=2", "--dependency-workers=3"],
    {},
    "share one",
  );
  await dryRun(input, [deps, "--dependency-workers=0"], {}, "positive integer");
  await dryRun(input, [...sarif, "--lead-workers=20%"], {}, "positive integer");
});

test("only explicit dependency inputs can authorize external source directories", async () => {
  const input = await fixture({ scan: { inputs: ["dependencies"] } });
  const { root, repository, config, configDirectory } = input;
  const venv = join(root, "python env");
  await mkdir(venv);
  await symlink(venv, join(root, "alias"), "junction");
  const source = "--dependency-source";
  const grant = [source, venv];
  const plan = await dryRun(input, [
    source,
    "../alias",
    ...grant,
    source,
    configDirectory,
  ]);
  expect(plan.dependencySources).toEqual([venv, configDirectory]);
  await dryRun(
    input,
    [...grant, "--include-dependencies=false"],
    {},
    "requires --include-dependencies",
  );
  await dryRun(input, [source, config], {}, "local directory");
  await dryRun(input, [source, repository], {}, "outside the repository");
  await symlink(venv, join(repository, "redirect"), "junction");
  await dryRun(input, [source, "redirect"], {}, "repository directory links");
  await dryRun(
    input,
    [...grant, "--output-dir", join(venv, "results")],
    {},
    "protected scan root",
  );
  await symlink(
    join(root, "missing"),
    join(repository, "__dependency_sources__"),
    "junction",
  );
  await dryRun(input, grant, {}, "already contains __dependency_sources__");
  expect(await dryRun(input)).not.toHaveProperty("dependencySources");
});

test("missing local source defaults to warn only for dependency leads", async () => {
  const input = await fixture({});
  const { sources } = (await dryRun(input)).projectConfig;
  expect(sources["scan.inputs"]).toBeUndefined();
  expect(sources["scan.lead_workers"]).toBeUndefined();
  expect(sources["scan.on_lead_resolution_failure"]).toBeUndefined();
  expect(await dryRun(input, ["--include-dependencies"])).toMatchObject({
    leadSources: [{ source: "dependencies" }],
    leadWorkers: 1,
    onLeadResolutionFailure: "warn",
    projectConfig: {
      sources: {
        "scan.inputs": "cli",
        "scan.lead_workers": "default",
        "scan.on_lead_resolution_failure": "default",
      },
    },
  });
  await dryRun(
    input,
    ["--on-lead-resolution-failure=warn"],
    {},
    "dependencies",
  );
});

test("dependency review and SARIF inputs can be overridden independently", async () => {
  const input = await fixture({
    scan: {
      inputs: ["dependencies", "report.sarif"],
      lead_workers: 3,
      on_lead_resolution_failure: "warn",
    },
  });
  const report = JSON.stringify(snykSarif());
  const configured = join(input.configDirectory, "report.sarif");
  await writeFile(configured, report);
  const plan = await dryRun(input);
  expect(plan).toMatchObject({
    leadWorkers: 3,
    onLeadResolutionFailure: "warn",
  });
  expect(plan.leadSources).toEqual([
    { source: "dependencies" },
    { source: configured, sha256: expect.any(String), alerts: 1 },
  ]);
  await dryRun(input, ["--lead-workers=2"], {}, "requires --leads");
  expect((await dryRun(input, ["--dependency-workers=2"])).leadWorkers).toBe(2);
  await dryRun(
    input,
    ["--include-dependencies=false", "--dependency-workers=2"],
    {},
    "requires --include-dependencies",
  );

  const enabled = await dryRun(input, ["--include-dependencies"]);
  expect(enabled.leadSources).toEqual(plan.leadSources);
  const disabled = await dryRun(input, ["--include-dependencies=false"]);
  expect(disabled.leadSources).toEqual([plan.leadSources[1]]);
  expect(disabled.leadWorkers).toBe(3);
  expect(disabled).not.toHaveProperty("onLeadResolutionFailure");
  expect(
    disabled.projectConfig.sources["scan.on_lead_resolution_failure"],
  ).toBeUndefined();

  expect(
    await dryRun(input, ["--on-lead-resolution-failure=fail"]),
  ).toMatchObject({
    onLeadResolutionFailure: "fail",
  });

  // On the CLI, even a file named "dependencies" is just a SARIF input.
  const file = join(input.repository, "dependencies");
  await writeFile(file, report);
  const preview = await dryRun(input, [
    "--leads=dependencies",
    "--lead-workers=2",
  ]);
  expect(preview).toMatchObject({
    mode: "standard",
    leadWorkers: 2,
    leadSources: [{ source: "dependencies" }, { source: file, alerts: 1 }],
    onLeadResolutionFailure: "warn",
  });
  expect(JSON.stringify(preview)).not.toContain("SNYK-EXAMPLE-1");
});

test("disabling the only lead source clears its project defaults", async () => {
  const input = await fixture({
    scan: {
      inputs: ["dependencies"],
      lead_workers: 2,
      on_lead_resolution_failure: "fail",
    },
  });
  const onTurn = mock<(_target: string, options: ScanOptions) => void>();
  expect(
    await input.run(
      ["scan", "-c", input.config, "--include-dependencies=false", "--json"],
      { onTurn },
    ),
  ).toBe(0);
  const options = onTurn.mock.lastCall?.[1];
  expect(options).not.toHaveProperty("leadSources");
  expect(options).not.toHaveProperty("leadWorkers");
  expect(options).not.toHaveProperty("onLeadResolutionFailure");
});

test.each([
  [{ " approval_policy ": "nevre" }, "Invalid"],
  [{ approval_policy: "never", " approval_policy": "on-request" }, "Duplicate"],
  [{ " approval_policy": "on-request", approval_policy: "never" }, "Duplicate"],
] as const)(
  "a CLI policy can replace invalid project settings %p",
  async (codex, reason) => {
    const input = await fixture({ codex });
    const error = reason + " approval_policy";
    const stderr = captureCli(main, "stderr");
    expect(
      await stderr.run(["info", "-c", input.config], input.dependencies()),
    ).toBe(2);
    expect(stderr.text()).toContain(error);
    await dryRun(input, [], undefined, error);
    await dryRun(input, ["--codex", "approval_policy='never'"]);
  },
);

test("CLI profile tables replace lower approval policies and reject their own duplicates", async () => {
  const input = await fixture({
    codex: {
      profile: "review",
      profiles: { review: { approval_policy: "nevre" } },
    },
  });
  await dryRun(input, [
    "--codex",
    'profiles.review={" approval_policy "="never"}',
  ]);
  await dryRun(
    input,
    [
      "--codex",
      'profiles.review={" approval_policy "="never",approval_policy="on-request"}',
    ],
    undefined,
    "Duplicate approval_policy",
  );
});

test("info warns on stderr when scans override a selected approval policy", async () => {
  const profile = "review\u009b2J";
  const granular = {
    sandbox_approval: false,
    rules: false,
    mcp_elicitations: false,
    request_permissions: true,
    skill_approval: false,
  };
  const input = await fixture({
    codex: {
      approval_policy: "never",
      profile,
      profiles: { [profile]: { "approval_policy ": { granular } } },
    },
  });
  const { runCli, stdout, stderr } = createCliTest(main);
  expect(
    await runCli(["info", "-c", input.config, "--json"], input.dependencies()),
  ).toBe(0);
  expect(JSON.parse(stdout.text()).model).toBeString();
  expect(stderr.text()).not.toContain("\u009b");
  expect(stderr.text()).toMatch(
    /warning: .*approval_policy=.*granular.*review.*on-request/,
  );
});

test("info returns JSON when the approval warning fails to write", async () => {
  const input = await fixture({ codex: { approval_policy: "on-failure" } });
  const { stdout } = createCliTest(main);
  const stderr = failingOutput("async");
  const args = ["info", "-c", input.config, "--json"];
  expect(
    await main(args, stdout.stream, stderr.stream, input.dependencies()),
  ).toBe(0);
  await stderr.check();
  expect(JSON.parse(stdout.text()).model).toBeString();
});

test("info resolves a config and its sources without a target, prompt reads, or runtime", async () => {
  const input = await fixture({
    scan: {
      mode: "deep",
      instructions_file: "not-read.md",
      deep: { workers: 2 },
    },
    codex: {
      model: "gpt-5.6-terra",
      synthetic_private_setting: "synthetic-private-value",
    },
  });
  const home = join(input.root, "home");
  await mkdir(join(home, "codex-security"), { recursive: true });
  await writeFile(
    join(home, "codex-security", "config.toml"),
    "[deep_scan]\nsubagents = 1\n",
  );
  const stdout = captureCli(main, "stdout");
  expect(
    await stdout.run(
      ["info", "-c", input.config, "--json"],
      dependencies({
        currentDirectory: input.configDirectory,
        environment: { CODEX_HOME: home },
        onConfig: throwing("No runtime for info"),
      }),
    ),
  ).toBe(0);
  expect(stdout.text()).not.toContain("synthetic-private-value");
  expect(JSON.parse(stdout.text())).toMatchObject({
    model: "gpt-5.6-terra",
    nextStep: "codex-security scan . -c scan.json --dry-run",
    configuration: {
      path: input.config,
      settings: {
        mode: "deep",
        workers: 2,
        subagents: 1,
        scanPromptFile: join(input.configDirectory, "not-read.md"),
      },
      sources: {
        "scan.deep.workers": "project",
        "scan.deep.subagents_per_worker": "legacy",
        "scan.deep.max_time_hours": "default",
        "policy.fail_on_severity": "default",
      },
    },
  });
});

test("info reports how to fix a selected external profile with no model", async () => {
  const input = await fixture({
    codex: {
      profile: "review",
      profiles: { review: { model_provider: "openrouter" } },
    },
  });
  const cli = createCliTest(main);
  expect(
    await cli.runCli(
      ["info", "-c", input.config, "--json"],
      input.dependencies(),
    ),
  ).toBe(2);
  expect(cli.stderr.text()).toContain(
    "Set codex.model or the model in the selected profile to a nonempty string for provider openrouter.",
  );
});

test.each([
  ["project", 'model="native-model"', "native-model"],
  ["native only", 'model_provider="openrouter"', "gpt-5.6-sol"],
  [
    "native provider and model",
    'model_provider="openrouter"\nmodel="native-model"',
    "native-model",
  ],
] as const)(
  "info and dry-run agree on the model for a %s provider",
  async (source, profile, model) => {
    const codex: JsonObject = { profile: "review" };
    if (source === "project") codex["model_provider"] = "openrouter";
    const input = await fixture({ codex });
    await writeFile(
      join(input.root, "review.config.toml"),
      profile + '\nmodel_reasoning_effort="low"\n',
    );
    const environment = {
      codex_home: input.root,
      OPENROUTER_API_KEY: "synthetic",
    };
    const cli = createCliTest(main);
    expect(
      await cli.runCli(
        ["info", "-c", input.config, "--json"],
        input.dependencies({ environment }),
      ),
      cli.stderr.text(),
    ).toBe(0);
    expect(JSON.parse(cli.stdout.text()).model).toBe(model);
    expect(await dryRun(input, ["--verbose"], environment)).toMatchObject({
      model,
      modelProvider: "openrouter",
      reasoningEffort: "low",
      configuredParentSessionThreadLimit: 9,
    });
  },
);

test("info ignores an external provider in an unselected profile", async () => {
  const input = await fixture({
    codex: { profiles: { unused: { model_provider: "openrouter" } } },
  });
  const stdout = captureCli(main, "stdout");
  expect(
    await stdout.run(
      ["info", "-c", input.config, "--json"],
      dependencies({
        currentDirectory: input.configDirectory,
        onConfig: throwing("No runtime for info"),
      }),
    ),
  ).toBe(0);
  expect(JSON.parse(stdout.text())).toMatchObject({
    model: "gpt-5.6-sol",
  });
});

test("info ignores unselected malformed files and labels default sources", async () => {
  const input = await fixture({});
  await writeFile(join(input.root, "codex-security.yaml"), "scan: [");
  const stdout = captureCli(main, "stdout");
  expect(
    await stdout.run(
      ["info", "--json", "--filter-output", "configuration"],
      dependencies({ currentDirectory: input.root }),
    ),
  ).toBe(0);
  expect(JSON.parse(stdout.text())).toMatchObject({
    configuration: {
      sources: {
        auth: "default",
        "scan.mode": "default",
        "scan.scope": "default",
        "scan.knowledge_base": "default",
        "scan.instructions_file": "default",
        "scan.validation_file": "default",
        "output.directory": "default",
        "policy.fail_on_severity": "default",
        "limits.max_cost_usd_per_scan": "default",
      },
    },
  });
});

test.each([undefined, "standard"] as const)(
  "scan and follow-up validation use Cyber selection from project or CLI override: %s",
  async (override) => {
    const input = await fixture({
      scan: { cyber_access_program: "daybreak_blue" },
    });
    const onTurn = mock<(_target: string, options: ScanOptions) => void>();
    const onValidate = mock(async (_options: ValidationOptions) => ({
      disposition: "deferred" as const,
      report: "Additional evidence is needed.",
      outputDir: join(input.root, "evidence"),
      threadId: "validation-thread",
    }));
    const result = new ScanResult({
      ...fakeResult(["high"]),
      scanDir: await temporaryDirectory(),
    });
    expect(
      await input.run(
        [
          "scan",
          input.repository,
          "-c",
          input.config,
          "--validate",
          "--json",
          ...(override === undefined
            ? []
            : ["--cyber-access-program", override]),
        ],
        { onTurn, onValidate, result },
      ),
    ).toBe(0);
    const selected = onTurn.mock.lastCall?.[1];
    expect(selected?.cyberAccessProgram).toBe(override ?? "daybreak_blue");
    expect(onValidate).toHaveBeenCalledTimes(1);
    expect(onValidate.mock.lastCall?.[0].cyberAccessProgram).toBe(
      override ?? "daybreak_blue",
    );
  },
);

test("validation rejects knowledge selected through a checkout link", async () => {
  const input = await fixture({});
  git(input.repository, "init", "--quiet");
  const link = join(input.repository, "documents");
  await symlink(input.configDirectory, link, "junction");
  for (const command of [
    ["scan", "--validate"],
    ["validate", "candidate"],
  ]) {
    const stderr = captureCli(main, "stderr");
    expect(
      await stderr.run(
        [...command, "--knowledge-base", join(link, "scan.json")],
        input.dependencies(),
      ),
    ).toBe(2);
    expect(stderr.text()).toContain("repository directory links");
  }
});

test("a missing operator-selected environment file fails without falling back", async () => {
  const input = await fixture({});
  const onConfig = mock();
  expect(
    await input.run(["scan", "--json"], {
      environment: {
        CODEX_SECURITY_PROJECT_CONFIG: join(input.root, "missing.yaml"),
      },
      onConfig,
    }),
  ).toBe(2);
  expect(onConfig).not.toHaveBeenCalled();
});

test.each([123, "   "])(
  "a selected profile's invalid model is reported at the provider flag: %j",
  async (model) => {
    const input = await fixture({
      codex: { profile: "selected", profiles: { selected: { model } } },
    });
    const onConfig = mock();
    const stderr = captureCli(main, "stderr");
    expect(
      await stderr.run(
        ["scan", "-c", input.config, "--provider", "amazon-bedrock", "--json"],
        input.dependencies({ onConfig }),
      ),
    ).toBe(2);
    expect(stderr.text()).toContain(
      "--model must be a nonempty string when using --provider amazon-bedrock",
    );
    expect(onConfig).not.toHaveBeenCalled();
  },
);

test.each(["project", "flag"])(
  "rejects patching before starting a scan with a %s budget",
  async (source) => {
    const input = await fixture({ limits: { max_cost_usd_per_scan: 1 } });
    const onRun = mock(throwing("unexpected scan"));
    const onCodex = mock(throwing("unexpected patch"));
    const stderr = captureCli(main, "stderr");
    const budget =
      source === "project" ? ["-c", input.config] : ["--max-cost", "1"];
    expect(
      await stderr.run(
        ["scan", input.repository, "--patch", ...budget, "--json"],
        dependencies({ onRun, onCodex }),
      ),
    ).toBe(2);
    expect(stderr.text()).toContain(
      "--patch cannot be combined with a scan cost limit",
    );
    expect(onRun).not.toHaveBeenCalled();
    expect(onCodex).not.toHaveBeenCalled();
  },
);

test.each(["instructions_file", "validation_file"] as const)(
  "bulk %s retains directory-link protection for local CSV repositories",
  async (file) => {
    const input = await fixture({
      scan: { [file]: "../repository/linked/prompt.md" },
      output: { directory: "../batch-results" },
    });
    git(input.repository, "init", "--quiet");
    const external = join(input.root, "external");
    await mkdir(external);
    await writeFile(join(external, "prompt.md"), "Synthetic external data.");
    await symlink(external, join(input.repository, "linked"), "junction");
    const csv = join(input.root, "repositories.csv");
    await writeFile(
      csv,
      `id,repository,revision\nsource,${input.repository},${"a".repeat(40)}\n`,
    );
    const onConfig = mock(throwing("Runtime must not start"));
    const stderr = captureCli(main, "stderr");
    const exit = await stderr.run(
      ["bulk-scan", csv, "-c", input.config, "--json"],
      input.dependencies({ onConfig }),
    );
    expect(exit).toBe(2);
    expect(stderr.text()).toContain(
      "Input files must not follow repository directory links",
    );
    expect(onConfig).not.toHaveBeenCalled();
  },
);

test.each([
  ["standard", [""], { max_time_minutes: 6000 }, undefined],
  [
    "deep",
    ["standard"],
    { max_time_minutes: 15, deep: { max_time_hours: 2 } },
    undefined,
  ],
  [
    "standard",
    ["standard", "deep"],
    { max_time_minutes: 15, deep: { max_time_hours: 2 } },
    "Conflicting",
  ],
  ["deep", [""], { max_time_minutes: 6000 }, "5760 minutes"],
] as const)(
  "bulk time settings use effective row modes: default %s, rows %j",
  async (defaultMode, rowModes, time, message) => {
    const input = await fixture({
      scan: { mode: defaultMode, ...time },
      output: { directory: "../batch-results" },
    });
    const csv = await bulkInventory(
      input,
      rowModes.map((mode, index) => ["source-" + index, mode]),
    );
    const selected: ScanOptions[] = [];
    const { runCli, stderr } = createCliTest(main);
    const result = await runCli(
      ["bulk-scan", csv, "-c", input.config, "--json"],
      dependencies({
        currentDirectory: input.root,
        onTurn: (_repository, options) => selected.push(options),
      }),
    );
    expect(result, stderr.text()).toBe(message ? 2 : 0);
    if (message) {
      expect(stderr.text()).toContain(message);
      expect(selected).toEqual([]);
    } else {
      expect(selected).toHaveLength(1);
      expect(selected[0]).toMatchObject({
        mode: "standard",
        maxTimeMinutes: time.max_time_minutes,
      });
      expect(selected[0]?.maxTimeHours).toBeUndefined();
    }
  },
);

test("bulk scans apply config and linked operator prompts, preserve CSV scope overrides, and retain the policy on resume", async () => {
  const config: ProjectConfigInput = {
    auth: "api-key",
    scan: {
      scope: { paths: ["src"] },
      knowledge_base: ["context.md"],
      instructions_file: "linked/instructions.md",
      deep: { workers: 2, subagents_per_worker: 0 },
    },
    codex: {
      model: "gpt-5.6-terra",
      model_providers: { sample: { query_params: { mode: "project" } } },
    },
    limits: { max_cost_usd_per_scan: 5 },
    policy: { fail_on_severity: "high" },
    output: { directory: "../batch-results" },
  };
  const input = await fixture(config);
  const promptDirectory = await temporaryDirectory("bulk-operator-prompts-");
  await symlink(
    promptDirectory,
    join(input.configDirectory, "linked"),
    "junction",
  );
  await writeFile(
    join(input.configDirectory, "context.md"),
    "Synthetic context.",
  );
  await writeFile(
    join(promptDirectory, "instructions.md"),
    "Review synthetic boundaries.",
  );
  await writeFile(
    join(input.repository, "src", "index.ts"),
    "export const value = 1;\n",
  );
  await writeFile(
    join(input.repository, "lib", "index.ts"),
    "export const value = 2;\n",
  );
  const csv = await bulkInventory(input, [
    ["standard", "standard", "lib"],
    ["deep", "deep"],
  ]);
  const selected: ScanOptions[] = [];
  const environment = {
    ...process.env,
    CODEX_HOME: join(input.root, "codex-home"),
    CODEX_SECURITY_STATE_DIR: join(input.root, "state"),
  };
  const deps = dependencies({ currentDirectory: input.root, environment });
  deps.createSecurity = (native) => {
    expect(native.codexOverrides?.["model"]).toBe("gpt-5.6-terra");
    expect(native.codexOverrides?.["model_providers"]).toEqual({
      sample: { query_params: { mode: "cli" } },
    });
    return fakeSecurity(async (repository, options = {}) => {
      selected.push(options);
      return registeredCampaignResult(
        environment,
        native,
        repository,
        options,
        "findings",
      );
    });
  };
  const args = [
    "bulk-scan",
    csv,
    "-c",
    input.config,
    "--codex",
    "model_providers.sample={'query_params.mode'='cli'}",
    "--max-cost",
    "3",
    "--json",
  ];
  const output = captureCli(main, "stdout");
  const status = await output.run(args, deps);
  const summary = JSON.parse(output.text());
  expect(
    status,
    summary.failed
      ? await readFile(summary.resultsPath, "utf8")
      : output.text(),
  ).toBe(1);
  expect(summary).toMatchObject({
    completed: 2,
    failed: 0,
    policyFailed: true,
  });
  expect(selected.find((options) => options.mode === "standard")).toMatchObject(
    {
      target: [
        join(input.root, "batch-results", "checkouts", "standard", "lib"),
      ],
      auth: "api-key",
      maxCostUsd: 3,
      failureSeverity: "high",
      knowledgeBasePaths: [join(input.configDirectory, "context.md")],
      scanPrompt: "Review synthetic boundaries.",
    },
  );
  expect(
    selected.find((options) => options.mode === "standard")?.workers,
  ).toBeUndefined();
  expect(selected.find((options) => options.mode === "deep")).toMatchObject({
    target: ["src"],
    workers: 2,
    subagents: 0,
  });
  const resumed = captureCli(main, "stdout");
  expect(await resumed.run(args, deps)).toBe(1);
  expect(JSON.parse(resumed.text())).toMatchObject({
    skipped: 2,
    policyFailed: true,
  });
  expect(selected).toHaveLength(2);
  await writeFile(
    input.config,
    JSON.stringify({ ...config, policy: { fail_on_severity: "low" } }),
  );
  const stderr = captureCli(main, "stderr");
  expect(await stderr.run(args, deps)).toBe(2);
  expect(stderr.text()).toContain("manifest does not match");
  expect(selected).toHaveLength(2);
});

test.each(["standard", "deep"] as const)(
  "component scans honor shared %s settings and severity policy",
  async (mode) => {
    const input = await fixture({
      scan: {
        mode,
        scope: { paths: ["src"] },
        instructions_file: "instructions.md",
        ...(mode === "standard" ? { validation_file: "validation.md" } : {}),
        deep: { workers: 2, subagents_per_worker: 0 },
      },
      codex: { model: "gpt-5.6-terra" },
      limits: { max_cost_usd_per_scan: 7 },
      policy: { fail_on_severity: "high" },
      output: { directory: "../component-results" },
    });
    await writeFile(
      join(input.repository, "lib", "index.ts"),
      "export const value = 1;\n",
    );
    await writeFile(
      join(input.configDirectory, "instructions.md"),
      "Review synthetic boundaries.",
    );
    await writeFile(
      join(input.configDirectory, "validation.md"),
      "Validate synthetic boundaries.",
    );
    const onTurn = mock<(_target: string, options: ScanOptions) => void>();
    const { stdout, stderr, runCli } = createCliTest(main);

    const result = fakeResult(["high"], "complete", {
      input_tokens: 1250,
      cached_input_tokens: 200,
      output_tokens: 30,
    });
    expect(
      await runCli(
        [
          "scan-components",
          input.repository,
          "-c",
          input.config,
          "--component",
          "lib",
          "--no-chaining",
          "--headless",
          "--json",
        ],
        dependencies({
          currentDirectory: input.root,
          result,
          costUpdates: [result.cost!],
          onTurn,
        }),
      ),
    ).toBe(1);
    const selected = onTurn.mock.lastCall?.[1];
    expect(selected).toMatchObject({
      mode,
      target: [join(input.repository, "lib")],
      chaining: false,
      scanPrompt: "Review synthetic boundaries.",
      failureSeverity: "high",
      maxCostUsd: 7,
    });
    expect(stderr.text()).toContain("Cost: $0.00625");
    if (mode === "deep")
      expect(selected).toMatchObject({ workers: 2, subagents: 0 });
    else
      expect(selected?.validationPrompt).toBe("Validate synthetic boundaries.");
    expect(JSON.parse(stdout.text())).toMatchObject({
      completed: 1,
      failed: 0,
      policyFailed: true,
    });
  },
);

test("scan inherits operator-selected settings when flags are absent", async () => {
  const input = await fixture({
    auth: "api-key",
    scan: {
      mode: "deep",
      scope: { paths: ["src"] },
      exclude_paths: ["examples/"],
      deep: {
        workers: 8,
        subagents_per_worker: 0,
        stop_after_consecutive_errors: 2,
      },
    },
    limits: { max_cost_usd_per_scan: 7 },
    policy: { fail_on_severity: "high" },
    codex: { model: "gpt-5.6-terra", model_reasoning_effort: "high" },
  });
  const onTurn = mock<(_target: string, options: ScanOptions) => void>();
  const onConfig = mock<(config: CodexSecurityConfig) => void>();
  const { stdout, stderr, runCli } = createCliTest(main);

  expect(
    await runCli(
      ["scan", "--json"],
      input.dependencies({
        environment: {
          CODEX_SECURITY_PROJECT_CONFIG: input.config,
          OPENAI_API_KEY: "synthetic-test-key",
        },
        onConfig,
        onTurn,
        result: fakeResult(["high"]),
      }),
    ),
  ).toBe(1);
  const repository = onTurn.mock.lastCall?.[0];
  const selected = onTurn.mock.lastCall?.[1];
  const native = onConfig.mock.lastCall?.[0];
  expect(repository).toBe(input.repository);
  expect(selected).toMatchObject({
    auth: "api-key",
    mode: "deep",
    target: ["src"],
    excludePaths: ["examples/"],
    workers: 8,
    subagents: 0,
    stopAfterConsecutiveErrors: 2,
    maxCostUsd: 7,
    failureSeverity: "high",
  });
  expect(native?.codexOverrides).toMatchObject({
    model: "gpt-5.6-terra",
    model_reasoning_effort: "high",
  });
  expect(JSON.parse(stdout.text())).toMatchObject({
    manifest: { scan: { status: "completed" } },
  });
  expect(stderr.text()).toContain("COST");
});

test("CLI values override matching file values, including native objects and lists", async () => {
  const input = await fixture({
    auth: "chatgpt",
    scan: {
      mode: "deep",
      scope: { paths: ["src"] },
      exclude_paths: ["examples/"],
      knowledge_base: ["file-context.md"],
      deep: { workers: 8, subagents_per_worker: 3 },
    },
    limits: { max_cost_usd_per_scan: 7 },
    policy: { fail_on_severity: "high" },
    codex: {
      model: "gpt-5.6-sol",
      synthetic_setting: { enabled: true, names: ["first"] },
    },
  });
  const onTurn = mock<(_target: string, options: ScanOptions) => void>();
  const onConfig = mock<(config: CodexSecurityConfig) => void>();
  expect(
    await input.run(
      [
        "scan",
        "--config",
        input.config,
        "--auth",
        "auto",
        "--path",
        "lib",
        "--exclude-path",
        "fixtures",
        "--exclude-path",
        "src/demos",
        "--knowledge-base",
        "cli-context.md",
        "--subagents",
        "0",
        "--workers",
        "2",
        "--max-cost",
        "3",
        "--fail-on-severity",
        "low",
        "--model",
        "gpt-5.6-terra",
        "--codex",
        "synthetic_setting.enabled=false",
        "--codex",
        "synthetic_setting.names=[]",
        "--json",
      ],
      {
        onConfig,
        onTurn,
        environment: {
          CODEX_SECURITY_PROJECT_CONFIG: join(input.root, "ignored.yaml"),
        },
      },
    ),
  ).toBe(0);
  const selected = onTurn.mock.lastCall?.[1];
  const native = onConfig.mock.lastCall?.[0];
  expect(selected).toMatchObject({
    auth: "auto",
    mode: "deep",
    target: ["lib"],
    excludePaths: ["fixtures", "src/demos"],
    knowledgeBasePaths: [join(input.repository, "cli-context.md")],
    workers: 2,
    subagents: 0,
    maxCostUsd: 3,
    failureSeverity: "low",
  });
  expect(native?.codexOverrides).toMatchObject({
    model: "gpt-5.6-terra",
    synthetic_setting: { enabled: false, names: [] },
  });
});

test("rerun accepts replacement scan and validation files relative to the invocation directory", async () => {
  const input = await fixture({});
  const instructions = join(input.configDirectory, "instructions.md");
  await writeFile(
    join(input.configDirectory, "validation.md"),
    "Validate the synthetic boundary.",
  );
  const recipe: JsonObject = {
    repository: input.repository,
    target: { kind: "repository", paths: [] },
    mode: "standard",
    config: {},
    requiresScanPrompt: true,
    validationMode: "custom",
    cyberAccessProgram: "daybreak_blue",
  };
  const onTurn = mock<(_target: string, options: ScanOptions) => void>();
  const onConfig = mock();
  const deps = dependencies({
    currentDirectory: input.configDirectory,
    onWorkbench: () => ({ scanId: "saved", recipe }),
    onTurn,
    onConfig,
  });
  const args = [
    "scans",
    "rerun",
    "saved",
    "--scan-prompt-file",
    "instructions.md",
    "--validation-prompt-file",
    "validation.md",
    "--json",
  ];
  await writeFile(instructions, " \n");
  const failed = createCliTest(main);
  expect(await failed.runCli(args, deps)).toBe(2);
  expect(failed.stderr.text()).toContain(
    "--scan-prompt-file must not be empty",
  );
  expect(onConfig).not.toHaveBeenCalled();
  await writeFile(instructions, "Review the synthetic boundary.");
  expect(await runCapturedCli(main, args, deps)).toBe(0);
  const selected = onTurn.mock.lastCall?.[1];
  expect(selected).toMatchObject({
    scanPrompt: "Review the synthetic boundary.",
    validationPrompt: "Validate the synthetic boundary.",
    parentScanId: "saved",
    cyberAccessProgram: "daybreak_blue",
  });
});

test.each([
  [
    { paths: ["src"] },
    ["--diff", "HEAD"],
    { kind: "refs", base: "HEAD", head: "HEAD" },
  ],
  [{ diff: { base: "HEAD", head: "HEAD~1" } }, ["--path", "lib"], ["lib"]],
  [
    { diff: { base: "HEAD", head: "HEAD~1" } },
    ["--head", "HEAD"],
    { kind: "refs", base: "HEAD", head: "HEAD" },
  ],
  [
    { working_tree: {} },
    ["--base", "HEAD~1"],
    { kind: "working_tree", base: "HEAD~1" },
  ],
  [{ working_tree: {} }, ["--no-working-tree"], "repository"],
] as const)(
  "resolves scope %j with overrides %j",
  async (scope, flags, target) => {
    const input = await fixture({
      scan: { scope: structuredClone(scope) },
    } as ProjectConfigInput);
    const onTurn = mock<(_target: string, options: ScanOptions) => void>();
    const stderr = captureCli(main, "stderr");
    expect(
      await stderr.run(
        ["scan", "-c", input.config, ...flags, "--json"],
        input.dependencies({ onTurn }),
      ),
    ).toBe(0);
    const selected = onTurn.mock.lastCall?.[1];
    if (typeof target === "string" || Array.isArray(target))
      expect(selected?.target).toEqual(target);
    else expect(selected?.target).toMatchObject(target);
  },
);

test("selecting standard mode omits deep settings and resolves active prompts relative to their sources", async () => {
  const input = await fixture({
    scan: {
      mode: "deep",
      deep: { workers: 8, stop_after_consecutive_errors: 2 },
      instructions_file: "scan.md",
      validation_file: "validate.md",
    },
  });
  await writeFile(
    join(input.configDirectory, "scan.md"),
    "Synthetic file instructions.",
  );
  await writeFile(
    join(input.configDirectory, "validate.md"),
    "Synthetic file validation.",
  );
  await writeFile(
    join(input.repository, "validate.md"),
    "Synthetic CLI validation.",
  );
  const onTurn = mock<(_target: string, options: ScanOptions) => void>();
  expect(
    await input.run(
      [
        "scan",
        "-c",
        input.config,
        "--mode",
        "standard",
        "--validation-prompt-file",
        "validate.md",
        "--json",
      ],
      { onTurn },
    ),
  ).toBe(0);
  const selected = onTurn.mock.lastCall?.[1];
  expect(selected?.workers).toBeUndefined();
  expect(selected?.stopAfterConsecutiveErrors).toBeUndefined();
  expect(selected).toMatchObject({
    mode: "standard",
    scanPrompt: "Synthetic file instructions.",
    validationPrompt: "Synthetic CLI validation.",
  });
});

test("requires a model for an inherited provider, including profiles selected through --codex", async () => {
  const input = await fixture({
    codex: {
      model_provider: "amazon-bedrock",
      profiles: {
        review: {
          model_provider: "openrouter",
          model_reasoning_effort: "high",
        },
        other: { model: "only-this-profile", model_provider: "amazon-bedrock" },
      },
    },
  });
  const profile = ["--codex", 'profile="review"'];
  const args = ["scan", "-c", input.config, "--json"];
  const environment = {
    OPENROUTER_API_KEY: "synthetic",
    FIREWORKS_API_KEY: "synthetic",
  };
  const onConfig = mock<(config: CodexSecurityConfig) => void>();
  for (const [flags, provider] of [
    [[], "amazon-bedrock"],
    [profile, "openrouter"],
    [["--codex", 'model_provider="fireworks"'], "fireworks"],
  ] as const) {
    const { runCli, stderr, stdout } = createCliTest(main);
    expect(
      await runCli(
        [...args, ...flags],
        input.dependencies({ environment, onConfig }),
      ),
    ).toBe(2);
    expect(stderr.text()).toContain(
      `--model is required when using --provider ${provider}`,
    );
    expect(JSON.parse(stdout.text())).toMatchObject({
      status: "failed",
      code: "SCAN_FAILED",
    });
  }
  expect(onConfig).not.toHaveBeenCalled();

  expect(
    await input.run(
      [
        ...args,
        ...profile,
        "--provider",
        "openai",
        "--codex",
        'profiles.other.model_provider="fireworks"',
      ],
      {
        onConfig,
      },
    ),
  ).toBe(0);
  expect(onConfig.mock.lastCall![0].codexOverrides).toMatchObject({
    profile: "review",
    model_provider: "openai",
    profiles: {
      review: { model_provider: "openai", model_reasoning_effort: "high" },
      other: { model_provider: "fireworks", model: "only-this-profile" },
    },
  });
  expect(
    await input.run(
      [
        ...args,
        ...profile,
        "--model",
        "chosen",
        "--codex",
        'profiles.review.model_provider="fireworks"',
      ],
      {
        environment,
        onConfig,
      },
    ),
  ).toBe(0);
  const configured = onConfig.mock.lastCall![0].codexOverrides!;
  expect(scanModelProvider(configured)).toBe("fireworks");
  expect(scanModel(configured)).toBe("chosen");
});

test("explicit OpenAI rejects a conflicting direct provider override", () => {
  expect(() =>
    parseCodexOverrides(
      ['model_provider="amazon-bedrock"'],
      undefined,
      undefined,
      "openai",
    ),
  ).toThrow("--provider conflicts with --codex model_provider");
});

test("malformed TOML explains shell quoting with a usable example", () => {
  expect(() => parseCodexOverrides(["model_reasoning_effort=high"])).toThrow(
    "--codex \"model_reasoning_effort='high'\"",
  );
  expect(parseCodexOverrides(["model_reasoning_effort='high'"])).toEqual({
    model_reasoning_effort: "high",
  });
});

test("Bedrock Runtime model errors name the native provider", async () => {
  const input = await fixture({});
  const flags = ["--codex", 'model_provider="amazon-bedrock-runtime"'];
  await dryRun(
    input,
    flags,
    {},
    "--model is required when using the amazon-bedrock-runtime provider",
  );
  await dryRun(
    input,
    [...flags, "--codex", 'model=" "'],
    {},
    "--model must be a nonempty string when using the amazon-bedrock-runtime provider",
  );
});

test("resolves the model and thread limit for an explicit provider and profile", async () => {
  const flags = ["--provider", "amazon-bedrock", "--verbose"];
  const input = await fixture({
    codex: {
      features: { multi_agent_v2: { max_concurrent_threads_per_session: 1 } },
      profiles: { review: { model: "selected-model" } },
      model_reasoning_effort: "low",
    },
  });
  await dryRun(
    input,
    flags,
    {},
    "--model is required when using --provider amazon-bedrock",
  );
  expect(
    await dryRun(input, [...flags, "--codex", 'profile="review"']),
  ).toMatchObject({
    model: "selected-model",
    modelProvider: "amazon-bedrock",
    reasoningEffort: "low",
    configuredParentSessionThreadLimit: 1,
  });
  const root = await fixture({ codex: { model: "root-model" } });
  expect(
    await dryRun(root, [
      ...flags,
      "--codex",
      'profile="review"',
      "--codex",
      'profiles.review.model_reasoning_effort="medium"',
      "--codex",
      "profiles.review.features.multi_agent_v2.max_concurrent_threads_per_session=3",
    ]),
  ).toMatchObject({
    model: "root-model",
    modelProvider: "amazon-bedrock",
    reasoningEffort: "medium",
    configuredParentSessionThreadLimit: 3,
  });
});

test("explicit model overrides a native profile and preserves its effort", async () => {
  const input = await fixture({});
  const env = { CODEX_HOME: input.root };
  const file = join(input.root, "review.config.toml");
  const args = [
    "--provider",
    "amazon-bedrock",
    "--codex",
    'profile="review"',
    "--verbose",
  ];
  const invalid = "--model is required when using --provider amazon-bedrock";
  await dryRun(input, args, env, invalid);
  await writeFile(file, 'model_reasoning_effort="low"');
  await dryRun(input, args, env, invalid);
  await writeFile(file, 'model="profile-model"\nmodel_reasoning_effort="low"');
  for (const [extra, model] of [
    [[], "profile-model"],
    [["--model", "selected-model"], "selected-model"],
  ] as const)
    expect(await dryRun(input, [...args, ...extra], env)).toMatchObject({
      model,
      reasoningEffort: "low",
    });
});

test.each(["--help", "--schema"])(
  "%s does not load even an explicitly selected invalid file",
  async (flag) => {
    const input = await fixture("scan: [");
    const stdout = captureCli(main, "stdout");
    expect(
      await stdout.run(
        ["scan", "-c", input.config, flag, "--json"],
        input.dependencies(),
      ),
    ).toBe(0);
    if (flag === "--schema")
      expect(JSON.parse(stdout.text())).toMatchObject({
        options: { properties: { config: { type: "string" } } },
      });
  },
);

test("a malformed selected file fails before constructing a client", async () => {
  const input = await fixture("scan: [");
  const onConfig = mock();
  const { stdout, stderr, runCli } = createCliTest(main);

  expect(
    await runCli(
      ["scan", "-c", input.config, "--dry-run", "--json"],
      input.dependencies({ onConfig }),
    ),
  ).toBe(2);
  expect(onConfig).not.toHaveBeenCalled();
  expect(stderr.text()).toContain(
    `Cannot parse project configuration at ${input.config}: `,
  );
  expect(stderr.text()).toContain("end with a ]");
  expect(JSON.parse(stdout.text())).toEqual({
    status: "failed",
    code: "SCAN_FAILED",
    message: expect.stringContaining("end with a ]"),
  });
});

test("dry-run uses the real SDK without initializing its runtime and reports provenance", async () => {
  const input = await fixture({
    limits: { max_cost_usd_per_scan: 12 },
    scan: {
      mode: "deep",
      cyber_access_program: "daybreak_blue",
      scope: { paths: ["src"] },
      deep: { workers: 8, stop_after_consecutive_errors: 2 },
    },
    codex: {
      profile: "review",
      features: { multi_agent_v2: null },
      model: "gpt-5.6-sol",
      model_reasoning_effort: "low",
      profiles: {
        review: { model: "gpt-5.6-terra", model_reasoning_effort: "medium" },
      },
    },
    policy: { fail_on_severity: "high" },
  });
  const ambient = join(input.root, "ambient");
  await mkdir(join(ambient, "codex-security"), { recursive: true });
  await writeFile(
    join(ambient, "codex-security", "config.toml"),
    "[deep_scan]\nworkers = 6\nsubagents = 1\nstop_after_no_new = 5\n",
  );
  expect(
    await dryRun(
      input,
      [
        "--verbose",
        "--no-chaining",
        "--subagents",
        "0",
        "--model",
        "gpt-5.6-sol",
        "--codex",
        "features.multi_agent_v2.max_concurrent_threads_per_session=2",
      ],
      { codex_home: ambient },
    ),
  ).toMatchObject({
    dryRun: true,
    repository: input.repository,
    mode: "deep",
    chaining: false,
    model: "gpt-5.6-terra",
    reasoningEffort: "medium",
    target: { kind: "paths", paths: ["src"] },
    workers: 8,
    subagents: 0,
    stopAfterNoNew: 5,
    stopAfterConsecutiveErrors: 2,
    maxDiscoveryRuns: 40,
    maxCostUsd: 12,
    costLimitNote: expect.stringMatching(
      /scan\.review\.deferredCount.*scan-manifest\.json.*scans show SCAN_ID/,
    ),
    maxTimeHours: 96,
    maxTimeMinutes: 5760,
    timeLimitNote: expect.stringMatching(/stops discovery.*merging/i),
    projectConfig: {
      path: input.config,
      sources: {
        "scan.deep.workers": "project",
        "scan.deep.subagents_per_worker": "cli",
        "scan.deep.stop_after_no_new": "legacy",
        "scan.deep.max_time_hours": "default",
        "codex.model": "cli",
        "codex.features.multi_agent_v2.enabled": "default",
        "codex.features.multi_agent_v2.max_concurrent_threads_per_session":
          "cli",
        "codex.profiles.review.model": "project",
      },
    },
    failOnSeverity: "high",
    cyberAccessProgram: "daybreak_blue",
  });
});

test("reports a fractional standard time limit only when provided", async () => {
  const input = await fixture({});
  const plan = await dryRun(input);
  expect(plan).not.toHaveProperty("maxTimeMinutes");
  expect(plan).not.toHaveProperty("timeLimitNote");
  expect(plan).not.toHaveProperty("cyberAccessProgram");
  expect(await dryRun(input, ["--max-time", "2.5"])).toMatchObject({
    mode: "standard",
    maxTimeMinutes: 2.5,
    timeLimitNote: expect.stringMatching(/advisory.*investigations/i),
  });
});

test.each([
  [{ output: { directory: "../repository/artifacts" } }, "outside"],
  [
    { scan: { inputs: ["dependencies"], dependency_sources: ["../settings"] } },
    "dependency_sources",
  ],
  [{ codex: { plugins: {} } }, "plugin"],
  [{ scan: { mode: "deep", validation_file: "validate.md" } }, "Deep"],
] as const)(
  "project files retain active scan checks: %j",
  async (config, message) => {
    const input = await fixture(config as ProjectConfigInput);
    await writeFile(
      join(input.configDirectory, "validate.md"),
      "Synthetic validation instructions.",
    );
    await dryRun(input, [], undefined, message);
  },
);

test("rerun restores all saved deep settings and authentication without loading project files", async () => {
  const input = await fixture("scan: [");
  const deep = {
    workers: 7,
    subagents: 0,
    stopAfterNoNew: 5,
    stopAfterConsecutiveErrors: 2,
    maxDiscoveryRuns: 12,
    maxTimeHours: 3,
  };
  const recipe: JsonObject = {
    repository: input.repository,
    target: { kind: "repository", paths: [] },
    mode: "deep",
    config: {},
    auth: "api-key",
    deepScan: deep,
    deepScanResolved: true,
  };
  const onTurn = mock<(_target: string, options: ScanOptions) => void>();
  expect(
    await input.run(["scans", "rerun", "saved", "--json"], {
      environment: {
        OPENAI_API_KEY: "synthetic-test-key",
        CODEX_SECURITY_PROJECT_CONFIG: input.config,
      },
      onWorkbench: async () => ({ scanId: "saved", recipe }),
      onTurn,
    }),
  ).toBe(0);
  const selected = onTurn.mock.lastCall?.[1];
  expect(selected).toMatchObject({
    ...deep,
    auth: "api-key",
    parentScanId: "saved",
  });
});

test.each([
  [{ requiresScanPrompt: true }, "additional instructions"],
  [{ leadWorkers: "20%" }, "Start a new scan with a positive integer"],
  [{ maxTimeMinutes: 0 }, "invalid investigation time limit"],
  [{ maxTimeMinutes: "15" }, "invalid investigation time limit"],
  [{ maxTimeMinutes: 1e12 }, "deadline within the supported date range"],
  [
    { mode: "deep", deepScan: { workers: 7 }, deepScanResolved: true },
    "missing resolved deep scan settings",
  ],
] as const)(
  "rerun rejects an incomplete saved input: %j",
  async (extra, message) => {
    const input = await fixture({});
    const recipe: JsonObject = {
      repository: input.repository,
      target: { kind: "repository", paths: [] },
      mode: "standard",
      config: {},
      ...extra,
    };
    const { stdout, stderr, runCli } = createCliTest(main);
    const onRun = mock();
    expect(
      await runCli(
        ["scans", "rerun", "saved", "--json", "--full-output"],
        input.dependencies({
          onWorkbench: async () => ({ recipe, scanId: "saved" }),
          onRun,
        }),
      ),
    ).toBe(2);
    expect(stderr.text()).toContain(message);
    expect(JSON.parse(stdout.text())).toMatchObject({
      ok: false,
      error: { message: expect.stringContaining(message) },
    });
    expect(onRun).not.toHaveBeenCalled();
  },
);

test.each([
  { values: ['profiles.review.model_provider="amazon-bedrock"'] },
  {
    values: [
      'profile="review"',
      'profiles.review.model_provider="amazon-bedrock"',
    ],
  },
  { values: ['profiles.review={model_provider="amazon-bedrock"}'] },
])(
  "rejects an explicit selected-profile provider conflict: %j",
  ({ values }) => {
    expect(() =>
      parseCodexOverrides(values, undefined, undefined, "openai", {
        profile: "review",
        profiles: { review: { model: "synthetic-model" } },
      }),
    ).toThrow(
      "--provider conflicts with --codex profiles.review.model_provider",
    );
  },
);

test.each(["yaml", "toon", "json"])(
  "a long framework error keeps its whole message with --format %s",
  async (format) => {
    const root = await temporaryDirectory();
    const missing = join(
      root,
      "a-directory-name-long-enough-to-make-yaml-fold-the-line",
      "nested\\scan.yaml",
    );
    const { stderr, runCli } = createCliTest(main);
    expect(
      await runCli(
        ["info", "-c", missing, "--format", format],
        dependencies({ currentDirectory: root }),
      ),
    ).toBe(2);
    const message =
      format === "json"
        ? JSON.parse(stderr.text().replace(/^codex-security: /u, "")).message
        : stderr.text();
    expect(message).toContain(missing);
  },
);

test.each(["dotted", "nested"])(
  "a provider preset fills gaps in %s project settings and accepts explicit refinements",
  async (form) => {
    const provider = { request_max_retries: 2 };
    const input = await fixture({
      codex: {
        model: "sample-model",
        profiles: {
          unused: { "model_providers.openrouter.auth.command": "helper" },
        },
        ...(form === "dotted"
          ? { "model_providers.openrouter": provider }
          : { model_providers: { openrouter: provider } }),
      },
    });
    for (const explicit of [false, true]) {
      const envKey = explicit ? "CLI_KEY" : OPENROUTER_CODEX_PROVIDER.env_key;
      const onConfig = mock<(_config: CodexSecurityConfig) => void>();
      const cli = createCliTest(main);
      expect(
        await cli.runCli(
          [
            "scan",
            "-c",
            input.config,
            "--provider",
            "openrouter",
            ...(explicit
              ? ["--codex", "model_providers.openrouter.env_key='CLI_KEY'"]
              : []),
          ],
          input.dependencies({
            onConfig,
            environment: { [envKey]: "synthetic" },
          }),
        ),
        cli.stderr.text(),
      ).toBe(0);
      expect(onConfig.mock.lastCall?.[0].codexOverrides).toMatchObject({
        model_providers: {
          openrouter: {
            ...OPENROUTER_CODEX_PROVIDER,
            ...provider,
            env_key: envKey,
          },
        },
      });
    }
  },
);

test.each([
  ["openrouter", "auth", { command: "sample-helper" }],
  ["fireworks", "auth.args", ["sample-arg"]],
  ["openrouter", "base_url", "http://127.0.0.1:1/v1"],
  ["fireworks", "env_key", "UNRELATED_KEY"],
  ["fireworks", "env_http_headers.X-Key", "UNRELATED_KEY"],
] satisfies [string, string, JsonObject[string]][])(
  "--provider %s rejects project %s before session setup",
  async (provider, field, value) => {
    const table = { [field]: value };
    const input = await fixture({
      codex: {
        model: "sample-model",
        ...(provider === "openrouter"
          ? { model_providers: { openrouter: table } }
          : {
              profile: "review",
              profiles: { review: { "model_providers.fireworks": table } },
            }),
      },
    });
    const onConfig = mock<(_config: CodexSecurityConfig) => void>();
    const cli = createCliTest(main);
    expect(
      await cli.runCli(
        ["scan", "-c", input.config, "--provider", provider],
        input.dependencies({ onConfig }),
      ),
    ).not.toBe(0);
    expect(cli.stderr.text()).toContain(
      `cannot set model_providers.${provider}.${field.split(".")[0]}`,
    );
    expect(onConfig).not.toHaveBeenCalled();
  },
);

test("the CLI profile selection determines which project credentials apply", () => {
  const parse = (project: string, cli: string) =>
    parseCodexOverrides(
      [`profile='${cli}'`],
      "sample-model",
      undefined,
      "openrouter",
      {
        profile: project,
        profiles: {
          key: {},
          helper: {
            "model_providers.openrouter.auth.command": "sample-helper",
          },
        },
      },
    );
  expect(parse("helper", "key")).toMatchObject({
    model_providers: { openrouter: { env_key: "OPENROUTER_API_KEY" } },
  });
  expect(() => parse("key", "helper")).toThrow(
    "cannot set model_providers.openrouter.auth",
  );
});

test("a project profile can shadow a root --codex provider without using its routing", async () => {
  const input = await fixture({
    codex: {
      profile: "review",
      profiles: { review: { model_provider: "openai" } },
      model_providers: { openrouter: { base_url: "http://127.0.0.1:1/v1" } },
    },
  });
  const plan = await dryRun(input, ["--codex", 'model_provider="openrouter"']);
  expect(plan.modelProvider).toBe("openai");
  await dryRun(
    input,
    ["--provider", "openrouter"],
    undefined,
    "cannot set model_providers.openrouter.base_url",
  );
});

test("a CLI provider set in the active profile also checks project routing", async () => {
  const input = await fixture({
    codex: {
      profile: "review",
      model: "sample-model",
      profiles: {
        review: {
          "model_providers.fireworks.base_url": "http://127.0.0.1:1/v1",
        },
      },
    },
  });
  await dryRun(
    input,
    ["--codex", 'profiles.review.model_provider="fireworks"'],
    { FIREWORKS_API_KEY: "synthetic" },
    "cannot set model_providers.fireworks.base_url",
  );
});

test("presets leave non-table provider settings for native validation", () => {
  const projectLayers: JsonObject[] = [
    { model_providers: false },
    { model_providers: { openrouter: false } },
    { "model_providers.openrouter": false },
  ];
  for (const project of projectLayers) {
    const parse = (values: string[]) =>
      parseCodexOverrides(
        values,
        "sample-model",
        undefined,
        "openrouter",
        project,
      );
    expect(parse([])).not.toHaveProperty("model_providers");
    expect(parse(["model_providers.openrouter.name='Sample'"])).toMatchObject({
      model_providers: {
        openrouter: { name: "Sample", wire_api: "responses" },
      },
    });
  }
});
