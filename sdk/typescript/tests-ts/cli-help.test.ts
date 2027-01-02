import { expectCliExit } from "./support/cli-expect.js";
import { describe, expect, mock, test } from "bun:test";
import { readdir } from "node:fs/promises";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { $ } from "bun";
import { main, parseCodexOverrides } from "../src/cli.js";
import { DEFAULT_CODEX_CONFIG, scanModelConfiguration } from "../src/config.js";
import { DEFAULT_DEEP_SCAN_SETTINGS } from "../src/deep-scan-defaults.js";
import { capture, dependencies } from "./cli-fixtures.js";
import { throwing } from "./support/errors.js";

async function help(args: readonly string[], columns?: number) {
  const stdout = capture(true);
  const stderr = capture(true);
  const unexpected = mock(throwing("Help must not execute a command"));
  const deps = dependencies({
    onConfig: unexpected,
    onCodex: unexpected,
    onWorkbench: unexpected,
    onRepositoryCommand: unexpected,
    onUpdateCheck: unexpected,
  });
  deps.importScan = unexpected;
  const code = await main(
    args,
    { ...stdout.stream, ...(columns === undefined ? {} : { columns }) },
    stderr.stream,
    deps,
  );
  expect(code).toBe(0);
  expect(stderr.text()).toBe("");
  expect(unexpected).not.toHaveBeenCalled();
  return stdout.text();
}

type HelpSection = {
  properties?: Record<string, { description?: string }>;
  required?: string[];
};

async function manifestCommands(...args: string[]) {
  const commands: {
    name: string;
    schema?: { args?: HelpSection; options?: HelpSection };
    examples?: { command: string }[];
  }[] = JSON.parse(await help(args)).commands;
  return commands;
}

function option(helpText: string, flag: string): string {
  const row = new RegExp(
    `^  (?:-\\w, )?${flag}(?:, -\\w)?(?: .*)?(?:\\n {3,}.*)*$`,
    "mu",
  );
  return (helpText.match(row)?.[0] ?? "").replace(/\s+/gu, " ");
}

describe("CLI help", () => {
  test("documents public arguments and options in both the manifest and command help", async () => {
    const commands = await manifestCommands("--llms-full", "--json");
    const scan = commands.find((c) => c.name === "scan")?.schema?.options;
    expect(scan?.properties).toHaveProperty("maxCost");
    expect(scan?.required ?? []).toEqual([]);
    const label = (name: string) =>
      name.replace(/[A-Z]/gu, (letter) => "-" + letter.toLowerCase());
    for (const { name, schema = {} } of commands) {
      if (name === "completions") continue; // The framework provides the shell argument.
      const text = await help([...name.split(" "), "--help"]);
      expect(text).not.toMatch(/--[a-z][a-z0-9-]*[A-Z][A-Za-z0-9-]*/u);
      const section = text
        .split("\n\n")
        .find((section) => section.startsWith("Arguments:\n"));
      for (const [key, { description }] of Object.entries(
        schema.args?.properties ?? {},
      )) {
        expect(description, name + " " + key).toMatch(/\S/u);
        expect(section, name).toMatch(
          new RegExp("^  " + label(key) + "\\s", "mu"),
        );
      }
      for (const [key, { description }] of Object.entries(
        schema.options?.properties ?? {},
      )) {
        expect(description, name + " " + key).toMatch(/\S/u);
        const flag = "--" + label(key);
        const hidden =
          (name === "publish scan" && key === "csv") ||
          (name === "publish check" && key === "to");
        if (hidden) {
          expect(text, name).not.toMatch(new RegExp(`${flag}(?![\\w-])`, "u"));
        } else {
          expect(option(text, flag), name + " " + flag).not.toBe("");
        }
      }
    }
  });

  test("leaves filtered command output that looks like help untouched", async () => {
    const feedbackId =
      "codex-security scan — Feedback\n\nUsage: custom text\n\nOptions:\n  --example  unchanged";
    const deps = dependencies({ onWorkbench: () => ({ scans: [] }) });
    deps.sendFeedback = async () => ({
      feedbackId,
      scanId: null,
      includedLogs: false,
    });
    const args = ["feedback", "--reason", "test", "--filter-output=feedbackId"];
    const { stdout } = await expectCliExit(0, args, deps);
    expect(stdout).toBe(feedbackId + "\n");
  });

  test("patch run exposes resumable steps alongside ordinary patching", async () => {
    expect(await help(["patch", "--help"])).toContain("patch run <command>");
    const schema = JSON.parse(
      await help(["patch", "run", "init", "--schema", "--json"]),
    );
    expect(schema.options.required.sort()).toEqual(["input", "state"]);
    expect(await help(["patch", "run", "--help"])).toContain("submit");
  });

  test("shows validate session by default and hides deprecated spellings", async () => {
    const deps = dependencies();
    const root = await expectCliExit(0, ["--help"], deps);
    expect(root.stdout).toMatch(/^  validate\s/mu);
    expect(root.stdout).not.toMatch(/^  exploitability\s/mu);
    const validate = await expectCliExit(0, ["validate", "--help"], deps);
    expect(validate.stdout).toContain("--package");
    expect(validate.stdout).toMatch(/^  session\s/mu);
    expect(validate.stdout).toContain("validate session <command>");
    expect(validate.stdout).not.toMatch(/^  run\s/mu);
    const hosted = await expectCliExit(
      0,
      ["validate", "session", "--help"],
      deps,
    );
    expect(hosted.stdout).toMatch(/^  init\s/mu);
    const alias = await expectCliExit(
      0,
      ["exploitability", "run", "--help"],
      deps,
    );
    expect(alias.stdout).toBe(hosted.stdout);
    expect(alias.stderr).toContain("deprecated. Use cs validate session");
    for (const args of [["exploitability"], ["exploitability", "check"]]) {
      const legacy = await expectCliExit(0, [...args, "--help"], deps);
      expect(legacy.stdout).toBe(validate.stdout);
      expect(legacy.stderr).toContain("deprecated");
    }
  });

  test("report schemas advertise the HTML filename for the invoked command", async () => {
    const deps = dependencies();
    for (const command of [
      ["validate"],
      ["validate", "session", "draft"],
      ["validate", "session", "finalize"],
      ["exploitability", "check"],
      ["exploitability", "run", "draft"],
      ["exploitability", "run", "finalize"],
    ]) {
      const { stdout } = await expectCliExit(
        0,
        [...command, "--schema", "--json"],
        deps,
      );
      const { reportFile } = JSON.parse(stdout).options.properties;
      const prefix =
        command[0] === "validate" ? "validation" : "exploitability";
      expect(reportFile.description).toContain(
        `${prefix}_report_<timestamp>.html`,
      );
    }
  });

  test("hosted schema discovery keeps the validation and init inputs distinct", async () => {
    const deps = dependencies();
    const schema = async (...path: string[]) => {
      const { stdout } = await expectCliExit(
        0,
        [...path, "--schema", "--json"],
        deps,
      );
      return JSON.parse(stdout).options.properties;
    };
    const validate = await schema("validate");
    expect(validate.package).toBeDefined();
    expect(validate.state).toBeUndefined();
    const init = await schema("validate", "session", "init");
    expect(init.state).toBeDefined();
    expect(init.vulnDescription).toBeDefined();
    expect(init.package).toBeUndefined();
    expect(await schema("exploitability", "run", "init")).toEqual(init);
    expect(
      await schema("exploitability", "--filter-output", "run", "run", "init"),
    ).toEqual(init);
  });

  test.each(["scan", "patch", "verify-fix"])(
    "%s advertises hosted mode without entering the protocol",
    async (command) => {
      const text = await help([command, "--host", "--help"]);
      expect(option(text, "--host")).toContain("JSON-RPC stdin/stdout");
      expect(option(text, "--host")).toContain("use alone");
      if (command !== "scan") {
        expect(option(text, "--verification-mode")).toContain("static");
        expect(option(text, "--verification-mode")).toContain("standard");
        const schema = JSON.parse(await help([command, "--schema", "--json"]));
        expect(schema.options.properties.verificationMode.enum).toEqual([
          "static",
          "standard",
        ]);
      }
    },
  );

  test("groups the common workflow ahead of setup and integrations", async () => {
    const text = await help(["--help"]);
    for (const item of [
      "Integrations:",
      "bulk-scan",
      "install-hook",
      "optimize-container",
      "--llms",
      "--llms-full",
    ])
      expect(text).toContain(item);
    expect(text).not.toContain("multiscan");
    const sections = text.split(/\n(?=[A-Z][^\n]+:\n)/u);
    const sectionFor = (command: string) =>
      sections.findIndex((section) =>
        new RegExp(`^  ${command} {2,}`, "mu").test(section),
      );
    expect(sectionFor("scan")).toBeGreaterThanOrEqual(0);
    expect(sectionFor("patch")).toBe(sectionFor("scan"));
    expect(sectionFor("scans")).toBeGreaterThan(sectionFor("scan"));
    expect(sectionFor("findings")).toBe(sectionFor("scans"));
    expect(sectionFor("login")).toBeGreaterThan(sectionFor("scan"));
    expect(sectionFor("init")).toBe(sectionFor("login"));
    expect(sectionFor("update")).toBe(sectionFor("login"));
    expect(text).not.toContain("--update");
    expect(sectionFor("completions")).toBeGreaterThan(sectionFor("scan"));
    expect(text).toContain("Aliases: cs");
    for (const command of [
      "scan . --dry-run",
      "login",
      "scan .",
      "scans show",
    ]) {
      expect(text).toContain(`  codex-security ${command}`);
    }
    expect(text.indexOf("codex-security scan . --dry-run")).toBeLessThan(
      text.indexOf("codex-security login"),
    );
    expect(text).toContain("<command> --help");
  });

  function expectScanModelHelp(text: string) {
    const { model, reasoningEffort } =
      scanModelConfiguration(DEFAULT_CODEX_CONFIG);
    for (const name of ["model", "effort", "provider", "mode"]) {
      expect(option(text, `--${name}`)).toContain(`<${name}>`);
    }
    expect(option(text, "--model")).toContain(model);
    expect(option(text, "--effort")).toContain(reasoningEffort);
    expect(option(text, "--codex")).toContain("<key=value>");
  }

  test("documents bulk scan settings and defaults", async () => {
    const text = await help(["bulk-scan", "--help"]);
    expectScanModelHelp(text);
    expect(option(text, "--max-total-cost")).toContain("<usd>");
    expect(option(text, "--workers")).toMatch(/repository|repositories/iu);
    expect(option(text, "--plugin-path")).toMatch(/bundled/iu);
    expect(option(text, "--python")).toMatch(/<path>.*deprecated/iu);
    expect(option(text, "--python")).toMatch(/ignored/iu);
  });

  test("shows semantic values, repeatable inputs, choices, and scan defaults", async () => {
    const text = await help(["scan", "--help"]);
    expect(text).toContain("Usage: codex-security scan [repository]");
    expect(text).not.toMatch(/<(?:array|string|number)>/u);
    expect(option(text, "--path")).toContain("<path>");
    expect(option(text, "--path")).toMatch(/repeat/iu);
    expectScanModelHelp(text);
    expect(option(text, "--codex")).toMatch(/repeat/iu);
    expect(option(text, "--max-cost")).toContain("<usd>");
    expect(option(text, "--chaining")).toContain("--no-chaining");
    expect(option(text, "--owner-suggestions")).toContain(
      "owner-suggestions.json",
    );
    expect(option(text, "--mode")).toContain("standard");
    expect(option(text, "--mode")).toContain("deep");
    expect(option(text, "--provider")).toContain("amazon-bedrock");
    expect(option(text, "--max-time-hours")).toContain("<hours>");
    expect(option(text, "--max-time")).toContain("<minutes>");
    expect(text).toContain("CODEX_SECURITY_STATE_DIR");
    expect(text).not.toContain("openai:gpt");
    expect(text).toContain("--path src --path tests");
    expect(text).not.toContain("codex-security scan . --path src,tests");
    expect(text).toMatch(
      /^  codex-security scan \. --working-tree(?:\s+#.*)?$/mu,
    );
    for (const [flag, value] of [
      ["--workers", DEFAULT_DEEP_SCAN_SETTINGS.workers],
      ["--subagents", DEFAULT_DEEP_SCAN_SETTINGS.subagents],
      ["--stop-after-no-new", DEFAULT_DEEP_SCAN_SETTINGS.stopAfterNoNew],
      ["--max-discovery-runs", DEFAULT_DEEP_SCAN_SETTINGS.maxDiscoveryRuns],
    ] as const) {
      expect(option(text, flag)).toContain("<count>");
      expect(option(text, flag)).toMatch(
        new RegExp(`default: ${value}\\b`, "iu"),
      );
    }
  });

  test.each(["scan", "patch"])(
    "%s explains the TOML restrictions on --codex",
    async (command) => {
      const description = option(await help([command, "--help"]), "--codex");
      expect(description).toContain("JSON-compatible TOML");
      expect(description).toMatch(/quote.*dates/iu);
    },
  );

  test("keeps TOML string quotes when a help example is copied into a shell", async () => {
    const text = await help(["scan", "--help"]);
    const example = option(text, "--codex").match(/--codex ("[^"]+")/u)?.[1];
    expect(example).toBeDefined();
    // Bun's shell parses the displayed quoting on Unix and Windows.
    const value =
      await $`${process.execPath} -e "process.stdout.write(process.argv[1])" ${{ raw: example! }}`.text();
    expect(parseCodexOverrides([value])).toMatchObject({
      model_reasoning_effort: "high",
    });
  });

  test.each([
    { command: ["scan"] },
    { command: ["scan", "import"] },
    { command: ["scans", "rerun"] },
    { command: ["scans", "resume"] },
  ])("advertises supported formats for $command", async ({ command }) => {
    const text = await help([...command, "--help"]);
    const format = option(text, "--format");
    expect(format).toContain("json");
    expect(format).not.toMatch(/\bmd\b/u);
    if (command[0] === "scan") {
      expect(option(text, "--filter-output")).toBe("");
    } else {
      expect(option(text, "--filter-output")).toContain("<keys>");
    }
  });

  test.each(["login", "logout"])(
    "%s does not promise unsupported JSON command output",
    async (command) => {
      const text = await help([command, "--help"]);
      expect(option(text, "--format")).not.toMatch(/\bjsonl?\b/u);
      expect(option(text, "--json")).toBe("");
      const schema = JSON.parse(await help([command, "--schema", "--json"]));
      expect(schema.options.type).toBe("object");
    },
  );

  test("documents investigation inputs, optional validation context and structured output", async () => {
    const text = await help(["validate", "--help"]);
    for (const flag of [
      "--package",
      "--sources",
      "--sinks",
      "--progress-events",
      "--report-file",
      "--json",
    ]) {
      expect(option(text, flag)).not.toBe("");
    }
    expect(option(text, "--format")).toMatch(/\bjson\b/u);
    expect(text).not.toContain("exploitability check");
    expect(text).not.toContain("--vuln-description");
    expect(option(text, "--context")).toContain("<text>");
    expect(option(text, "--context-file")).toContain("<file>");
    expect(option(text, "--knowledge-base")).toContain("<path>");
    expect(option(text, "--knowledge-base")).toMatch(/repeat/iu);
    expect(option(text, "--output-schema")).toContain("<file>");
  });

  test("documents raw export formats without promising output transforms", async () => {
    const text = await help(["export", "--help"]);
    expect(text).toContain("Usage: codex-security export [scan-dir]");
    expect(text).toContain("--artifact <artifact>");
    expect(text).toContain("--scan <scan-id>");
    expect(text).toContain("--source-root <path>");
    expect(text).toContain("threatmodel.md");
    expect(option(text, "--export-format")).toContain("<format>");
    expect(option(text, "--export-format")).toContain("sarif");
    expect(option(text, "--export-format")).toContain("html");
    expect(text).toContain("--avit-template <file>");
    for (const flag of [
      "--format",
      "--json",
      "--filter-output",
      "--full-output",
      "--token-count",
      "--token-limit",
      "--token-offset",
    ]) {
      expect(option(text, flag)).toBe("");
    }
    const schema = await help(["export", "--schema", "--json"]);
    expect(JSON.parse(schema)).toMatchObject({
      options: {
        properties: {
          artifact: { enum: ["findings", "threat-model"], default: "findings" },
          exportFormat: {
            enum: ["csv", "html", "json", "sarif", "md", "servicenow-avit"],
          },
        },
      },
    });
  });

  test("distinguishes JSON file import from JSON output", async () => {
    const text = await help(["scan", "import", "--json", "--help"]);
    expect(text).toContain("Usage: codex-security scan import FILE [options]");
    const schema = JSON.parse(
      await help(["scan", "--format", "json", "--schema", "import"]),
    );
    expect(schema).toMatchObject({
      args: { required: ["file"] },
      options: { properties: { inputFormat: { enum: ["csv", "json"] } } },
    });
    expect(option(text, "--json")).toContain("--format json");
    expect(option(text, "--input-format")).toContain("Input format");
    expect(option(text, "--format")).toContain("json");
  });

  test.each([
    ["-h", "<command>"],
    ["--help scan", "scan [repository]"],
    ["scan --mode bogus --config missing.yaml --help", "scan [repository]"],
    ["--format json scan import --help", "scan import"],
    ["scans --help", "scans [command]"],
    ["findings --help", "findings [command]"],
    ["login status --help", "login"],
  ])("routes %s to help", async (args, usage) => {
    expect(await help(args.split(" "))).toContain(
      `Usage: codex-security ${usage}`,
    );
  });

  test.each([
    {
      args: ["sacn", "--help"],
      missing: "sacn",
      recovery: "codex-security --help",
    },
    {
      args: ["scans", "foo", "--help"],
      missing: "scans foo",
      recovery: "codex-security scans --help",
    },
  ])(
    "identifies an unresolved help path $args",
    async ({ args, missing, recovery }) => {
      const { stdout, stderr } = await expectCliExit(2, args, dependencies());
      expect(stdout).toBe("");
      expect(stderr).toContain(missing);
      expect(stderr).toContain(recovery);
    },
  );

  test.each([
    ["imports", "--json"],
    ["--json", "./import"],
  ])(
    "inspects repository scans with shared flags in either position (%s, %s)",
    async (first, second) => {
      const args = ["scan", first, second];
      expect(await help([...args, "--help"])).toContain(
        "Usage: codex-security scan [repository]",
      );
      const schema = JSON.parse(await help([...args, "--schema"]));
      expect(schema.args.properties.repository.type).toBe("string");
    },
  );

  test("resolves the saved scan schema around global options", async () => {
    const schema = JSON.parse(
      await help(["scans", "--format", "json", "--schema", "show"]),
    );
    expect(schema.args.properties).toHaveProperty("scanId");
  });

  test.each(
    [
      ["bogus", "--llms-full"],
      ["scans", "--json", "bogus", "--llms"],
      ["mcp", "bogus", "--llms-full"],
      ["mcp", "bogus", "--help"],
      ["skill", "bogus", "-h"],
      ["patch", "run", "--bad", "--help"],
      ["info", "extra", "--help"],
      ["info", "extra", "--schema"],
      ["info", "extra", "--llms"],
      ["completions", "zsh", "extra"],
      ["completions", "zsh", "--", "--version"],
      ["skills", "list", "--", "--no-global"],
    ].map((args) => ({ args })),
  )(
    "rejects unknown discovery paths or surplus words (%j)",
    async ({ args }) => {
      const { stdout, stderr } = await expectCliExit(2, args, dependencies());
      expect(stdout).toBe("");
      expect(stderr).toMatch(
        /Unknown command|not a command|Unexpected positional/,
      );
    },
  );

  test.each([
    ["scans", "shwo", "show"],
    ["mcp", "doctr", "doctor"],
    ["skills", "lsit", "list"],
  ])("preserves suggested verbs for %s %s", async (group, typo, verb) => {
    const { stderr } = await expectCliExit(2, [group, typo], dependencies());
    expect(stderr).toContain(`Did you mean '${verb}'?`);
  });

  test("manifest typos keep the suggested integration verb and argument error", async () => {
    const { stdout, stderr } = await expectCliExit(
      2,
      ["mcp", "doctr", "--llms", "--json", "--full-output"],
      dependencies(),
    );
    expect(JSON.parse(stdout).error.code).toBe("INVALID_ARGUMENTS");
    expect(stderr).toContain("Did you mean 'doctor'?");
  });

  async function commandOutput(args: readonly string[]) {
    const { stdout, stderr } = await expectCliExit(0, args, dependencies());
    expect(stderr).toBe("");
    return stdout;
  }

  test.each([
    { command: [], expected: "Usage: codex-security" },
    { command: ["skills"], expected: "Usage: codex-security skills" },
    { command: ["import"], expected: "Usage: codex-security import" },
    { command: ["patch", "run"], expected: "Usage: codex-security patch run" },
    { command: ["completions", "zsh"], expected: "#compdef" },
  ])(
    "serializes the text from $command as JSON",
    async ({ command, expected }) => {
      const plain = await commandOutput(command);
      expect(plain).toContain(expected);
      expect(JSON.parse(await commandOutput([...command, "--json"]))).toBe(
        plain,
      );
    },
  );

  test("keeps manifest precedence and format errors on the framework path", async () => {
    const commands = await manifestCommands("--help", "--llms", "--json");
    expect(commands.map(({ name }) => name)).toContain("scan");
    const { stderr } = await expectCliExit(
      2,
      ["info", "--help", "--format=invalid"],
      dependencies(),
    );
    expect(stderr).toContain("Invalid format");
  });

  test("generated completion scripts preserve file fallback", async () => {
    const fish = await commandOutput(["completions", "fish"]);
    expect(fish).toContain("--command cs");
    expect(fish).not.toContain("--exclusive");
    expect(await commandOutput(["completions", "nushell"])).toContain(
      "is-empty) { null }",
    );
  });

  test("applies token controls to completion scripts in full JSONL envelopes", async () => {
    const command = ["completions", "zsh"];
    const args = [...command, "--format=jsonl", "--full-output"];
    expect(JSON.parse(await commandOutput(args))).toMatchObject({
      ok: true,
      data: await commandOutput(command),
    });
    expect(
      JSON.parse(await commandOutput([...args, "--token-count"])),
    ).toBeGreaterThan(0);
    expect(
      JSON.parse(await commandOutput([...args, "--token-limit=1"])),
    ).toMatchObject({
      ok: true,
      meta: { nextOffset: 1 },
    });
  });

  test("uses the completion shell schema without generating a script", async () => {
    const schema = JSON.parse(
      await help(["completions", "--json", "--schema"]),
    );
    expect(schema.args.properties.shell.enum).toContain("zsh");
  });

  test.each(
    [
      ["scan", ".", "--dry-run", "--update"],
      ["scans", "list", "--mcp"],
      ["policy", "--full-output", "--mcp"],
      ["--mcp", "--update"],
      ["scan", ".", "--dry-run", "--incur-update-check"],
    ].map((args) => ({ args })),
  )("rejects mixed or private actions (%j)", async ({ args }) => {
    const { stdout, stderr } = await expectCliExit(2, args, dependencies());
    expect(stdout).toBe("");
    expect(stderr).toMatch(/must be used alone|Unknown flag/);
  });

  test.each([
    ["--filter-output", "-h"],
    ["--format", "--help"],
    ["--token-limit", "--json"],
    ["--token-offset", "-c"],
  ])("%s cannot consume %s and dispatch a write", async (flag, next) => {
    await using temp = await scopedTemporaryDirectory("cli-missing-global-");
    const deps = dependencies({ currentDirectory: temp.path });
    const { stderr } = await expectCliExit(
      2,
      [flag, next, "init", "new.yaml"],
      deps,
    );
    expect(stderr).toContain(`Missing value for flag: ${flag}`);
    expect(await readdir(temp.path)).toEqual([]);
  });

  test("init treats --filter-output=-h as a literal invalid field before writing", async () => {
    await using temp = await scopedTemporaryDirectory("cli-explicit-filter-");
    const deps = dependencies({ currentDirectory: temp.path });
    const { stderr } = await expectCliExit(
      2,
      ["--filter-output=-h", "init", "new.yaml"],
      deps,
    );
    expect(stderr).toContain("--filter-output must select path for init.");
    expect(await readdir(temp.path)).toEqual([]);

    await expectCliExit(0, ["--filter-output=path", "init", "new.yaml"], deps);
    expect(await readdir(temp.path)).toEqual(["new.yaml"]);
  });

  test("passes option-shaped filenames after -- through positional validation", async () => {
    await using temp = await scopedTemporaryDirectory("cli-literal-args-");
    const deps = dependencies({ currentDirectory: temp.path });
    await expectCliExit(0, ["init", "--", "--version.yaml"], deps);
    await expectCliExit(0, ["--", "init", "--mcp.json"], deps);
    expect((await readdir(temp.path)).sort()).toEqual([
      "--mcp.json",
      "--version.yaml",
    ]);
    const { stderr } = await expectCliExit(
      2,
      ["init", "--", "--version"],
      deps,
    );
    expect(stderr).toContain(".yaml");
  });

  test("links both file import routes", async () => {
    const menu = (await help(["import", "--help"])).replace(/\s+/gu, " ");
    expect(menu).toContain("publish findings --help");
    expect(menu).toContain("scan import --help");
    expect(menu).toContain("publish-findings");
  });

  test("exposes the scan and its import child in both manifests", async () => {
    for (const flag of ["--llms", "--llms-full"]) {
      const commands = await manifestCommands(flag, "--format", "json");
      for (const name of ["scan", "scan import"])
        expect(commands.filter((entry) => entry.name === name)).toHaveLength(1);
    }
  });

  test("publishes runnable examples with the same flags in help and the full manifest", async () => {
    const text = await help(["--llms-full"]);
    expect(text).toMatch(
      /policy \. --output-dir \.\.\/policy-draft --json[ \t]*$/mu,
    );
    expect(text).toContain("> ../scan-result.json");
    const commands = await manifestCommands("--llms-full", "--format", "json");
    for (const [name, flags] of [
      ["scan", ["--path src --path tests"]],
      ["scan-components", ["--auto --plan-only", "--output-dir"]],
      [
        "publish findings",
        ["--provider", "--source-key", "--repository", "--to", "--dry-run"],
      ],
      ["publish scan", ["--dry-run"]],
    ] as const) {
      const example = commands
        .find((command) => command.name === name)
        ?.examples?.find(({ command }) =>
          flags.every((flag) => command.includes(flag)),
        )?.command;
      expect(example).toBeDefined();
      expect(example).not.toMatch(
        /--[a-z-]+[A-Z]|--(?:auto|plan-only|dry-run) true/u,
      );
      expect(await help([...name.split(" "), "--help"], 60)).toContain(
        `  codex-security ${example}`,
      );
    }
  });

  test("shells complete commands and formats at the cursor without running them", async () => {
    const previousShell = process.env["COMPLETE"];
    const previousIndex = process.env["_COMPLETE_INDEX"];
    try {
      for (const [words, candidate, index, shell = "bash"] of [
        ["cs validate s", "session\t", undefined, "fish"],
        ["cs info --format=ya --help", "--format=yaml", 2, "zsh"],
        ["cs login status --format j", "json\vjsonl"],
        ["cs --unknown=sk", "[]", undefined, "nushell"],
        [
          "cs info --format=js",
          '"value":"--format=json"',
          undefined,
          "nushell",
        ],
        ["cs scans sh", "show\t", undefined, "fish"],
        ["cs sk", '"value":"skills"', undefined, "nushell"],
        ["cs expl", ""],
        ["cs --unknown = sk", "", 3],
        ["cs info --format=ya", "--format=yaml"],
        ["cs info --format = ya", "yaml", 4],
        ["cs logout --format j", ""],
        ["cs login --format=js", ""],
        ["cs scan --mode", "standard\vdeep", 3],
        ["cs scan --mode =", "standard\vdeep", 3],
        ["cs --filter-output = login scan --mode = d", "deep"],
        [
          "cs --json --filter-output findings scans show --show-l",
          "--show-linked-findings",
        ],
        ["cs scan im", "import"],
        ["cs scan import --input-f", "--input-format"],
        ["cs scan --format=m", ""],
        ["cs scan --schema --format m", "md"],
        ["cs scan --format m -- --schema", "", 3],
        ["cs scans rerun --format m", ""],
        ["cs scans --format m resume", "", 3],
        ["cs scan -- --format=j", ""],
        ["cs --format m scan .", "", 2],
        ["cs --token-limit = 50 scan --format m", ""],
        ["cs --token-limit = 50 validate --format h", "html"],
        ["cs --format = h --token-limit = 50 validate", "html", 3],
        ["cs --format h validate", "html", 2],
        ["cs validate --format h --scan saved", "", 3],
        ["cs validate --format h -- --scan", "html", 3],
        ["cs validate --scan saved --format ht", ""],
        ["cs validate --format js", "json\vjsonl"],
        ["cs validate --scan saved --format js", "json\vjsonl"],
        ["cs exploitability check --format ht", ""],
        ["cs validate session init --format=h", ""],
        ["cs validate --filter-output check session init --format h", ""],
        ["cs validate session finalize --format=h", "--format=html"],
      ] as const) {
        process.env["COMPLETE"] = shell;
        if (index === undefined) delete process.env["_COMPLETE_INDEX"];
        else process.env["_COMPLETE_INDEX"] = String(index);
        const output = await help(["--", ...words.split(" ")]);
        if (shell === "bash") expect(output, words).toBe(candidate);
        else expect(output, words).toContain(candidate);
      }
    } finally {
      if (previousShell === undefined) delete process.env["COMPLETE"];
      else process.env["COMPLETE"] = previousShell;
      if (previousIndex === undefined) delete process.env["_COMPLETE_INDEX"];
      else process.env["_COMPLETE_INDEX"] = previousIndex;
    }
  });

  test.each([
    { command: ["mcp"], description: "read-only info tool" },
    { command: ["mcp", "add"] },
    { command: ["skills"], description: "Codex Security plugin" },
    { command: ["skills", "list"] },
    { command: ["completions"] },
  ])(
    "retains framework help for $command",
    async ({ command, description }) => {
      const text = await help([...command, "--help"]);
      if (description)
        expect(text.replace(/\s+/gu, " ")).toContain(description);
      expect(text).toContain(`Usage: codex-security ${command.join(" ")}`);
      if (command[0] === "skills") {
        expect(text).toMatch(
          command.length === 1 ? /^Aliases: skill$/mu : /^Aliases: ls$/mu,
        );
      }
      if (command[0] === "completions") {
        for (const shell of ["bash", "fish", "nushell", "zsh"]) {
          expect(text).toContain(shell);
        }
      }
    },
  );

  test("uses terminal width for descriptions and keeps command examples intact", async () => {
    const formats: string[] = [];
    for (const columns of [60, 80]) {
      const login = await help(["login", "--help"], columns);
      formats.push(login);
      expect(login).toMatch(/^    ssh -L 1455:localhost:1455 user@remote$/mu);
      expect(login).toMatch(/^    codex-security login$/mu);
      const scan = await help(["scan", "--help"], columns);
      expect(scan).toMatch(/^  codex-security scan \.(?:\s+#.*)?$/mu);
      expect(scan).toContain(`"model_reasoning_effort='high'"`);
      const root = await help(["--help"], columns);
      for (const text of [root, login, scan]) {
        expect(text).not.toMatch(/\u001b\[/u);
        const overflow = text
          .split("\n")
          .filter(
            (line) =>
              line.length > columns &&
              !line.startsWith("  codex-security ") &&
              /\S\s+\S/u.test(line),
          );
        expect(overflow).toEqual([]);
      }
    }
    expect(formats[0]).not.toEqual(formats[1]);
  });
});

test("HTML is a file format only on commands that produce a validation report", async () => {
  const deps = dependencies();
  const invoke = (code: number, args: string[]) =>
    expectCliExit(code, args, deps);
  for (const path of [
    ["validate"],
    ["exploitability", "check"],
    ["validate", "session", "finalize"],
  ]) {
    const result = await invoke(0, [...path, "--help"]);
    expect(option(result.stdout, "--format")).toContain("html");
    const invalid = await invoke(2, [...path, "--format", "pdf"]);
    expect(invalid.stderr).toContain("html");
    expect(option(result.stdout, "--report-file")).toContain(
      "validation_report_<timestamp>.html",
    );
  }
  for (const path of [["info"], ["validate", "session", "init"]]) {
    const result = await invoke(0, [...path, "--help"]);
    expect(option(result.stdout, "--format")).not.toContain("html");
    expect((await invoke(2, [...path, "--format=html"])).stderr).toContain(
      "Invalid format",
    );
  }
  for (const flags of [
    ["--json"],
    ["--format", "md"],
    ["--filter-output", "uses"],
  ]) {
    const result = await invoke(2, [
      "--format=html",
      "exploitability",
      "check",
      "CVE-2099-0001",
      ...flags,
    ]);
    expect(result.stderr).toContain(flags[0]!);
  }
});
