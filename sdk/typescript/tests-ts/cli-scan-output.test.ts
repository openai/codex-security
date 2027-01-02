import { importedAdvisory } from "./support/github-import-fixtures.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";
import Ajv2020, { type ValidateFunction } from "ajv/dist/2020.js";
import { beforeAll, describe, expect, mock, test } from "bun:test";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { main } from "../src/cli.js";
import type { JsonObject } from "../src/index.js";
import type { ThreatModel } from "../src/models.js";
import { ScanResult } from "../src/result.js";
import {
  dependencies,
  fakePreflight,
  fakeResult,
  installStaleSkill,
  savedRecipe,
} from "./cli-fixtures.js";
import { expectCliExit } from "./support/cli-expect.js";
import { createCliTest, failingOutput } from "./support/cli-run.js";
import { throwing } from "./support/errors.js";

type CliOptions = Parameters<typeof dependencies>[0];

function run(args: string[], options: CliOptions = {}, expectedExit = 0) {
  return expectCliExit(expectedExit, args, dependencies(options));
}

let validate: ValidateFunction;
let validateOptions: ValidateFunction;
beforeAll(async () => {
  const { stdout, stderr } = await run(["scan", "--schema", "--json"], {
    onConfig: throwing("Schema discovery must not prepare a runtime."),
  });
  expect(stderr).toBe("");
  const { output, options } = JSON.parse(stdout);
  const ajv = new Ajv2020({ strict: false });
  validate = ajv.compile(output);
  validateOptions = ajv.compile(options);
});

async function scanJson(
  args: string[],
  options: CliOptions = {},
  expectedExit = 0,
) {
  const { stdout } = await run(["scan", ...args], options, expectedExit);
  const data = JSON.parse(stdout);
  expect(validate(data), JSON.stringify(validate.errors)).toBe(true);
  return data;
}

function expectFailureCodes(accepts: ValidateFunction, command: string) {
  const status = "failed";
  const message = "Failed";
  for (const [code, allowed] of [
    ["SCAN_FAILED", true],
    ["SCAN_IMPORT_FAILED", command === "rerun"],
    ["SCAN_REPLAY_UNAVAILABLE", command === "rerun"],
    ["SCAN_RESUME_UNAVAILABLE", command === "resume"],
    ["UNKNOWN", false],
  ] as const) {
    const error = { code, message };
    expect(accepts({ status, ...error }), code).toBe(allowed);
    expect(accepts({ ok: false, error, meta: {} }), code).toBe(allowed);
  }
  const code = "SCAN_FAILED";
  expect(accepts({ status, message })).toBe(false);
  expect(accepts({ status, code })).toBe(false);
  expect(accepts({ code, message })).toBe(false);
}

describe("scan output schema", () => {
  test("documents execution failures for new scans", () => {
    expectFailureCodes(validate, "scan");
  });

  test.each([
    ["rerun", "SCAN_REPLAY_UNAVAILABLE"],
    ["resume", "SCAN_RESUME_UNAVAILABLE"],
  ])(
    "validates transformed scans %s output and errors",
    async (verb, unavailable) => {
      const command = ["scans", verb];
      const schema = await run([...command, "--schema", "--json"]);
      const accepts = new Ajv2020({ strict: false }).compile(
        JSON.parse(schema.stdout).output,
      );
      expectFailureCodes(accepts, verb);
      const saved = () => ({
        ...savedRecipe(),
        scanDir: join(tmpdir(), "saved-scan"),
      });
      async function output(flags: string[], options?: CliOptions, status = 0) {
        const { stdout } = await run(
          [...command, "scan-original", "--json", ...flags],
          { onWorkbench: saved, ...options },
          status,
        );
        const data = JSON.parse(stdout);
        expect(accepts(data), JSON.stringify(accepts.errors)).toBe(true);
        return data;
      }
      expect(await output([])).toHaveProperty("manifest");
      const result = fakeResult(["high"]);
      result.review.excludedPaths.push("vendor");
      const scan = saved();
      if (verb === "resume") scan.recipe.mode = "deep";
      const full = await output(["--full-output"], {
        result,
        onWorkbench: ([action]): JsonObject => {
          if (verb === "resume" && action === "get-cli-scan-resume")
            return scan;
          if (verb === "rerun" && action === "get-scan-recipe")
            return { recipe: scan.recipe };
          return {};
        },
      });
      expect(full.ok).toBe(true);
      expect(full.data.manifest).toEqual(result.manifest);
      expect(full.data.findings).toEqual(result.findings);
      expect(full.data.review).toEqual(result.review);
      const count = await output(["--token-count"]);
      expect(count).toBeGreaterThan(2);
      const excerpt = await output(["--token-limit=2"]);
      expect(excerpt).toContain(`showing tokens 0–2 of ${count}`);
      const window = ["--full-output", "--token-limit=2"];
      expect((await output(window)).data).toBe(excerpt);
      const message = "Synthetic replay failure";
      for (const [failure, code] of [
        [{ onRun: throwing(message) }, "SCAN_FAILED"],
        [{ onWorkbench: throwing(message) }, unavailable],
      ] as const) {
        const envelope = await output(window, failure, 2);
        expect(envelope).toMatchObject({ ok: false, error: { code, message } });
      }
    },
  );

  test("accepts caller options and rejects a nonnumeric cost limit", () => {
    expect(validateOptions({ dryRun: true })).toBe(true);
    expect(validateOptions({ maxCost: "not a number" })).toBe(false);
  });

  test("accepts the retained shape without full turn details", () => {
    const { mode, manifest, findings, review, scanDir, reportPath } =
      fakeResult();
    expect(
      validate({ mode, manifest, findings, review, scanDir, reportPath }),
    ).toBe(true);
    expect(validate({})).toBe(false);
  });

  const stale =
    "stale skill notices appear in envelope metadata and leave raw errors and imports usable";
  test(stale, async () => {
    await using temp = await scopedTemporaryDirectory("stale-skills-");
    if (
      runTestInSubprocess(import.meta.path, stale, {
        XDG_DATA_HOME: temp.path,
        npm_config_user_agent: "npm/11.0.0",
      })
    )
      return;
    await installStaleSkill(
      process.env["XDG_DATA_HOME"]!,
      "codex-security-scan",
    );
    const fails = { onRun: throwing("Failure") };
    const error = await scanJson(["--json"], fails, 2);
    expect(error).toEqual({
      status: "failed",
      code: "SCAN_FAILED",
      message: "Failure",
    });
    expect(validate({ ...error, message: 42 })).toBe(false);
    const envelope = await scanJson(["--json", "--full-output"], fails, 2);
    expect(envelope.ok).toBe(false);
    expect(envelope.meta.cta.description).toContain("Skills are out of date:");

    expect(envelope.meta.cta.commands[0].command).toContain(
      "npx @openai/codex-security@",
    );
    const advisories = [importedAdvisory()];
    const imports = { importGitHubAdvisories: async () => advisories };
    const command = ["import", "github-advisories", "example/project"];
    const json = await run([...command, "--json"], imports);
    expect(JSON.parse(json.stdout)).toEqual(advisories);
    const yaml = await run([...command, "--format=yaml"], imports);
    expect(Bun.YAML.parse(yaml.stdout)).toEqual(advisories);
  });

  test("accepts nonnegative token counts", async () => {
    expect(
      await scanJson(["--json", "--dry-run", "--token-count"]),
    ).toBeGreaterThan(0);
    expect(validate(-1)).toBe(false);
  });

  test("reports explicit dry-run settings without a project file", async () => {
    await using temp = await scopedTemporaryDirectory("scan-preview-");
    const scan = join(temp.path, "scan.md");
    const validation = join(temp.path, "validation.md");
    const post = join(temp.path, "post.md");
    for (const file of [scan, validation, post]) {
      await Bun.write(file, "Synthetic instruction");
    }
    const output = await scanJson([
      temp.path,
      "--dry-run",
      "--json",
      "--fail-on-severity=critical",
      `--scan-prompt-file=${scan}`,
      `--validation-prompt-file=${validation}`,
      `--post-scan-prompt-file=${post}`,
      "--cyber-access-program=standard",
    ]);
    expect(output).toMatchObject({
      failOnSeverity: "critical",
      scanPromptFile: scan,
      validationPromptFile: validation,
      postScanPromptFile: post,
      cyberAccessProgram: "standard",
    });
    expect(validate({ ...output, postScanPromptFile: 1 })).toBe(false);
    expect(validate({ ...output, cyberAccessProgram: false })).toBe(false);
  });

  test("accepts an optional positive time budget in a dry-run", async () => {
    const output = await scanJson(["--dry-run", "--json"], {
      preflight: { ...fakePreflight(), maxTimeMinutes: 2.5 },
    });
    expect(output.maxTimeMinutes).toBe(2.5);
    expect(validate({ ...output, mode: "deep", maxTimeMinutes: 5760 })).toBe(
      true,
    );
    expect(validate({ ...output, maxTimeMinutes: 0 })).toBe(false);
    expect(validate({ ...output, maxTimeMinutes: "2.5" })).toBe(false);
  });

  test("describes the follow-up validation returned by a completed scan", async () => {
    const output = await scanJson([".", "--validate", "--json"], {
      currentDirectory: tmpdir(),
    });
    expect(output.validation).toEqual({ status: "complete", findings: 0 });
    expect(
      validate({
        ...output,
        validation: {
          status: "incomplete",
          findings: 2,
          reportPath: "validation.md",
          recordsPath: "validation.json",
        },
      }),
    ).toBe(true);
    expect(
      validate({
        ...output,
        validation: { status: "complete", findings: "0" },
      }),
    ).toBe(false);
  });
});

const retainedThreatModels: (ThreatModel | null)[] = [
  null,
  { summary: "Synthetic component trust boundary", assets: ["synthetic data"] },
  { format: "markdown", content: "# Synthetic threat model\n" },
];

test.each(["ownerSuggestionsPath", "ownerSuggestionsError"] as const)(
  "declares %s as text on a completed scan",
  async (field) => {
    const result = fakeResult();
    result[field] = "synthetic";
    const data = await scanJson(["--json"], { result });
    expect(data[field]).toBe("synthetic");
    expect(validate({ ...data, [field]: 1 })).toBe(false);
  },
);

test.each(retainedThreatModels)(
  "declares nullable threat-model fields from actual scan output: %j",
  async (threatModel) => {
    const original = fakeResult(["high"]);
    const result = new ScanResult({
      ...original,
      manifest: {
        ...original.manifest,
        scan: {
          ...original.manifest.scan,
          ...(threatModel === null ? {} : { threatModel }),
        },
      },
      threatModelPath:
        threatModel === null ? null : join(original.scanDir, "threatmodel.md"),
    });
    const data = await scanJson([".", "--json"], { result });
    expect(data).toMatchObject({
      threatModel,
      threatModelPath: result.threatModelPath,
    });
    expect(validate({ ...data, threatModel: "wrong object type" })).toBe(false);
    expect(validate({ ...data, threatModelPath: 1 })).toBe(false);
  },
);

test.each([{ args: ["--json"] }, { args: ["--format=jsonl", "--dry-run"] }])(
  "accepts actual $args full-output success envelopes",
  async ({ args }) => {
    const output = await scanJson([...args, "--full-output"]);
    expect(output.ok).toBe(true);
    expect(validate({ ...output, data: {} })).toBe(false);
  },
);

test("accepts token-truncated full-output data", async () => {
  const output = await scanJson([
    "--json",
    "--full-output",
    "--token-offset=2",
  ]);
  expect(output.data).toContain("[truncated: showing tokens 2");
});

test("escapes controls only in terminal TOON scan output after pagination", async () => {
  const result = fakeResult(["high"]);
  const title = "C1\u009b0mMARK";
  result.findings.findings[0]!.title = title;
  async function scan(tty: boolean, ...flags: string[]) {
    const args = ["scan", ...flags];
    const deps = dependencies({ result });
    return (await expectCliExit(0, args, deps, { stdout: tty })).stdout;
  }
  const toon = "--format=toon";
  const piped = await scan(false, toon);
  expect(piped).toContain(title);
  expect(await scan(true, "--json")).toBe(await scan(false, "--json"));
  const count = Number(await scan(false, toon, "--token-count"));
  expect(Number(await scan(true, toon, "--token-count"))).toBe(count);

  const window = ["--token-offset=1", `--token-limit=${count - 2}`];
  expect(await scan(false, toon, ...window, "--full-output")).toContain(title);
  for (const flags of [[], window, [...window, "--full-output"]]) {
    const displayed = await scan(true, toon, ...flags);
    expect(displayed).not.toContain("\u009b");
    expect(displayed).toContain("C1\\u009b0mMARK");
    if (flags.length === 0)
      expect(displayed).toBe(piped.replace(title, '"C1\\u009b0mMARK"'));
    else
      expect(displayed).toContain(`showing tokens 1–${count - 1} of ${count}`);
  }
});

test("quotes a filtered terminal TOON scan string as a single value", async () => {
  const result = fakeResult();
  result.ownerSuggestionsError = "first,\u009blast";
  const args = [
    "scans",
    "rerun",
    "scan-original",
    "--format=toon",
    "--filter-output=ownerSuggestionsError",
  ];
  const display = async (tty: boolean) => {
    const deps = dependencies({ result, onWorkbench: () => savedRecipe() });
    return (await expectCliExit(0, args, deps, { stdout: tty })).stdout;
  };
  expect(await display(false)).toBe(result.ownerSuggestionsError + "\n");
  expect(await display(true)).toBe('"first,\\u009blast"\n');
});

async function runInvalid(args: string[]) {
  const onConfig = mock(throwing("Invalid arguments reached the scanner."));
  const output = await run(args, { onConfig }, 2);
  expect(onConfig).not.toHaveBeenCalled();
  return output;
}

describe("scan argument errors", () => {
  const missingPatch = "--patch-severity requires --patch";

  test("reports a missing --patch only on stderr in text mode", async () => {
    const { stdout, stderr } = await runInvalid([
      "scan",
      "--patch-severity",
      "high",
    ]);
    expect(stdout).toBe("");
    expect(stderr).toContain(missingPatch);
  });

  test.each(["sync", "async"] as const)(
    "keeps the argument exit status when stderr fails (%s)",
    async (kind) => {
      const { stdout } = createCliTest(main);
      const stderr = failingOutput(kind);
      const code = await main(
        ["scan", "--dry-run", "--mode", "bogus", "--json", "--full-output"],
        stdout.stream,
        stderr.stream,
        dependencies(),
      );
      await stderr.check();
      expect(code).toBe(2);
      expect(JSON.parse(stdout.text())).toMatchObject({
        ok: false,
        error: {
          code: "SCAN_FAILED",
          message: expect.stringContaining("--mode"),
        },
      });
    },
  );

  test.each([
    { args: ["--json", "--mode", "bogus"], message: "--mode" },
    { args: ["--format=json", "--max-cost", "0"], message: "--max-cost" },
    { args: ["--format", "jsonl", "--workers", "0"], message: "--workers" },
    {
      args: ["--json", "--patch-severity", "high"],
      message: missingPatch,
    },
    { args: ["--json", "--path"], message: "Missing value" },
    { args: ["--json", "one", "two"], message: "Unexpected positional" },
    { args: ["--json", "--unknown-option"], message: "unknown-option" },
    { args: ["--json", "--token-limit", "bogus"], message: "--token-limit" },
  ])(
    "reports invalid $args through the advertised failure schema",
    async ({ args, message }) => {
      const { stdout, stderr } = await runInvalid(["scan", ...args]);
      const error = JSON.parse(stdout);
      expect(validate(error)).toBe(true);
      expect(error).toMatchObject({
        status: "failed",
        code: "SCAN_FAILED",
        message: expect.stringContaining(message),
      });
      expect(stderr).toContain(message);
    },
  );

  test.each([
    { args: ["--format", "--json"], flag: "format" },
    { args: ["--format=jsonl", "--format"], flag: "format" },
    { args: ["--format=", "--json"], flag: "format" },
    { args: ["--format", "bogus", "--json"], flag: "format" },
    { args: ["--json", "--format", "bogus"], flag: "format" },
    { args: ["--json", "--max-cost"], flag: "--max-cost" },
    { args: ["--json", "--max-cost", "invalid"], flag: "--max-cost" },
    { args: ["--token-limit", "--json"], flag: "--token-limit" },
    {
      args: ["--json", "--path", "src", "--diff", "HEAD"],
      flag: "mutually exclusive",
    },
  ])(
    "preserves full failure envelopes around malformed arguments: $args",
    async ({ args, flag }) => {
      const { stdout, stderr } = await runInvalid([
        "scan",
        "--full-output",
        ...args,
      ]);
      const output = JSON.parse(stdout);
      expect(validate(output)).toBe(true);
      expect(output).toMatchObject({
        ok: false,
        error: { code: "SCAN_FAILED", message: expect.stringContaining(flag) },
      });
      expect(output).not.toHaveProperty("data");
      expect(stderr).toContain(flag);
    },
  );

  test.each([
    { args: ["--mode", "bogus"], detail: "standard" },
    { args: ["--max-cost", "0"], detail: ">0" },
    { args: ["--unknown-option"], detail: "Unknown flag" },
    { args: ["--patch"], detail: "cannot be combined with --dry-run" },
  ])(
    "keeps $args errors readable with token controls",
    async ({ args, detail }) => {
      const command = ["scan", "--dry-run", ...args];
      const plain = await runInvalid(command);
      expect(plain.stdout).toBe("");
      expect(plain.stderr).toContain(args[0]!);
      expect(plain.stderr).toContain(detail);
      expect(plain.stderr).not.toContain("Details:");
      for (const flags of [
        ["--token-count"],
        ["--format=yaml", "--token-limit", "2"],
        ["--format=toon", "--full-output", "--token-offset=300"],
      ]) {
        expect(await runInvalid([...command, ...flags])).toEqual(plain);
      }
    },
  );

  test("uses the last output format and does not confuse import input with output", async () => {
    for (const args of [
      ["scan", "--json", "--format", "yaml", "--path"],
      ["scan", "import", "--json", "input.json", "--unknown-option"],
    ]) {
      const { stdout } = await runInvalid(args);
      expect(stdout).toBe("");
    }
  });
});

test("token controls preserve scan argument diagnostics", async () => {
  const count = await runInvalid([
    "scan",
    "--json",
    "--token-count",
    "--mode",
    "bogus",
  ]);
  expect(count.stderr).toContain("--mode");
  expect(JSON.parse(count.stdout)).toBeGreaterThan(0);
  const window = await runInvalid([
    "scan",
    "--json",
    "--token-limit=2",
    "--path",
  ]);
  expect(window.stderr).toContain("--path");
  expect(JSON.parse(window.stdout)).toContain("[truncated: showing tokens");
});

test("a token limit cannot truncate a full-output failure without data", async () => {
  const output = await scanJson(
    ["--format=jsonl", "--full-output", "--token-limit=2"],
    { onRun: throwing("Complete failure message") },
    2,
  );
  expect(output).toMatchObject({
    ok: false,
    error: { code: "SCAN_FAILED", message: "Complete failure message" },
  });
});

test.each(["json", "full-output", "token-count"])(
  "negating a prefix --%s preserves scan positional validation",
  async (flag) => {
    const { stderr } = await runInvalid([
      `--${flag}`,
      "scan",
      ".",
      "second",
      `--no-${flag}`,
      "--headless",
    ]);

    expect(stderr).toContain("Unexpected positional argument for scan");
  },
);

test("output option negation and invalid token ranges never start a scan", async () => {
  for (const flag of ["--token-limit", "--token-offset"]) {
    const { stderr } = await runInvalid([
      "scan",
      ".",
      "--json",
      "--token-count",
      flag,
      "-1",
    ]);
    expect(stderr).toContain(`${flag} requires a nonnegative integer`);
  }

  const { stdout: compact } = await runInvalid([
    "scan",
    "--json",
    "--full-output",
    "--no-full-output",
    "--token-count",
    "--no-token-count",
    "--unknown-option",
  ]);
  expect(JSON.parse(compact).status).toBe("failed");

  const { stdout: plain } = await runInvalid([
    "scan",
    "--json",
    "--no-json",
    "--unknown-option",
  ]);
  expect(plain).toBe("");
});

test("negated output flags apply to scan results and execution failures", async () => {
  const flags = [
    "--full-output",
    "--no-full-output",
    "--token-count",
    "--no-token-count",
  ];
  const completed = await run(["scan", ".", ...flags]);
  expect(completed.stdout).toBe("");
  const literal = await run(["--json", "--no-json", "--", "scan", "."]);
  expect(literal.stdout).toBe("");
  const failure = await scanJson(
    [".", "--json", ...flags, "--codex", "bad"],
    {},
    2,
  );
  expect(failure).toMatchObject({ status: "failed", code: "SCAN_FAILED" });
});

test("recognizes scans preceded by the global JSON flag", async () => {
  const { stdout, stderr } = await runInvalid([
    "--json",
    "scan",
    "--unknown-option",
  ]);
  expect(stderr).toContain("unknown-option");
  expect(JSON.parse(stdout)).toMatchObject({
    status: "failed",
    code: "SCAN_FAILED",
  });
});
