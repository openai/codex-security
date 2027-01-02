import { afterEach, expect, mock, spyOn, test } from "bun:test";
import {
  mkdir,
  readFile,
  symlink,
  unlink,
  utimes,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { main } from "../src/cli.js";
import { dependencies, type OnCodex } from "./cli-fixtures.js";
import { git, initGitFixture } from "./git-fixture.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { createCliTest } from "./support/cli-run.js";
import { answer, promptPacket } from "./support/dependency-cli-fixture.js";
import { checkReportSchema } from "./support/dependency-report-fixtures.js";
import { throwing } from "./support/errors.js";
import { readJson, readJsonLines, writeJson } from "./support/json.js";
import { writeSource } from "./support/shell.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";

const temporaryDirectory = useTestDirectory(afterEach, "finding-check-");

async function fixture() {
  const repo = await temporaryDirectory();
  const output = await temporaryDirectory();
  const input = join(output, "scan findings.json");
  const report = join(output, "report.json");
  initGitFixture(repo, {
    "src.js": "export const page = (input) => render(input);\n",
  });
  async function run(
    args: string[],
    onCodex: OnCodex,
    environment?: NodeJS.ProcessEnv,
    currentDirectory = repo,
  ) {
    const { stdout, stderr, runCli } = createCliTest(main);
    const status = await runCli(
      args,
      dependencies({ currentDirectory, onCodex, environment }),
    );
    return { status, stdout: stdout.text(), stderr: stderr.text() };
  }
  function validate(subject: string, onCodex: OnCodex, ...flags: string[]) {
    return run(["validate", subject, "--json", ...flags], onCodex);
  }
  return { repo, input, report, run, validate };
}

const finding = {
  occurrenceId: "occ_000000000000000000000001",
  title: "Unsafe rendering",
};
const evidence = {
  path: "src.js",
  startLine: 1,
  endLine: 1,
  reason: "The handler forwards its input.",
};
const assessment = {
  index: 0,
  verdict: "potentially_exploitable",
  reason: "Untrusted input reaches the renderer.",
  questions: ["Which deployment exposes the handler?"],
  coverage: ["Traced page to render."],
  evidence: [evidence],
};

const respondWithAssessment: OnCodex = (_, output) => {
  output!.stdout.write(JSON.stringify({ assessments: [assessment] }));
  return 0;
};

test("checks a findings file saved with a byte order mark", async () => {
  const { input, validate } = await fixture();
  await writeFile(input, "\uFEFF" + JSON.stringify({ findings: [finding] }));
  const result = await validate(input, respondWithAssessment);
  expect(result.status, result.stderr + result.stdout).toBe(0);
  expect(JSON.parse(result.stdout).vulnerabilities).toMatchObject([
    { id: finding.occurrenceId, title: finding.title },
  ]);
});

test("checks a scan export in one read-only run and attaches answers to the original occurrences", async () => {
  const { repo, input, report, validate } = await fixture();
  const other = {
    occurrenceId: "occ_000000000000000000000002",
    title: "Missing authorization",
  };
  await writeJson(input, {
    documentType: "codex-security.findings",
    findings: [finding, other],
  });
  let calls = 0;
  let schemaFile = "";
  const progress = report + ".jsonl";
  const result = await validate(
    input,
    async (args, output, _env, prompt) => {
      calls++;
      expect(args).toContain("--output-schema");
      schemaFile = args[args.indexOf("--output-schema") + 1]!;
      expect(await readJson(schemaFile)).toMatchObject({
        properties: { assessments: { type: "array" } },
      });
      expect(output?.readOnly).toBe(true);
      expect(prompt).toContain(finding.title);
      expect(prompt).toContain(other.title);
      const guidance = args.find((arg) =>
        arg.startsWith("developer_instructions="),
      );
      expect(guidance).toContain("rg --no-config");
      expect(prompt).not.toContain("git grep");
      expect(prompt).toContain("git show <commit>:./<path>");
      output!.onExecEvent?.({
        type: "turn.completed",
        usage: { input_tokens: 80, cached_input_tokens: 60, output_tokens: 8 },
      });
      output!.onExecEvent?.({
        type: "turn.completed",
        usage: { input_tokens: 20, cached_input_tokens: 10, output_tokens: 2 },
      });
      output!.stdout.write(
        JSON.stringify({
          assessments: [
            {
              ...assessment,
              index: 1,
              verdict: "unknown",
              reason: "Route unavailable.",
              questions: ["Which middleware applies?"],
              evidence: [],
            },
            assessment,
          ],
        }),
      );
      return 0;
    },
    "--report-file",
    report,
    "--progress-events",
    progress,
  );
  expect(result.status, result.stderr + result.stdout).toBe(0);
  expect(calls).toBe(1);
  expect(await Bun.file(schemaFile).exists()).toBe(false);
  const json = JSON.parse(result.stdout);
  expect(await readJson(report)).toEqual(json);
  const events = await readJsonLines(progress);
  expect(events.find((event) => event.type === "report_ready")).toMatchObject({
    path: report,
    verdicts: { unknown: 1, potentially_exploitable: 1 },
  });
  expect(events.at(-1)).toMatchObject({
    type: "finished",
    outcome: "completed",
  });
  await checkReportSchema(json);
  expect(json).toMatchObject({
    subject: { kind: "findings" },
    target: { sha: git(repo, "rev-parse", "HEAD") },
    usage: { input_tokens: 100, cached_input_tokens: 70, output_tokens: 10 },
    vulnerabilities: [
      {
        kind: "finding",
        id: finding.occurrenceId,
        title: finding.title,
        coverage: assessment.coverage,
        evidence: [evidence],
        result: {
          verdict: assessment.verdict,
          review: { status: "not_reviewed" },
        },
      },
      {
        id: other.occurrenceId,
        title: other.title,
        result: {
          verdict: "unknown",
          questions: ["Which middleware applies?"],
        },
      },
    ],
  });
});

test("validate saves an HTML validation report for first-party findings", async () => {
  const { run, input } = await fixture();
  await writeJson(input, [finding]);
  const result = await run(
    ["validate", input, "--format", "html"],
    respondWithAssessment,
  );
  expect(result.status, result.stderr).toBe(0);
  const path = result.stdout.trim().split("\n").at(-1)!;
  expect(path).toMatch(/validation_report_\d{8}T\d{9}Z\.html$/u);
  const html = await readFile(path, "utf8");
  expect(html).toMatch(/<title>[^<]*validation/iu);
  expect(html).toContain(finding.title);
  expect(html).toContain(assessment.reason);
});

test("the report filter returns assessment text in a committed checkout", async () => {
  const { run } = await fixture();
  const args = ["validate", "Check rendering"];
  const filtered = await run(
    [...args, "--filter-output", "report"],
    respondWithAssessment,
  );
  expect(filtered.status, filtered.stderr).toBe(0);
  expect(filtered.stdout).toContain(`\n${assessment.reason}\n`);
  const structured = await run(
    [...args, "--json", "--filter-output", "status"],
    respondWithAssessment,
  );
  expect(structured.status, structured.stderr).toBe(0);
  expect(JSON.parse(structured.stdout)).toBe("complete");
});

test("validates scoped prose mentioning a CVE as a first-party finding", async () => {
  const { run } = await fixture();
  using lookup = spyOn(globalThis, "fetch").mockRejectedValue(
    new Error("Unexpected lookup"),
  );
  const claim = "CVE-2099-0001 may affect the page handler";
  const result = await run(
    [
      "validate",
      claim,
      "--sources",
      "parseBody",
      "--sinks",
      "renderPage",
      "--format",
      "json",
    ],
    (_, output, _env, prompt) => {
      expect(output?.readOnly).toBe(true);
      expect(prompt).toContain(claim);
      expect(prompt).toContain("parseBody");
      expect(prompt).toContain("renderPage");
      output!.stdout.write(JSON.stringify({ assessments: [assessment] }));
      return 0;
    },
  );
  expect(result.status, result.stderr + result.stdout).toBe(0);
  expect(lookup).not.toHaveBeenCalled();
  expect(JSON.parse(result.stdout)).toMatchObject({
    subject: { kind: "findings" },
    vulnerabilities: [
      { result: { verdict: assessment.verdict }, evidence: [evidence] },
    ],
  });
});

test("an exact CVE resolves an advisory and includes its evidence in the repository analysis", async () => {
  const { validate } = await fixture();
  const id = "CVE-2099-0001";
  const details = "The decoder fails on malformed input.";
  using lookup = spyOn(globalThis, "fetch").mockResolvedValue(
    Response.json({
      id,
      details,
      affected: [
        { package: { ecosystem: "npm", name: "sample" }, versions: ["1.0.0"] },
      ],
    }),
  );
  const result = await validate(id, answer);
  expect(result.status, result.stderr + result.stdout).toBe(0);
  expect(lookup).toHaveBeenCalledTimes(1);
  const report = JSON.parse(result.stdout);
  expect(report.subject).toEqual({ kind: "advisory", id });
  expect(report.vulnerabilities[0]).toMatchObject({
    kind: "advisory",
    id,
    result: { verdict: "unknown", review: { status: "approved" } },
  });
  expect(report.vulnerabilities[0].analyses[0]).toMatchObject({
    analyzer: "repository",
    status: "complete",
    audit: { advisoryDetails: [{ id, body: details }] },
  });
});

test("a package alone queries OSV and checks each published advisory", async () => {
  const { run } = await fixture();
  const ids = ["CVE-2099-0101", "CVE-2099-0102"];
  const pkg = { ecosystem: "npm", name: "decoder" };
  using lookup = spyOn(globalThis, "fetch").mockResolvedValue(
    Response.json({
      vulns: ids.map((id) => ({
        id,
        details: "Decoding malformed input may expose data.",
        affected: [{ package: pkg, versions: ["1.0.0"] }],
      })),
    }),
  );
  const result = await run(
    ["validate", "--package", "npm:decoder", "--json"],
    answer,
  );
  expect(result.status, result.stderr + result.stdout).toBe(0);
  expect(lookup).toHaveBeenCalledTimes(1);
  expect(lookup.mock.calls[0]![0]).toBe("https://api.osv.dev/v1/query");
  expect(JSON.parse(String(lookup.mock.calls[0]![1]?.body))).toEqual({
    package: pkg,
  });
  const report = JSON.parse(result.stdout);
  expect(report.subject).toEqual({ kind: "package", ...pkg });
  expect(report.vulnerabilities.map((item: { id: string }) => item.id)).toEqual(
    ids,
  );
  await checkReportSchema(report);
});

test("a package description reaches the investigator without an advisory lookup", async () => {
  const { run } = await fixture();
  using lookup = spyOn(globalThis, "fetch").mockRejectedValue(
    new Error("Unexpected lookup"),
  );
  const description =
    "CVE-2099-0001 may expose the session key during decoding.";
  let issue: unknown;
  const result = await run(
    [
      "validate",
      "--package",
      "npm:sample",
      description,
      "--model",
      "gpt-test",
      "--json",
    ],
    (...args) => {
      const output = args[1]!;
      if (output.appServer)
        expect(output.appServer.cyberAccessProgram).toBe("auto");
      else expect(output.autoValidationModel).toBe("gpt-test");
      issue ??= promptPacket(args[3] ?? output.appServer!.prompt).issue;
      return answer(...args);
    },
  );
  expect(result.status, result.stderr + result.stdout).toBe(0);
  expect(lookup).not.toHaveBeenCalled();
  expect(issue).toMatchObject({ description, advisories: [] });
  expect(JSON.parse(result.stdout)).toMatchObject({
    subject: { kind: "package", ecosystem: "npm", name: "sample" },
    vulnerabilities: [{ kind: "hypothesis", description, status: "complete" }],
  });
});

test("rejects a CVE with --package and repeated packages before choosing an investigation", async () => {
  const { run } = await fixture();
  using lookup = spyOn(globalThis, "fetch").mockRejectedValue(
    new Error("Unexpected lookup"),
  );
  const onCodex = mock(() => 1);
  for (const args of [
    ["CVE-2099-0001", "--package", "npm:sample"],
    ["--package=npm:sample", "cve-2099-0001"],
    ["--package", "npm:sample", "--package=npm:other"],
    ["--package", "npm:sample", "--package", "npm:sample", "Suspected issue"],
  ]) {
    const result = await run(["validate", ...args], onCodex);
    expect(result.status, args.join(" ")).toBe(2);
    expect(result.stderr).toContain("cs validate CVE-");
    expect(result.stderr).toContain("cs validate --package ");
  }
  expect(lookup).not.toHaveBeenCalled();
  expect(onCodex).not.toHaveBeenCalled();
});

test.each(["validate", "exploitability check"])(
  "%s marks a blocked investigation as failed and retains the raw report",
  async (command) => {
    const { run } = await fixture();
    const args =
      command === "validate"
        ? ["validate", "--package", "npm:sample", "Suspected issue"]
        : [
            "exploitability",
            "check",
            "npm:sample",
            "--vuln-description",
            "Suspected issue",
          ];
    const fail = throwing("Synthetic investigator failure");
    const raw = await run([...args, "--json"], fail);
    expect(raw.status).toBe(2);
    const report = JSON.parse(raw.stdout);
    expect(report).toMatchObject({
      status: "blocked",
      vulnerabilities: [{ status: "blocked", result: null }],
    });
    expect(report.reason).toContain("Synthetic investigator failure");
    const full = await run([...args, "--json", "--full-output"], fail);
    expect(full.status).toBe(2);
    const envelope = JSON.parse(full.stdout);
    expect(envelope.ok).toBe(false);
    expect(envelope.error.code).toBe("VALIDATION_FAILED");
    expect(envelope.data).toEqual(report);
  },
);

test("rejects ambiguous investigations and incompatible saved scan options before lookup or model work", async () => {
  const { run, report } = await fixture();
  using lookup = spyOn(globalThis, "fetch").mockRejectedValue(
    new Error("Unexpected lookup"),
  );
  const onCodex = mock(() => 1);
  for (const args of [
    ["--package", "sample"],
    ["--package", "npm:sample", "one", "two"],
    ["--package", "npm:sample", "--analyzer-input", "stacks=trace.json"],
    ["--scan", "saved", "--package", "npm:sample"],
    ["--scan", "saved", "--sources", "parseBody"],
    ["--scan", "saved", "--report-file", report],
    ["--scan", "saved", "--progress-events", report],
  ]) {
    const result = await run(["validate", ...args], onCodex);
    expect(result.status, args.join(" ")).not.toBe(0);
    if (args.includes("--scan")) expect(result.stderr).toContain("--scan");
  }
  expect(lookup).not.toHaveBeenCalled();
  expect(onCodex).not.toHaveBeenCalled();
  expect(await Bun.file(report).exists()).toBe(false);
});

test("accepts a completed scan and honors repository scope and analyzer selection", async () => {
  const { repo, validate } = await fixture();
  const scan = join(PLUGIN_ROOT, "examples", "completed-scan", "findings.json");
  const original = await readFile(scan, "utf8");
  const { findings } = JSON.parse(original);
  const config = join(repo, "project.json");
  const scope = { instructions: "Trace uploads", exclude_paths: ["vendor"] };
  let calls = 0;
  const check = () =>
    validate(
      scan,
      (_, output, _env, prompt) => {
        calls++;
        expect(prompt).toContain("Trace uploads");
        expect(prompt).toContain("vendor");
        expect(prompt).toContain("readBody");
        expect(prompt).toContain("saveFile");
        expect(prompt).toContain(findings[0].occurrenceId);
        output!.stdout.write(
          JSON.stringify({
            assessments: findings.map((_: unknown, index: number) => ({
              ...assessment,
              index,
            })),
          }),
        );
        return 0;
      },
      "--config",
      config,
      "--sources",
      "readBody",
      "--sinks",
      "saveFile",
    );
  for (const section of ["validation", "exploitability"]) {
    await writeJson(config, { [section]: { scope } });
    const result = await check();
    expect(result.status, result.stderr + result.stdout).toBe(0);
    expect(/exploitability.*deprecated.*validation/u.test(result.stderr)).toBe(
      section === "exploitability",
    );
    expect(JSON.parse(result.stdout).vulnerabilities[0].id).toBe(
      findings[0].occurrenceId,
    );
  }
  expect(await readFile(scan, "utf8")).toBe(original);
  await writeJson(config, { validation: { analyzers: { stacks: {} } } });
  expect((await check()).status).not.toBe(0);
  expect(calls).toBe(2);
});

test("validation keeps provider routing private and outside the checkout", async () => {
  const { repo, run } = await fixture();
  const home = await temporaryDirectory();
  const config = join(repo, "project.json");
  const external = join(home, "operator.json");
  const provider = {
    base_url: "https://provider.invalid",
    env_key: "FIXTURE_KEY",
  };
  const project = {
    codex: {
      model: "fixture-model",
      model_provider: "fixture",
      model_providers: {
        fixture: provider,
        other: { experimental_bearer_token: "synthetic-unused" },
      },
    },
  };
  await writeJson(config, project);
  await writeJson(external, project);
  const environment = {
    CODEX_HOME: home,
    CODEX_SECURITY_PROJECT_CONFIG: "project.json",
  };
  const args = ["validate", "Check rendering"];
  const launch = mock(respondWithAssessment);
  const reject = async (...flags: string[]) => {
    const result = await run([...args, ...flags], launch, {
      ...environment,
      CODEX_SECURITY_PROJECT_CONFIG: flags.length ? external : "project.json",
    });
    expect(result.status).toBe(2);
    expect(result.stderr).toContain("outside Git worktrees");
    expect(launch).not.toHaveBeenCalled();
  };
  await reject();
  await reject("--config", config);
  const alias = join(home, "checkout");
  const dirLink = process.platform === "win32" ? "junction" : "dir";
  await symlink(repo, alias, dirLink);
  await reject("-c", join(alias, "project.json"));
  const child = join(repo, "child");
  await mkdir(child);
  if (process.platform !== "win32") {
    const nested = join(home, "nested");
    await symlink(child, nested);
    await reject("-c", `${nested}/../project.json`);
  }
  const operator = join(repo, "operator");
  await symlink(home, operator, dirLink);
  await reject("-c", "child/../operator/operator.json");
  await mkdir(join(home, "settings"));
  await reject("-c", "operator/settings/../operator.json");
  await unlink(operator);
  const linked = join(home, "linked.json");
  await symlink(config, linked, "file");
  await reject("-c", linked);
  await writeJson(config, {
    codex: { model_providers: project.codex.model_providers },
  });
  await reject("-c", config, "--codex", 'model_provider="fixture"');
  await writeJson(config, {
    codex: {
      profile: "review",
      profiles: { review: { model_provider: "fixture" } },
    },
  });
  await reject("-c", config);
  await writeJson(config, { auth: "api-key" });
  await reject("-c", config);
  await unlink(config);
  const result = await run([...args, "-c", external], launch, environment);
  expect(result.status, result.stderr).toBe(0);
  expect(launch).toHaveBeenCalledTimes(1);
  await writeFile(
    join(home, "config.toml"),
    'model_provider="fixture"\n[model_providers.fixture]\nbase_url="https://provider.invalid"\n[model_providers.other]\nexperimental_bearer_token="synthetic-unused"',
  );
  const ambient = await run(args, launch, { CODEX_HOME: home });
  expect(ambient.status, ambient.stderr).toBe(0);
  expect(
    launch.mock.calls.map(
      ([, options]) => options?.codexOverrides?.["model_providers"],
    ),
  ).toEqual([{ fixture: provider }, undefined]);
  for (const [argv, options] of launch.mock.calls) {
    expect(options?.modelProvider).toBe("fixture");
    expect(argv.join(" ")).not.toMatch(
      /model_providers=|synthetic-unused|provider\.invalid/u,
    );
  }
});

const globalIgnore =
  "validation honors global Git excludes for untracked files";
test(globalIgnore, async () => {
  if (runTestInSubprocess(import.meta.path, globalIgnore)) return;
  const { repo, validate } = await fixture();
  const root = await temporaryDirectory();
  const config = join(root, "gitconfig");
  const ignore = join(root, "ignore");
  await writeFile(ignore, "tool.log\n");
  git(repo, "config", "--file", config, "core.excludesFile", ignore);
  process.env["GIT_CONFIG_GLOBAL"] = config;

  const check = () => validate(finding.title, respondWithAssessment);
  writeSource(repo, "tool.log", "output");
  const clean = await check();
  expect(clean.status, clean.stderr).toBe(0);
  writeSource(repo, "other.js", "export const page = render;\n");
  expect((await check()).stderr).toContain("search scope differs");
});

test("checks a sparse checkout only where every tracked file is present", async () => {
  const { repo, run } = await fixture();
  writeSource(repo, "service/src.js", "export const page = render;\n");
  writeSource(repo, "image.bin", Buffer.from([0, 1, 2]));
  git(repo, "add", ".");
  git(repo, "commit", "-qm", "Add service");
  git(repo, "sparse-checkout", "set", "--no-cone", "/service/");
  const reply = mock(respondWithAssessment);
  const check = (directory: string) =>
    run(["validate", finding.title, "--json"], reply, undefined, directory);
  const root = await check(repo);
  expect(root.status).not.toBe(0);
  expect(root.stderr).toContain("git sparse-checkout disable");
  expect(reply).not.toHaveBeenCalled();

  const service = await check(join(repo, "service"));
  expect(service.status, service.stderr).toBe(0);

  // The same Git flag can also mark a file that is still on disk.
  git(repo, "sparse-checkout", "disable");
  git(repo, "update-index", "--skip-worktree", "service/src.js");
  // A changed timestamp with identical contents must not refresh the index.
  await utimes(join(repo, "image.bin"), 1, 1);
  await utimes(join(repo, "service/src.js"), 1, 1);
  const index = join(repo, ".git", "index");
  const before = await readFile(index);
  const flagged = await check(repo);
  expect(flagged.status, flagged.stderr).toBe(0);
  expect(reply).toHaveBeenCalledTimes(2);

  writeSource(repo, "service/src.js", "export const page = other;\n");
  expect((await check(repo)).stderr).toContain("search scope differs");
  expect(await readFile(index)).toEqual(before);
});

test("an assume-unchanged caller cannot disappear from a clean search", async () => {
  const { repo, validate } = await fixture();
  writeSource(repo, "caller.js", "page(input);");
  git(repo, "add", "caller.js");
  git(repo, "commit", "-qm", "Add caller");
  git(repo, "update-index", "--assume-unchanged", "caller.js");
  const check = () => validate(finding.title, respondWithAssessment);
  expect((await check()).status).toBe(0);
  await unlink(join(repo, "caller.js"));
  expect((await check()).stderr).toContain("search scope differs");
});

test("uncommitted changes in a submodule still invalidate a search", async () => {
  const { repo, validate } = await fixture();
  const child = join(repo, "lib");
  initGitFixture(child, { "caller.js": "page(input);" });
  git(
    repo,
    "update-index",
    "--add",
    "--cacheinfo",
    "160000," + git(child, "rev-parse", "HEAD") + ",lib",
  );
  git(repo, "commit", "-qm", "Add submodule");
  const check = () => validate(finding.title, respondWithAssessment);
  expect((await check()).status).toBe(0);
  writeSource(child, "caller.js", "page(other);");
  expect((await check()).stderr).toContain("search scope differs");
});

test("plain validation uses the standalone assessment before the first commit", async () => {
  const { repo, run } = await fixture();
  git(repo, "checkout", "-q", "--orphan", "empty-branch");
  const launch = mock<OnCodex>((_, output) => {
    output!.stdout.write("Standalone assessment");
    return 0;
  });
  const args = ["validate", "Check rendering"];
  const plain = await run(args, launch);
  expect(plain.status, plain.stderr).toBe(0);
  expect(plain.stdout).toContain("Standalone assessment");
  const report = await run([...args, "--format", "json"], launch);
  expect(report.status).toBe(2);
  expect(report.stderr).toContain("requires a Git commit");
  expect(launch).toHaveBeenCalledTimes(1);
});

test("validates a finding or list and skips empty exports with blank config variables", async () => {
  const { repo, run } = await fixture();
  const args = ["validate", "findings.json", "--json"];
  const investigate = mock(respondWithAssessment);
  const blankConfig = {
    CODEX_SECURITY_PROJECT_CONFIG: " \t",
    codex_security_project_config: "missing.json",
  };
  for (const [data, expected, environment] of [
    [finding, 1],
    [[{ description: "Unescaped input" }], 1],
    [[], 0, { CODEX_SECURITY_PROJECT_CONFIG: "" }],
    [{ findings: [] }, 0, blankConfig],
  ] as const) {
    await writeJson(join(repo, "findings.json"), data);
    const result = await run(args, investigate, environment);
    expect(result.status, result.stderr + result.stdout).toBe(0);
    expect(JSON.parse(result.stdout).vulnerabilities).toHaveLength(expected);
    if (!expected) expect(result.stderr).toContain("0 findings");
  }
  expect(investigate).toHaveBeenCalledTimes(2);
});

test("hosted commands leave similar and explicitly literal findings alone", async () => {
  const { run } = await fixture();
  const onCodex = mock(respondWithAssessment);
  for (const args of [
    ["run"],
    ["sessions"],
    ["text:session"],
    ["--", "session"],
  ]) {
    const result = await run(["validate", "--json", ...args], onCodex);
    expect(result.status, result.stderr + result.stdout).toBe(0);
    expect(JSON.parse(result.stdout).subject.kind).toBe("findings");
  }
  expect(onCodex).toHaveBeenCalledTimes(4);
});

test("incomplete session commands never send command arguments as findings", async () => {
  const { run } = await fixture();
  const onCodex = mock(throwing("Unexpected investigation"));
  for (const args of [
    ["validate", "session", "init"],
    ["--json", "--full-output", "--", "validate", "session", "init"],
  ]) {
    const result = await run(args, onCodex);
    expect(result.status).toBe(2);
    expect(result.stdout + result.stderr).toContain("subject");
  }
  expect(onCodex).not.toHaveBeenCalled();
});

test("a missing relative JSON file requires text: to treat its name as prose", async () => {
  const { run } = await fixture();
  const onCodex = mock<OnCodex>((_, output, _env, prompt) => {
    expect(prompt).toContain("findings.json");
    output!.stdout.write(JSON.stringify({ assessments: [assessment] }));
    return 0;
  });
  const missing = await run(["validate", "findings.json"], onCodex);
  expect(missing.status).not.toBe(0);
  expect(missing.stderr).toContain("findings.json");
  expect(onCodex).not.toHaveBeenCalled();
  const result = await run(["validate", "text:findings.json"], onCodex);
  expect(result.status, result.stderr + result.stdout).toBe(0);
  expect(result.stdout).toContain(assessment.reason);
  expect(result.stdout).toContain(evidence.reason);
  expect(result.stdout).not.toContain("schemaVersion");
  expect(onCodex).toHaveBeenCalledTimes(1);
});

test("rejects invalid inputs, conflicting dependency options and existing report paths before spending tokens", async () => {
  const { input, report, validate } = await fixture();
  await writeFile(report, "preserve");
  let calls = 0;
  for (const [contents, ...flags] of [
    ["{"],
    ['{"findings":[{}]}'],
    [JSON.stringify([finding, finding])],
    [JSON.stringify(finding), "--vuln-description", "Package issue"],
    [JSON.stringify(finding), "--analyzer-input", "stacks=missing.json"],
    [JSON.stringify(finding), "--report-file", report],
  ] as const) {
    await writeFile(input, contents);
    const result = await validate(
      input,
      () => {
        calls++;
        return 1;
      },
      ...flags,
    );
    expect(result.status).not.toBe(0);
  }
  expect(calls).toBe(0);
  expect(await readFile(report, "utf8")).toBe("preserve");
});

test("never publishes incomplete, duplicate, unsupported or uncommitted assessments", async () => {
  const { repo, input, report, validate } = await fixture();
  await writeJson(input, finding);
  await writeFile(join(repo, "src.js"), "const a = 1;\nconst dirty = 2;\n");
  for (const assessments of [
    [],
    [assessment, assessment],
    [{ ...assessment, index: 1 }],
    [{ ...assessment, coverage: [] }],
    [{ ...assessment, evidence: [] }],
    [{ ...assessment, verdict: "ruled_out", evidence: [] }],
    [{ ...assessment, verdict: "exploitable" }],
    [{ ...assessment, verdict: "unknown", questions: [] }],
    [{ ...assessment, evidence: [{ ...evidence, endLine: 2 }] }],
  ]) {
    let calls = 0;
    const result = await validate(
      input,
      (_, output) => {
        calls++;
        output!.stdout.write(JSON.stringify({ assessments }));
        return 0;
      },
      "--report-file",
      report,
    );
    expect(result.status).not.toBe(0);
    expect(calls).toBe(1);
    expect(await Bun.file(report).exists()).toBe(false);
  }
});

test("the deprecated check accepts a .json package and warns on stderr", async () => {
  const { run } = await fixture();
  const result = await run(
    [
      "exploitability",
      "check",
      "npm:example.json",
      "--json",
      "--vuln-description",
      "Unsafe decoding",
    ],
    answer,
  );
  expect(result.status, result.stderr + result.stdout).toBe(0);
  expect(result.stderr).toMatch(/deprecated.*(?:cs|codex-security) validate/iu);
  expect(JSON.parse(result.stdout).subject).toEqual({
    kind: "package",
    ecosystem: "npm",
    name: "example.json",
  });
});
