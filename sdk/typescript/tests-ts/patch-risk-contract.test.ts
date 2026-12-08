import { spawnSync } from "node:child_process";
import { mkdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { dirname, join, relative } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { runCommand } from "./support/shell.js";
import { windowsHelperFixture } from "./windows-helper-command.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import {
  hasWindowsLoopbackShare,
  windowsLoopbackPath,
} from "./windows-helper-location.js";

const node = Bun.which("node")!;
const helper = join(PLUGIN_ROOT, "mcp", "helpers.mjs");

const source = new URL(
  "../../../plugins/codex-security/mcp-app/src/helpers/validate-patch-risk-assessment.ts",
  import.meta.url,
);
const { validatePatchRiskAssessment: errors } = (await import(source.href)) as {
  validatePatchRiskAssessment(input: unknown): string[];
};
const { temporaryDirectory, cleanup } = createApiTestFixtures("patch-risk-");
afterEach(cleanup);

function assessment() {
  return {
    schemaVersion: 1,
    patch: {
      repository: "example/project",
      sourceType: "pull_request_diff",
      base: "a".repeat(40),
      head: "b".repeat(40),
      changedFiles: ["src/request.ts"],
      sha256: "c".repeat(64),
    },
    recommendation: "merge",
    workflowLabel: "human_review_required",
    impact: { rating: "moderate", rationale: "A bounded caller can fail." },
    regressionLikelihood: {
      rating: "low",
      rationale: "The changed path and its caller are covered.",
    },
    regressionProtection: {
      rating: "strong",
      rationale: "Focused and integration checks passed at the exact head.",
      exactHeadChecksPassed: true,
    },
    recoverability: { rating: "easy", rationale: "A revert is isolated." },
    confidence: { rating: "high", rationale: "Runtime callers are known." },
    applicability: {
      status: "confirmed",
      rationale: "The path is deployed.",
    },
    statusQuoRisk: {
      rating: "moderate",
      rationale: "The defect remains.",
    },
    autoMergeExclusions: [] as string[],
    affectedRuntimeRoots: ["service.request"],
    materialBoundaries: [
      {
        id: "request-contract",
        invariant:
          "Supported requests retain their existing response contract.",
        runtimeRoot: "service.request",
        counterexample: "A supported request takes the changed branch.",
        legitimateControl: "A supported request takes the unchanged branch.",
        result: "supported",
      },
    ],
    validation: [
      {
        name: "focused request tests",
        status: "passed",
        protects: "Changed behavior through the production caller.",
      },
    ],
    unknowns: [] as { summary: string; decisionCritical: boolean }[],
    evidencePlan: [] as {
      question: string;
      action: string;
      outcomes: Record<string, string>;
    }[],
  };
}

function validateText(input: string | Buffer, cwd = PLUGIN_ROOT, args = ["-"]) {
  return spawnSync(node, [helper, "validate-patch-risk-assessment", ...args], {
    cwd,
    encoding: "utf8",
    input,
    env: { ...process.env, PATH: "", PYTHON: join(cwd, "unavailable-python") },
    maxBuffer: Infinity,
  });
}

const unknown = { summary: "Which deployment?", decisionCritical: true };
const step = {
  question: unknown.summary,
  action: "Inspect the deployment mapping",
  outcomes: { owned: "merge", unowned: "no_op" },
};
function hold(outcomes: Record<string, string> = step.outcomes) {
  const value = assessment();
  value.recommendation = value.workflowLabel = "hold_for_evidence";
  value.unknowns = [unknown];
  value.evidencePlan = [{ ...step, outcomes }];
  return value;
}

test("rejects schema violations before evaluating merge advice", () => {
  const value = assessment();
  const { patch, impact } = value;
  const changes = [
    [{ patch: undefined }, "patch"],
    [{ unexpected: true }, "additional properties"],
    [{ schemaVersion: "1" }, "schemaVersion"],
    [{ schemaVersion: true }, "schemaVersion"],
    [{ patch: { ...patch, sourceType: "raw_worktree" } }, "sourceType"],
    [{ patch: { ...patch, sha256: "g".repeat(64) } }, "sha256"],
    [{ patch: { ...patch, sha256: patch.sha256 + "\n" } }, "sha256"],
    [{ patch: { ...patch, changedFiles: ["x", "x"] } }, "changedFiles"],
    [{ validation: [] }, "validation"],
    [{ impact: { ...impact, rationale: "" } }, "rationale"],
    [
      { autoMergeExclusions: ["migration", "migration"] },
      "autoMergeExclusions",
    ],
    [{ evidencePlan: [step, step, step, step] }, "evidencePlan"],
    [{ evidencePlan: [{ ...step, outcomes: { owned: "merge" } }] }, "outcomes"],
  ] as const;
  for (const [fields, diagnostic] of changes) {
    const result = errors({ ...value, ...fields });
    expect(result[0]).toContain("patch-risk-assessment.schema");
    expect(result[0]).toContain(diagnostic);
  }
});

test("human review can accept critical impact up to high regression likelihood", () => {
  const value = assessment();
  value.impact.rating = "critical";
  value.regressionLikelihood.rating = "high";
  expect(errors(value)).toEqual([]);
  value.regressionLikelihood.rating = "critical";
  for (const label of ["human_review_required", "auto_merge_candidate"]) {
    value.workflowLabel = label;
    expect(errors(value)).toContain(
      "merge cannot retain critical regression likelihood",
    );
  }
});

test("each auto-merge gate reports its own failed requirement", () => {
  const value = assessment();
  value.workflowLabel = "auto_merge_candidate";
  value.impact.rating = "low";
  expect(errors(value)).toEqual([]);
  const cases: Record<string, (a: ReturnType<typeof assessment>) => void> = {
    "impact.rating": (a) => (a.impact.rating = "moderate"),
    "regressionLikelihood.rating": (a) =>
      (a.regressionLikelihood.rating = "moderate"),
    "regressionProtection.rating": (a) =>
      (a.regressionProtection.rating = "partial"),
    "regressionProtection.exactHeadChecksPassed": (a) =>
      (a.regressionProtection.exactHeadChecksPassed = false),
    "recoverability.rating": (a) => (a.recoverability.rating = "managed"),
    "confidence.rating": (a) => (a.confidence.rating = "moderate"),
    "applicability.status": (a) => (a.applicability.status = "unknown"),
    affectedRuntimeRoots: (a) => (a.affectedRuntimeRoots = []),
    "statusQuoRisk.rating": (a) => (a.statusQuoRisk.rating = "unknown"),
    autoMergeExclusions: (a) => (a.autoMergeExclusions = ["public_contract"]),
    unknowns: (a) => (a.unknowns = [{ ...unknown, decisionCritical: false }]),
    validation: (a) =>
      a.validation.push({ ...a.validation[0]!, status: "skipped" }),
  };
  for (const [field, change] of Object.entries(cases)) {
    const candidate = structuredClone(value);
    change(candidate);
    expect(errors(candidate)).toContain(
      "auto_merge_candidate gate failed: " + field,
    );
  }
});

test("an evidence hold requires a critical unknown with actionable outcomes", () => {
  const value = hold({ ["__proto__"]: "merge", unowned: "no_op" });
  expect(errors(value)).toEqual([]);
  expect(errors({ ...value, unknowns: [] })).toContain(
    "hold_for_evidence requires a decision-critical unknown",
  );
  expect(errors({ ...value, evidencePlan: [] })).toContain(
    "hold_for_evidence requires a bounded evidence plan",
  );
  const invalid = hold({ ["__proto__"]: "unsupported", unowned: "no_op" });
  expect(errors(invalid)[0]).toContain("outcomes/__proto__");
});

test("a settled disposition supports no_op with a matching workflow", () => {
  const value = assessment();
  value.recommendation = value.workflowLabel = "no_op";
  expect(errors(value)).toContain(
    "no_op requires an established non-applicable disposition",
  );
  for (const status of [
    "no_live_effect",
    "wrong_owner",
    "duplicate",
    "superseded",
  ]) {
    value.applicability.status = status;
    expect(errors(value)).toEqual([]);
  }
  expect(errors({ ...value, unknowns: [unknown] })).toContain(
    "no_op cannot retain a decision-critical unknown",
  );
  expect(errors({ ...value, workflowLabel: "block" })).toContain(
    "non-merge workflow label must match the recommendation",
  );
});

test("established defects require a revision or block", () => {
  const failure = hold();
  const changes = [
    {
      regressionLikelihood: {
        ...failure.regressionLikelihood,
        rating: "critical",
      },
    },
    {
      materialBoundaries: [
        ...failure.materialBoundaries,
        {
          ...failure.materialBoundaries[0],
          id: "other",
          result: "contradicted",
        },
      ],
    },
    {
      validation: [
        ...failure.validation,
        { ...failure.validation[0], status: "failed" },
      ],
    },
  ];
  for (const fields of changes) {
    expect(errors({ ...failure, ...fields })).toContain(
      "hold_for_evidence cannot defer an established defect",
    );
  }
  for (const recommendation of ["revise", "block"]) {
    const value = {
      ...failure,
      evidencePlan: [],
      recommendation,
      workflowLabel: recommendation,
    };
    expect(errors(value)).toContain(
      recommendation + " requires affirmative failure evidence",
    );
    for (const fields of changes)
      expect(errors({ ...value, ...fields })).toEqual([]);
  }
});
test("keeps all merge errors in their established order", () => {
  const payload = assessment();
  payload.regressionLikelihood.rating = "critical";
  payload.workflowLabel = "block";
  payload.applicability.status = "wrong_owner";
  payload.unknowns = [unknown];
  payload.materialBoundaries[0]!.result = "unresolved";
  payload.validation[0]!.status = "failed";
  payload.evidencePlan = [step];
  const result = validateText(JSON.stringify(payload));
  expect(result.status).toBe(1);
  expect(result.stdout).toBe("");
  expect(result.stderr.trim().split("\n")).toEqual([
    "merge requires an auto-merge or human-review workflow label",
    "merge requires confirmed applicability",
    "merge cannot retain a decision-critical unknown",
    "merge requires every material boundary to be supported",
    "merge cannot retain a failed validation",
    "merge cannot retain an evidence plan",
    "merge cannot retain critical regression likelihood",
    "only hold_for_evidence may include an evidence plan",
    "an established non-applicable disposition requires no_op",
  ]);
});
test("accepts large assessments and rejects truncated JSON", async () => {
  const complete = assessment();
  complete.impact.rationale = '"'.repeat(5_000_000);
  const truncated = '{"impact":{"rationale":"' + '\\"'.repeat(5_000_000) + "\\";
  for (const [input, status] of [
    [truncated, 1],
    [JSON.stringify(complete), 0],
  ] as const) {
    const result = await runCommand(
      node,
      [helper, "validate-patch-risk-assessment", "-"],
      {
        input,
        timeout: 5000,
      },
    );
    expect(result.signal, result.error?.message).toBeNull();
    expect(result.status, result.stderr).toBe(status);
    if (status === 1)
      expect(result.stderr).toContain("cannot read assessment:");
    else expect(result.stderr).toBe("");
  }
});

test("stdin interprets numeric JSON versions and rejects the file BOM", () => {
  const value = JSON.stringify(assessment()).replace(
    '"schemaVersion":1',
    '"schemaVersion":1e0',
  );
  expect(validateText(value).status).toBe(0);
  expect(validateText("\uFEFF" + value).stderr).toContain(
    "cannot read assessment:",
  );
  expect(validateText("[]").stderr).toContain(
    "assessment must be a JSON object",
  );
});

test("escapes terminal controls in syntax and filesystem errors", () => {
  const controls = "\u001b\u202e\u{e0001}";
  for (const result of [
    validateText(controls),
    validateText("", PLUGIN_ROOT, [controls]),
  ]) {
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("cannot read assessment:");
    expect(result.stderr).toContain("\\u001b\\u202e\\u{e0001}");
    expect(result.stderr).not.toMatch(/[\u001b\u202e\u{e0001}]/u);
  }
});

test("the installed helper reads a literal file from another directory without Python", async () => {
  const outside = await temporaryDirectory();
  const marked =
    "\uFEFF" + JSON.stringify(assessment(), null, 2).replaceAll("\n", "\r\n");
  const filename = "- item.json";
  const path = join(outside, filename);
  await writeFile(path, marked);
  const result = validateText("invalid stdin", outside, ["--", filename]);
  expect(result).toMatchObject({ status: 0, stderr: "", stdout: "" });
  expect(await readFile(path, "utf8")).toBe(marked);
  await writeFile(path, Buffer.from([0xff]));
  expect(validateText("", outside, ["--", filename]).stderr).toContain(
    "not valid for encoding utf-8",
  );
  await writeFile(join(outside, "-"), marked);
  expect(validateText("", outside, ["./-"]).status).toBe(0);
  expect(validateText("", outside, ["--", "-"]).status).toBe(1);
});

test.skipIf(process.platform === "win32")(
  "the launcher resolves a parent traversal through a directory link",
  async () => {
    const cwd = await temporaryDirectory();
    await mkdir(join(cwd, "child/nested"), { recursive: true });
    await symlink("child/nested", join(cwd, "link"));
    await writeFile(
      join(cwd, "child", "assessment.json"),
      JSON.stringify(assessment()),
    );
    await writeFile(join(cwd, "assessment.json"), "wrong sibling");
    const launched = spawnSync(
      join(PLUGIN_ROOT, "scripts", "launch_codex_security_mcp"),
      [
        "--helper",
        "validate-patch-risk-assessment",
        "link/../assessment.json/./.",
      ],
      {
        cwd,
        encoding: "utf8",
        env: { ...process.env, CODEX_MCP_NODE_PATH: node },
      },
    );
    expect(launched).toMatchObject({ status: 0, stderr: "", stdout: "" });
  },
);
for (const location of ["absolute", "relative", "unc"] as const)
  test.skipIf(
    process.platform !== "win32" ||
      (location === "unc" && !hasWindowsLoopbackShare),
  )(
    `executes the documented PowerShell command with ${location} literal assessment and plugin paths`,
    async () => {
      const outside = await temporaryDirectory();
      const launcher = windowsHelperFixture(outside);
      const file = join(
        outside,
        "review-%USERNAME% !EXPAND! \u96ea's",
        "assessment.json",
      );
      const expandedFile = file.replace("%USERNAME%", "expanded-user");
      for (const path of [file, expandedFile])
        await mkdir(dirname(path), { recursive: true });
      const original = JSON.stringify(assessment()).replace(
        "example/project",
        "example/caf\u00e9-\u96ea",
      );
      await writeFile(expandedFile, original);
      const caller = join(outside, "caller");
      await mkdir(caller);
      const workingDirectory =
        location === "unc" ? windowsLoopbackPath(caller) : caller;
      const argument = (path: string) =>
        location === "absolute" ? path : relative(caller, path);
      for (const powershell of launcher.powershells) {
        const inputs =
          location === "absolute"
            ? ["valid", "invalid", "missing", "pipeline", "stdin"]
            : ["valid", "invalid"];
        for (const input of inputs) {
          await writeFile(file, input === "invalid" ? "{}" : original);
          if (input === "missing") await rm(file);
          const result = await launcher.run(
            powershell,
            "patch-risk-validation",
            {
              "<plugin-root>": argument(launcher.plugin),
              "<assessment.json>":
                input === "stdin" || input === "pipeline"
                  ? "-"
                  : argument(file),
            },
            input === "pipeline" ? "" : original,
            workingDirectory,
            input === "pipeline" ? original : undefined,
          );
          const diagnostics = `${location} ${input}\n${result.diagnostics}`;
          expect(result.stdout, diagnostics).not.toContain(
            "expanded-plugin-used",
          );
          expect(result.status, diagnostics).toBe(
            input === "invalid" || input === "missing" ? 1 : 0,
          );
          if (location !== "unc") expect(result.stdout, diagnostics).toBe("");
          if (input === "invalid")
            expect(result.stderr, diagnostics).toContain(
              "patch-risk-assessment.schema",
            );
          else if (input === "missing")
            expect(result.stderr, diagnostics).toContain("Convert-Path");
          else if (location !== "unc")
            expect(result.stderr, diagnostics).toBe("");
          if (input === "missing")
            await expect(readFile(file), diagnostics).rejects.toMatchObject({
              code: "ENOENT",
            });
          else
            await expect(readFile(file, "utf8"), diagnostics).resolves.toBe(
              input === "invalid" ? "{}" : original,
            );
        }
      }
    },
  );

test.skipIf(process.platform === "win32")(
  "keeps stdin surrogate escapes distinct from replacement characters",
  () => {
    const serialized = JSON.stringify(assessment()).replace(
      '"changedFiles":["src/request.ts"]',
      '"changedFiles":["RAW","\\ufffd"]',
    );
    const [before, after] = serialized.split("RAW");
    const result = validateText(
      Buffer.concat([
        Buffer.from(before!),
        Buffer.from([0xff]),
        Buffer.from(after!),
      ]),
    );
    expect(result.status, result.stderr).toBe(0);
  },
);

test("supports documented help, positional arguments, and parser exit statuses", () => {
  for (const args of [["-h"], ["--help"]]) {
    const result = validateText("", PLUGIN_ROOT, args);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain("Validate a patch-risk assessment.");
  }
  for (const args of [[], ["one", "two"], ["--bad"]]) {
    expect(validateText("", PLUGIN_ROOT, args).status).toBe(2);
  }
  expect(validateText("", PLUGIN_ROOT, ["--", "-h"]).status).toBe(1);
});

test.each([
  [
    "top-level",
    '"recommendation":"merge"',
    '"recommendation":"block","recommendation":"merge"',
    "recommendation",
  ],
  [
    "nested validation",
    '"status":"passed"',
    '"status":"failed","status":"passed"',
    "status",
  ],
  [
    "escaped key",
    '"status":"passed"',
    '"status":"failed","\\u0073tatus":"passed"',
    "status",
  ],
  [
    "prototype member",
    '"schemaVersion":1',
    '"__proto__":{},"__proto__":{},"schemaVersion":1',
    "__proto__",
  ],
])("rejects %s duplicate object keys", (_label, original, duplicate, key) => {
  const result = validateText(
    JSON.stringify(assessment()).replace(original, duplicate),
  );
  expect(result.status).toBe(1);
  expect(result.stderr).toContain(`duplicate JSON object key: ${key}`);
});

test.each([
  ["ordinary", 'field "quoted"', 'field "quoted"'],
  ["escape", "field\u001b[2J", "field\\u001b[2J"],
  ["C1", "field\u009b2J", "field\\u009b2J"],
  ["bidirectional", "field\u202e", "field\\u202e"],
])(
  "preserves duplicate-key diagnostic text with escaped controls: %s",
  (_label, key, display) => {
    const encoded = JSON.stringify(key);
    const result = validateText(`{${encoded}:1,${encoded}:2}`);
    expect(result.status).toBe(1);
    expect(result.stderr).toBe(`duplicate JSON object key: ${display}\n`);
  },
);

test("allows repeated names in separate objects and key-like string contents", () => {
  const payload = assessment();
  payload.impact.rationale = '{"status":"failed","status":"passed"} \\"';
  const result = validateText(JSON.stringify(payload));
  expect(result.status, result.stderr).toBe(0);
  expect(result.stdout).toBe("");
  expect(result.stderr).toBe("");
});
