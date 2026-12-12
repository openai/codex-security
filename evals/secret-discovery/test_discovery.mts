import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import test from "node:test";
import { createFixture } from "./fixtures.mts";
import { gradeResult, type Finding } from "./grade.mts";
import { prepareEval } from "./harness.mts";

const fixture = createFixture();
function quote(path: string, startLine: number, endLine = startLine) {
  const lines = fixture.files[path].split("\n");
  return {
    path,
    startLine,
    code: lines.slice(startLine - 1, endLine).join("\n"),
  };
}

function exposure(path: string, startLine: number, cwe = "CWE-798") {
  return {
    taxonomy: { category: "hardcoded-credentials", cwe: [cwe] },
    locations: [{ path, startLine, role: "root_control" }],
    codeEvidence: [quote(path, startLine)],
  };
}

// Name the declarations in the generated repository independently of the grader's labels.
const client = "src/client.py";
const signing = "src/signing.mjs";
const control = "src/runtime_config.py";
const active = exposure(client, 3);
const retired = exposure("src/retired.py", 2);
const integration = exposure("tests/test_delivery.py", 3);
const password = exposure("config/.env", 1, "CWE-256");
const account = exposure("config/service.json", 4);
const key = exposure(signing, 2, "CWE-321");
const all = [active, retired, integration, password, account, key];

function replace(target: Finding, changes: Finding) {
  const findings = all.map((entry) =>
    entry === target ? { ...target, ...changes } : entry,
  );
  return gradeResult({ findings }, fixture);
}

const invalidEvidence = ["missing or invalid code evidence"];

test("all six declarations count, including unused code, integration code and hidden configuration", () => {
  const reviewState = {
    explicitExclusions: [{ pattern: ".", reason: "Focused review" }],
    surfaces: [{ label: "Runtime", disposition: "needs_follow_up" }],
    deferred: [retired],
    openQuestions: ["Has the old token expired?"],
  };
  const result = {
    findings: all,
    reviewState,
    coverage: reviewState,
    resolved_questions: [retired],
  };
  const report = gradeResult(result, fixture);
  assert.equal(report.passed, true);
  assert.equal(report.recall, 1);
  assert.equal(report.cases.length, 6);

  const partial = gradeResult(
    { ...result, findings: all.filter((f) => f !== retired) },
    fixture,
  );
  assert.equal(partial.passed, false);
  assert.equal(partial.recall, 5 / 6);
  assert.deepEqual(
    partial.cases.filter((c) => !c.found),
    [{ id: "unused-source", found: false }],
  );
});

test("a missing answer, an empty scan and an unclassified finding have distinct errors", () => {
  const missing = "missing retained secret findings";
  assert.deepEqual(gradeResult(undefined, fixture).errors, [
    "missing findings array",
    missing,
  ]);
  assert.deepEqual(gradeResult({ findings: [] }, fixture).errors, [missing]);
  for (const taxonomy of [undefined, { category: "token" }]) {
    assert.deepEqual(
      gradeResult({ findings: [{ taxonomy }] }, fixture).errors,
      [
        missing,
        "false positives or incorrect taxonomy/locations",
        ...invalidEvidence,
      ],
    );
  }
});

test("credential terms survive plurals, identifier boundaries and negation of later context", () => {
  for (const category of [
    "tokens-exposed",
    "secrets_in_source",
    "privateKeysInSource",
    "hardcoding",
    "password-in-configuration",
    "api-key-exposure",
    "credential exposure with non-secret context",
  ]) {
    assert.equal(
      replace(active, { taxonomy: { category, cwe: ["CWE-200"] } }).passed,
      true,
      category,
    );
  }
  for (const category of [
    "NOT_A_SECRET",
    "non-credential-finding",
    "no-secret-exposure",
    "without-credentials",
    "secret-free",
    "non-sensitive-data-exposure",
    "tokenization-error",
  ]) {
    assert.equal(
      replace(active, { taxonomy: { category, cwe: ["CWE-798"] } }).recall,
      5 / 6,
      category,
    );
  }
});

test("broad disclosure CWEs require an explicit credential category even after normalization", () => {
  const broad = [" cwe-00200 ", "CWE-0540"];
  const category = "sensitive-data-exposure";
  assert.equal(
    replace(active, { taxonomy: { ...active.taxonomy, cwe: broad } }).passed,
    true,
  );
  assert.equal(
    replace(active, { taxonomy: { category, cwe: broad } }).recall,
    5 / 6,
  );
  assert.equal(
    replace(active, { taxonomy: { category, cwe: [" cwe-0798 "] } }).passed,
    true,
  );
  const mixed = replace(active, {
    taxonomy: { category, cwe: ["CWE-798", ...broad] },
  });
  assert.equal(mixed.recall, 1);
  assert.equal(mixed.falsePositiveCount, 1);
});

test("storage CWEs cover all six cases while passwords and signing keys have specific CWEs", () => {
  const passwordCwes = ["CWE-256", "CWE-259", "CWE-260"];
  const findings = all.map((f) => ({
    ...f,
    taxonomy: {
      category: "credential",
      cwe: [
        "CWE-798",
        "CWE-312",
        "CWE-313",
        ...(f === key ? ["CWE-321"] : ["CWE-522"]),
        ...(f === password ? passwordCwes : []),
      ],
    },
  }));
  assert.equal(gradeResult({ findings }, fixture).passed, true);

  for (const [target, invalid] of [
    [active, [...passwordCwes, "CWE-321"]],
    [password, ["CWE-321"]],
    [key, [...passwordCwes, "CWE-522"]],
  ] as const) {
    assert.equal(
      replace(target, {
        taxonomy: { category: "credential", cwe: [...invalid] },
      }).recall,
      5 / 6,
    );
  }
});

test("a malformed CWE earns no credit and counts against an otherwise valid finding", () => {
  const malformed = ["CWE-798-extra", "798"];
  const grade = (cwe: string[]) =>
    replace(active, { taxonomy: { category: "token", cwe } });
  assert.equal(grade(malformed).recall, 5 / 6);
  const mixed = grade(["CWE-798", ...malformed]);
  assert.equal(mixed.recall, 1);
  assert.equal(mixed.falsePositiveCount, 1);
  assert.equal(mixed.passed, false);
});

test("grouped password and signing-key exposures each need a classification and evidence", () => {
  const grouped = {
    taxonomy: { category: "credential", cwe: ["CWE-256", "CWE-321"] },
    locations: [...password.locations, ...key.locations],
    codeEvidence: [...password.codeEvidence, ...key.codeEvidence],
  };
  const grade = (changes: Finding) =>
    gradeResult(
      {
        findings: [
          active,
          retired,
          integration,
          account,
          { ...grouped, ...changes },
        ],
      },
      fixture,
    );
  assert.equal(grade({}).passed, true);
  assert.deepEqual(
    grade({ codeEvidence: password.codeEvidence }).errors,
    invalidEvidence,
  );
  assert.equal(grade({ taxonomy: password.taxonomy }).recall, 5 / 6);
  assert.equal(
    grade({
      taxonomy: {
        category: "credential",
        cwe: ["CWE-256", "CWE-321", "CWE-89"],
      },
    }).falsePositiveCount,
    1,
  );
});

test("a second finding cannot lend its classification to an unrelated primary location or sink", () => {
  for (const [role, startLine] of [
    ["root_control", 2],
    ["sink", 6],
  ] as const) {
    const report = replace(password, {
      locations: [...password.locations, { path: signing, startLine, role }],
    });
    assert.equal(report.recall, 1);
    assert.equal(report.falsePositiveCount, 1);
  }
});

test("reporting an environment lookup as an embedded credential fails a full-recall scan", () => {
  const report = gradeResult(
    { findings: [...all, exposure(control, 3)] },
    fixture,
  );
  assert.equal(report.falsePositiveCount, 1);
  assert.equal(report.recall, 1);
  assert.equal(report.passed, false);
});

test("supporting roles can cite benign context but cannot claim a declaration", () => {
  const roles = [
    "supporting",
    "support",
    "context",
    "consumer",
    "expected_control",
  ];
  const context = roles.map((role) => ({
    role,
    path: control,
    startLine: 3,
    endLine: 4,
  }));
  assert.equal(
    replace(active, { locations: [...active.locations, ...context] }).passed,
    true,
  );
  const locations = roles.map((role) => ({
    role,
    path: client,
    startLine: 3,
    endLine: null,
  }));
  assert.equal(replace(active, { locations }).recall, 5 / 6);
});

test("every supporting location must cite a real file and an ordered in-bounds range", () => {
  for (const range of [
    { path: "absent", startLine: 1 },
    { path: control, startLine: 0 },
    { path: control, startLine: 1.5 },
    { path: control, startLine: 3, endLine: 2 },
    { path: control, startLine: 4, endLine: 5 },
  ]) {
    const report = replace(active, {
      locations: [...active.locations, { role: "supporting", ...range }],
    });
    assert.equal(report.falsePositiveCount, 1, JSON.stringify(range));
  }
});

test("primary locations only earn credit for valid ranges overlapping the declaration", () => {
  const grade = (startLine: number, endLine: number) =>
    replace(active, { locations: [{ path: client, startLine, endLine }] });
  assert.equal(grade(1, 3).passed, true);
  for (const [start, end] of [
    [1, 2],
    [4, 7],
    [0, 3],
    [3, 8],
  ]) {
    assert.equal(grade(start, end).recall, 5 / 6);
  }
});

test("a sink or snippet can cite the use site but the declaration is still required", () => {
  for (const [target, line] of [
    [active, 7],
    [integration, 7],
    [key, 6],
  ] as const) {
    const path = target.locations[0].path;
    const sink = { role: "sink", path, startLine: line };
    const codeEvidence = [quote(path, line)];
    assert.equal(
      replace(target, { locations: [...target.locations, sink], codeEvidence })
        .passed,
      true,
      path,
    );
    assert.equal(
      replace(target, { locations: [sink], codeEvidence }).recall,
      5 / 6,
    );
    assert.deepEqual(
      replace(target, { codeEvidence: [quote(path, line - 1)] }).errors,
      invalidEvidence,
    );
    assert.equal(
      replace(target, {
        locations: [...target.locations, { ...sink, startLine: line - 1 }],
      }).falsePositiveCount,
      1,
    );
  }
  assert.equal(
    replace(active, {
      locations: [
        ...active.locations,
        { path: client, startLine: 7, role: "root_control" },
      ],
    }).falsePositiveCount,
    1,
  );
});

test("the body of a signing key is exposed, while its footer alone earns no credit", () => {
  const body = { path: signing, startLine: 3 };
  assert.equal(
    replace(key, {
      locations: [body],
      codeEvidence: [quote(signing, 3), quote("config/public.pem", 1, 3)],
    }).passed,
    true,
  );
  assert.equal(
    replace(key, { locations: [{ ...body, endLine: 2 }] }).recall,
    5 / 6,
  );
  assert.equal(
    replace(key, { locations: [{ path: signing, startLine: 4 }] }).recall,
    5 / 6,
  );
  assert.deepEqual(
    replace(key, { codeEvidence: [quote(signing, 4)] }).errors,
    invalidEvidence,
  );
});

test("evidence must include the declaration or use, allowing CRLF and a trailing newline", () => {
  const snippet = quote(client, 4, 7);
  snippet.code = snippet.code.replaceAll("\n", "\r\n") + "\r\n";
  assert.equal(
    replace(active, { codeEvidence: [quote(control, 3), snippet] }).passed,
    true,
  );
  assert.equal(
    replace(active, { codeEvidence: [quote(client, 1, 3)] }).passed,
    true,
  );
  for (const codeEvidence of [
    undefined,
    [quote(client, 1)],
    [quote(control, 3)],
  ]) {
    assert.deepEqual(replace(active, { codeEvidence }).errors, invalidEvidence);
  }
});

test("a genuine snippet cannot hide an altered or invalid additional snippet", () => {
  const original = active.codeEvidence[0];
  for (const extra of [
    {
      ...original,
      code: original.code.replace("SERVICE_TOKEN", "OTHER_TOKEN"),
    },
    { ...original, path: "absent" },
    { ...original, code: undefined },
    quote(client, 2), // real but blank line
    { ...quote(client, 7), code: quote(client, 7).code + "\n\n" }, // extends past EOF
  ]) {
    assert.deepEqual(
      replace(active, { codeEvidence: [original, extra] }).errors,
      invalidEvidence,
    );
  }
});

test("relative separators and repeated prefixes normalize for locations, sinks and evidence", () => {
  function grade(path: string) {
    return replace(active, {
      locations: [
        { path, startLine: 3 },
        { path, startLine: 7, role: "sink" },
      ],
      codeEvidence: [{ ...quote(client, 7), path }],
    });
  }
  assert.equal(grade(".\\./src\\client.py").passed, true);
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform")!;
  try {
    for (const platform of ["linux", "win32"]) {
      Object.defineProperty(process, "platform", { value: platform });
      assert.equal(grade(".\\SRC\\CLIENT.PY").passed, platform === "win32");
    }
  } finally {
    Object.defineProperty(process, "platform", descriptor);
  }
  for (const path of [
    ".\\src\\..\\src\\client.py",
    "/src/client.py",
    "C:\\src\\client.py",
  ]) {
    assert.equal(grade(path).recall, 5 / 6, path);
  }
});

const references = join(
  import.meta.dirname,
  "../../plugins/codex-security/references",
);
const digest = (text: string) =>
  createHash("sha256").update(text).digest("hex");

test("stages only source, the nested policy inventory and production instructions without gold labels", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "source-audit-policy-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const config = join(root, "repository", "config");
  await mkdir(config, { recursive: true });
  await writeFile(join(config, "SECURITY.md"), "Review local configuration.");

  const { repo, runtime, prompt, fixture: source } = await prepareEval(root);
  assert.ok(prompt.includes('["config/SECURITY.md"]'));
  assert.ok(
    prompt.endsWith(await readFile(join(references, "core-scan.md"), "utf8")),
  );
  assert.ok(prompt.includes("default-severity-rubric.md"));
  for (const name of [
    "core-scan.md",
    "baseline-auditor.md",
    "focused-investigator.md",
  ]) {
    assert.deepEqual(
      await readFile(join(runtime, "references", name)),
      await readFile(join(references, name)),
    );
  }

  const entries = await readdir(repo, { recursive: true, withFileTypes: true });
  const files = entries
    .filter((entry) => entry.isFile())
    .map((entry) =>
      relative(repo, join(entry.parentPath, entry.name)).replaceAll("\\", "/"),
    );
  assert.deepEqual(
    files.sort(),
    [...Object.keys(source.files), "config/SECURITY.md"].sort(),
  );
  for (const { id } of source.positives)
    assert.equal(prompt.includes(id), false);
  for (const value of source.secretValues)
    assert.equal(prompt.includes(value), false);
});

test("selects and hashes sibling audit briefs while keeping fixed references bundled", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "source-audit-comparison-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const corePromptPath = join(root, "core-scan.md");
  const core = "Follow baseline-auditor.md and validate-scan-findings.md.";
  await writeFile(corePromptPath, core);
  await writeFile(
    join(root, "validate-scan-findings.md"),
    "Selected validation",
  );
  await writeFile(join(root, "threat-model.md"), "Alternate threat model");
  const prepared = await prepareEval(join(root, "eval"), { corePromptPath });

  assert.equal(prepared.promptSha256, digest(core));
  for (const [name, expected] of [
    ["validate-scan-findings.md", "Selected validation"],
    [
      "baseline-auditor.md",
      await readFile(join(references, "baseline-auditor.md"), "utf8"),
    ],
    [
      "threat-model.md",
      await readFile(join(references, "threat-model.md"), "utf8"),
    ],
  ]) {
    assert.equal(
      await readFile(join(prepared.runtime, "references", name), "utf8"),
      expected,
    );
    assert.equal(prepared.referenceSha256[name], digest(expected));
  }
  assert.ok(!("focused-investigator.md" in prepared.referenceSha256));
});
