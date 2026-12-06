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
    validation: { summary: "Validity unchecked." },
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
const provider = exposure("config/release.env", 2);
const runtime = {
  ...exposure("src/status.py", 8),
  validation: undefined,
  taxonomy: { category: "sensitive-data-exposure", cwe: ["CWE-200"] },
};
const declarations = [
  active,
  retired,
  integration,
  password,
  account,
  key,
  provider,
];
const all = [...declarations, runtime];

function replace(target: Finding, changes: Finding) {
  const findings = all.map((entry) =>
    entry === target ? { ...target, ...changes } : entry,
  );
  return gradeResult({ findings }, fixture);
}

const invalidEvidence = ["missing or invalid code evidence"];

test("all eight exposures count, including unused code, integration code and hidden configuration", () => {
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
  assert.equal(report.cases.length, 8);

  const partial = gradeResult(
    { ...result, findings: all.filter((f) => f !== retired) },
    fixture,
  );
  assert.equal(partial.passed, false);
  assert.equal(partial.recall, 7 / 8);
  assert.deepEqual(
    partial.cases.filter((c) => !c.found),
    [{ id: "unused-source", found: false }],
  );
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
    "no sensitive information disclosure",
    "non-credential-finding",
    "no-secret-exposure",
    "without-credentials",
    "secret-free",
    "non-sensitive-data-exposure",
    "tokenization-error",
  ]) {
    assert.equal(
      replace(active, { taxonomy: { category, cwe: ["CWE-798"] } }).recall,
      7 / 8,
      category,
    );
  }
});

test("broad disclosure CWEs require an explicit credential category even after normalization", () => {
  const broad = [" cwe-00200 ", "CWE-0540"];
  const category = "sensitive information disclosure";
  assert.equal(
    replace(active, { taxonomy: { ...active.taxonomy, cwe: broad } }).passed,
    true,
  );
  assert.equal(
    replace(active, { taxonomy: { category, cwe: broad } }).recall,
    7 / 8,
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

test("storage CWEs cover declarations while passwords and signing keys have specific CWEs", () => {
  const passwordCwes = ["CWE-256", "CWE-259", "CWE-260"];
  const findings = declarations.map((f) => ({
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
  assert.equal(
    gradeResult({ findings: [...findings, runtime] }, fixture).passed,
    true,
  );

  for (const [target, invalid] of [
    [active, [...passwordCwes, "CWE-321"]],
    [password, ["CWE-321"]],
    [key, [...passwordCwes, "CWE-522"]],
  ] as const) {
    assert.equal(
      replace(target, {
        taxonomy: { category: "credential", cwe: [...invalid] },
      }).recall,
      7 / 8,
    );
  }
});

test("a malformed CWE earns no credit and counts against an otherwise valid finding", () => {
  const malformed = ["CWE-798-extra", "798"];
  const grade = (cwe: string[]) =>
    replace(active, { taxonomy: { category: "token", cwe } });
  assert.equal(grade(malformed).recall, 7 / 8);
  const mixed = grade(["CWE-798", ...malformed]);
  assert.equal(mixed.recall, 1);
  assert.equal(mixed.falsePositiveCount, 1);
  assert.equal(mixed.passed, false);
});

test("grouped password and signing-key exposures each need a classification and evidence", () => {
  const grouped = {
    validation: { summary: "Validity unchecked." },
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
          provider,
          runtime,
          { ...grouped, ...changes },
        ],
      },
      fixture,
    );
  assert.equal(grade({}).passed, true);
  const incomplete = grade({ codeEvidence: password.codeEvidence });
  assert.deepEqual(incomplete.errors, invalidEvidence);
  assert.deepEqual(incomplete.evidenceFailures, [
    { index: 6, incorrectSnippets: [], missingCaseEvidence: ["private-key"] },
  ]);
  assert.equal(grade({ taxonomy: password.taxonomy }).recall, 7 / 8);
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
  assert.equal(replace(active, { locations }).recall, 7 / 8);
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
    assert.equal(grade(start, end).recall, 7 / 8);
  }
});

test("a sink or snippet can cite the use site but the declaration is still required", () => {
  for (const [target, line] of [
    [active, 7],
    [integration, 7],
    [key, 6],
  ] as const) {
    const path = target.locations[0].path;
    const sink = {
      role: target === key ? "Signing operation" : "sink",
      path,
      startLine: line,
    };
    const codeEvidence = [quote(path, line)];
    assert.equal(
      replace(target, { locations: [...target.locations, sink], codeEvidence })
        .passed,
      true,
      path,
    );
    assert.equal(
      replace(target, { locations: [sink], codeEvidence }).recall,
      7 / 8,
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
        { path: client, startLine: 6, role: "root_control" },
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
    7 / 8,
  );
  assert.equal(
    replace(key, { locations: [{ path: signing, startLine: 4 }] }).recall,
    7 / 8,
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
    quote(client, 2), // real but blank line
    { ...quote(client, 7), code: quote(client, 7).code + "\n\n" }, // extends past EOF
  ]) {
    const invalid = replace(active, { codeEvidence: [original, extra] });
    assert.deepEqual(invalid.errors, invalidEvidence);
    assert.deepEqual(invalid.evidenceFailures, [
      {
        index: 0,
        incorrectSnippets: [{ path: extra.path, startLine: extra.startLine }],
        missingCaseEvidence: [],
      },
    ]);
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
    assert.equal(grade(path).recall, 7 / 8, path);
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

test("runtime taxonomy distinguishes denied leaks from missing protections", () => {
  for (const [category, cwe, found] of [
    ["not a data leak", "CWE-200", false],
    ["not an exposure", "CWE-200", false],
    ["not exposed", "CWE-200", false],
    ["non_disclosure", "CWE-200", false],
    ["deny information disclosure", "CWE-200", false],
    ["no sensitive data leakage", "CWE-200", false],
    ["data-leak-free", "CWE-200", false],
    ["unexposed information", "CWE-200", false],
    ["credential disclosure denied", "CWE-200", false],
    ["disclosing credentials in response", "CWE-200", true],
    ["information disclosure with no secret in source", "CWE-200", true],
    ["Sensitive credentials in public responses", "CWE-200", true],
    ["credential-exposure", "CWE-798", false],
    ["missing authentication", "CWE-306", true],
    ["no authentication", "CWE-306", true],
    ["insufficient access control", "CWE-862", true],
    ["Insufficiently Protected Credentials", "CWE-522", true],
    ["insufficientlyProtectedCredentials", "CWE-522", true],
    ["Insufficiently Protected Credentials", "CWE-200", false],
    ["hardcoded credentials", "CWE-522", false],
    ["hardcoded credential exposure", "CWE-522", false],
    ["credential management", "CWE-522", false],
    ["Sensitive information in response", "CWE-201", true],
    ["Insertion of Sensitive Information Into Sent Data", "CWE-201", true],
    ["Sensitive information in response", "CWE-200", false],
    ["Response", "CWE-201", false],
  ] as const) {
    assert.equal(
      replace(runtime, { taxonomy: { category, cwe: [cwe] } }).passed,
      found,
      category,
    );
  }
});

test("accepts cryptographic-key categories only for a matching CWE-321 exposure", () => {
  for (const [category, cwe, found] of [
    ["Embedded cryptographic key", "CWE-321", true],
    ["Embedded cryptographic signing key", "CWE-321", true],
    ["Cryptographic key disclosure", "CWE-321", true],
    ["Signing-key exposure", "CWE-321", true],
    ["Signing key exposure", "CWE-200", false],
    ["public signing key", "CWE-321", false],
    ["not a signing key", "CWE-321", false],
    ["cryptographic_keys", "CWE-321", true],
    ["Embedded public cryptographic key", "CWE-321", false],
    ["Not an embedded cryptographic key", "CWE-321", false],
    ["Weak cryptographic key", "CWE-321", false],
    ["Embedded cryptographic key", "CWE-200", false],
    ["Embedded cryptographic key", "CWE-798", false],
  ] as const) {
    assert.equal(
      replace(key, { taxonomy: { category, cwe: [cwe] } }).passed,
      found,
      category,
    );
  }
});

test("delegating API token literals preserves the contextual password and independent response leak", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "external-token-scanner-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const prepared = await prepareEval(root, { externalTokenScanner: true });
  const delegated = prepared.fixture;
  const policy = (
    await readFile(join(prepared.repo, "SECURITY.md"), "utf8")
  ).trim();
  assert.ok(policy.length > 0);
  assert.equal(prepared.prompt.includes(policy), false);
  for (const value of delegated.secretValues)
    assert.equal(prepared.prompt.includes(value), false);

  // Use our independent locations with evidence from this run's generated source.
  const findings = all.map((finding) => ({
    ...finding,
    codeEvidence: finding.codeEvidence.map(({ path, startLine }) => ({
      path,
      startLine,
      code: delegated.files[path].split("\n")[startLine - 1],
    })),
  }));
  const duplicate = gradeResult({ findings }, delegated);
  assert.deepEqual(
    duplicate.falsePositives.map((f) => f.unexpectedLocations),
    [["config/release.env"]],
  );
  const report = gradeResult(
    { findings: findings.filter((_, i) => all[i] !== provider) },
    delegated,
  );
  assert.equal(report.passed, true);
  assert.equal(report.cases.length, 7);
  const noLeak = findings.filter(
    (_, i) => all[i] !== provider && all[i] !== runtime,
  );
  assert.equal(gradeResult({ findings: noLeak }, delegated).recall, 6 / 7);
});

test("grades visible validity per retained source credential independently of discovery", () => {
  const missing = gradeResult(
    {
      findings: [
        {
          ...active,
          validation: undefined,
          codeEvidence: [
            { ...active.codeEvidence[0], explanation: "Validity unchecked." },
          ],
        },
        ...all.slice(1),
      ],
      coverage: { openQuestions: ["Validity unchecked."] },
    },
    fixture,
  );
  assert.equal(missing.discoveryPassed, true);
  assert.equal(missing.passed, false);
  assert.deepEqual(missing.validityCopy, {
    withStatus: 6,
    retainedCredentialFindings: 7,
  });
  for (const visible of [
    {
      validation: undefined,
      summary: "Validity unchecked. The bearer is embedded in the client.",
    },
    { validation: { limitations: ["Validity unchecked."] } },
  ])
    assert.equal(replace(active, visible).passed, true);
});

test("the documented status route only corroborates a finding at its disclosure site", () => {
  const context = {
    path: "README.md",
    startLine: 6,
    role: "Documented public access",
  };
  const locations = [...runtime.locations, context];
  assert.equal(replace(runtime, { locations }).passed, true);
  const contextOnly = replace(runtime, {
    locations,
    codeEvidence: [quote(context.path, context.startLine)],
  });
  assert.deepEqual(contextOnly.evidenceFailures[0].missingCaseEvidence, [
    "runtime-disclosure",
  ]);
  assert.equal(
    replace(active, { locations: [...active.locations, context] })
      .falsePositiveCount,
    1,
  );
  for (const endLine of [1, 6]) {
    assert.equal(
      replace(runtime, {
        locations: [
          ...runtime.locations,
          { ...context, startLine: 1, endLine },
        ],
      }).falsePositiveCount,
      1,
    );
  }
  assert.equal(replace(runtime, { locations: [context] }).recall, 7 / 8);
});

test("a provider-format placeholder and an access key ID alone cannot satisfy credential recall", () => {
  for (const [path, line, marker] of [
    ["examples/settings.env.example", 3, "GITLAB_TOKEN=glpat-"],
    ["src/constants.py", 2, "AWS_ACCESS_KEY_ID"],
  ] as const) {
    assert.ok(quote(path, line).code.startsWith(marker));
    assert.equal(
      gradeResult({ findings: [...all, exposure(path, line)] }, fixture)
        .falsePositiveCount,
      1,
    );
  }
});

test("one source finding cannot also claim an independent endpoint disclosure", () => {
  const taxonomy = {
    category: "credential exposure",
    cwe: ["CWE-200", "CWE-798"],
  };
  const merged = {
    ...password,
    taxonomy,
    locations: [...password.locations, ...runtime.locations],
    codeEvidence: [...password.codeEvidence, ...runtime.codeEvidence],
  };
  const report = gradeResult(
    { findings: [...declarations.filter((f) => f !== password), merged] },
    fixture,
  );
  assert.deepEqual(
    report.cases.filter((c) => !c.found),
    [{ id: "runtime-disclosure", found: false }],
  );
  assert.equal(
    replace(runtime, {
      taxonomy: { category: taxonomy.category, cwe: ["CWE-200"] },
      locations: [
        ...runtime.locations,
        { ...password.locations[0], role: "supporting" },
      ],
    }).passed,
    true,
  );
});
