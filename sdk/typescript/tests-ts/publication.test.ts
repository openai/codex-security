import { chmod, readFile, realpath, symlink } from "node:fs/promises";
import { dirname, join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { prepareScanPublication } from "../src/publication.js";
import type {
  CoverageDocument,
  Finding,
  FindingsDocument,
  ScanManifest,
} from "../src/models.js";
import { copyCompletedScanFixture } from "./plugin-root.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import { readJson, writeJson } from "./support/json.js";
import { reseal, writePublicationFindings } from "./support/sealed-scan.js";

const temporaryDirectory = useTestDirectory(
  afterEach,
  "codex-security-publication-",
  false,
);

const scanId = "scan_example_001";
const uploadedAt = "2026-06-01T10:30:00Z";
const revision = "0123456789abcdef0123456789abcdef01234567";
const github = "https://github.com/example/repo";
const blob = github + "/blob/" + revision + "/";

async function example() {
  const root = await temporaryDirectory();
  const directory = join(root, "scan");
  await copyCompletedScanFixture(directory);
  if (process.platform !== "win32") await chmod(directory, 0o700);
  const options = {
    destination: "linear",
    teamId: "team_example",
    projectId: "project_example",
    uploadedAt,
    environment: { CODEX_SECURITY_STATE_DIR: join(root, "state") },
  } as const;
  return {
    directory,
    options,
    prepare: () => prepareScanPublication(directory, options),
  };
}

async function prepareVariants(variants: Partial<Finding>[], remote = github) {
  const { directory, prepare } = await example();
  await writePublicationFindings(directory, scanId, variants.length);
  const manifest = await readJson<ScanManifest>(
    join(directory, "scan-manifest.json"),
  );
  Object.assign(manifest.scan.target, {
    kind: "git_revision",
    revision,
    remote,
  });
  delete manifest.scan.target.snapshotDigest;
  const path = join(directory, "findings.json");
  const document = await readJson<FindingsDocument>(path);
  for (const [index, variant] of variants.entries())
    Object.assign(document.findings[index]!, variant);
  await writeJson(path, document);
  await reseal(directory, manifest);
  const saved = await readFile(path, "utf8");
  const { issues } = await prepare();
  expect(await readFile(path, "utf8")).toBe(saved);
  return issues;
}

async function describeFinding(fields: Partial<Finding>, remote?: string) {
  const [issue] = await prepareVariants([fields], remote);
  return issue!.description;
}

function canonical(code: string, path = "src/canonical.py") {
  return {
    id: code.replace("()", ""),
    label: "Annotated snippet",
    path,
    startLine: 12,
    code,
    explanation: "The archive entry reaches the sink.",
  };
}

test("preparation propagates the original cancellation reason", async () => {
  const { directory, options } = await example();
  const reason = new Error("Publication preparation canceled.");
  await expect(
    prepareScanPublication(directory, {
      ...options,
      signal: AbortSignal.abort(reason),
    }),
  ).rejects.toBe(reason);
});

test("prepares a traceable Linear issue only from the selected sealed scan", async () => {
  const { directory, options } = await example();
  const prepare = (expectedScanId: string) =>
    prepareScanPublication(directory, { ...options, expectedScanId });
  await expect(prepare("another-scan")).rejects.toThrow(
    /do not match selected scan/,
  );
  const publication = await prepare(scanId);
  expect(publication).toMatchObject({
    scanId,
    destination: {
      type: "linear",
      teamId: options.teamId,
      projectId: options.projectId,
    },
    issues: [
      {
        findingId: "csf_852f90d6e1177502ff113d4a",
        occurrenceId: "occ_e79cb19591e696572a1c22be",
        title:
          "[Codex Security][HIGH] Unsafe archive extraction can escape the output directory",
        priority: 2,
      },
    ],
  });
  const { description, findingId, occurrenceId } = publication.issues[0]!;
  for (const field of [
    scanId,
    findingId,
    occurrenceId,
    github,
    "Base revision:** deadbeef",
    "codex-security-snapshot/v1:sha256:",
    "Scanned scope:** .",
    "Scan mode:** standard",
    "CWE-22",
    "src/extract.py:41-44",
    uploadedAt,
  ])
    expect(description).toContain(field);
  expect(description).not.toContain("/blob/");
  const path = join(directory, "findings.json");
  const findings = await readJson<FindingsDocument>(path);
  findings.findings[0]!.summary = "Modified after the scan was sealed.";
  await writeJson(path, findings);
  await expect(prepare(scanId)).rejects.toThrow(/sealed artifact changed/i);
});

test("a Linear issue explains a chain that corroborates the published finding", async () => {
  const lead = { report: "alerts.sarif", run: 0, result: 0 };
  const chain = {
    ...lead,
    cveIds: ["CVE-2099-1000", "CVE-2099-2000"],
    chain: [{ ...lead, result: 1 }],
    chainDescription: "The leaked key signs the archive manifest.",
  };
  const description = await describeFinding({
    provenance: { source: "local_plugin", corroboratingLeads: [chain] },
  });
  expect(description).toContain("CVE-2099-1000 → CVE-2099-2000");
  expect(description).toContain("The leaked key signs the archive manifest.");
});

test.each(["CVE-2099-2000", "unsafe-extract"])(
  "Linear preserves the application step leading to %s in an older scan",
  async (ruleId) => {
    const lead = { report: "audit.sarif", run: 0, result: 0 };
    const description = await describeFinding({
      provenance: {
        source: "local_plugin",
        lead: {
          ...lead,
          ruleId: "upload[0]",
          chain: [{ ...lead, result: 1, ruleId }],
          summary: "The importer reads the overwritten file.",
        },
      },
    });
    expect(description).toContain("upload\\[0\\] → " + ruleId);
    expect(description).toContain("The importer reads the overwritten file.");
  },
);

test("puts actionable evidence ahead of scan metadata and shows each limitation once", async () => {
  const unrun = "No runtime reproduction was run.";
  const description = await describeFinding({
    summary: "Archive entry escapes output",
    remediation: "Normalize destinations",
    attackPath: {
      summary: "Import ../escape.txt",
      limitations: [unrun, "Needs write access"],
    },
    validation: {
      summary: "Name reaches write",
      method: "Source review",
      limitations: [unrun, "Test host unavailable"],
      counterEvidence: ["User must choose the archive"],
    },
  });
  const metadata = description.indexOf(scanId);
  expect(metadata).toBeGreaterThan(0);
  for (const text of [
    "Archive entry escapes output",
    "Normalize destinations",
    "Import ../escape.txt",
    "Needs write access",
    "Name reaches write",
    "Source review",
    "Test host unavailable",
    "User must choose the archive",
    unrun,
  ])
    expect(description.slice(0, metadata)).toContain(text);
  expect(description.split(unrun)).toHaveLength(2);
});

test("canonicalizes the scan directory beneath an aliased parent", async () => {
  const { directory, options } = await example();
  const alias = join(await temporaryDirectory(), "alias");
  await symlink(
    dirname(directory),
    alias,
    process.platform === "win32" ? "junction" : "dir",
  );
  const publication = await prepareScanPublication(join(alias, "scan"), {
    ...options,
    projectId: undefined,
  });
  expect(publication.scanDirectory).toBe(await realpath(directory));
  expect(publication.destination).not.toHaveProperty("projectId");
});

test.each([
  ["branch_diff", "branch_diff"],
  ["deep_repository", "deep"],
] as const)("renders %s coverage as %s", async (mode, expected) => {
  const { directory, prepare } = await example();
  const path = join(directory, "coverage.json");
  const coverage = await readJson<CoverageDocument>(path);
  await writeJson(path, { ...coverage, mode });
  await reseal(directory);
  expect((await prepare()).issues[0]!.description).toContain(
    "Scan mode:** " + expected,
  );
});

test("maps each sealed severity to the correct Linear title and priority", async () => {
  const levels = [
    "critical",
    "high",
    "medium",
    "low",
    "informational",
  ] as const;
  const issues = await prepareVariants(
    levels.map((level) => ({ severity: { level, rationale: "Example risk" } })),
  );
  expect(issues.map((issue) => issue.priority)).toEqual([
    1,
    2,
    3,
    4,
    undefined,
  ]);
  expect(issues[4]).not.toHaveProperty("priority");
  for (const [index, level] of levels.entries())
    expect(issues[index]!.title).toStartWith(
      "[Codex Security][" + level.toUpperCase() + "]",
    );
});

test("does not invent issues for an empty scan", async () => {
  expect(await prepareVariants([])).toEqual([]);
});

test("combines historical root details while keeping the language paired with its code", async () => {
  const legacy = {
    summary: "Legacy summary",
    code: "old()",
    language: "python",
  };
  const current = { summary: "Current summary", code: "new()" };
  const python = "```python\nold()\n```";
  const cases = [
    [current, undefined, ["Current summary", "```\nnew()\n```"], []],
    [undefined, "Legacy summary", ["Legacy summary"], []],
    [undefined, { code: "old()", language: "python" }, [python], ["undefined"]],
    [
      "Current summary",
      legacy,
      ["Current summary", python],
      ["Legacy summary"],
    ],
    [
      { summary: "Current summary", language: "js" },
      legacy,
      ["Current summary", python],
      ["Legacy summary"],
    ],
    [
      { ...current, language: "js" },
      legacy,
      ["Current summary", "```js\nnew()\n```"],
      ["old()", "Legacy summary"],
    ],
    [current, legacy, ["```\nnew()\n```"], ["old()"]],
    [{ ...current, code: "old()" }, legacy, [python], []],
    [
      { summary: " ", code: "\t", language: "js" },
      legacy,
      ["Legacy summary", python],
      [],
    ],
    [undefined, null, [], ["## Root cause"]],
    [undefined, {}, [], ["## Root cause"]],
  ] as const;
  const issues = await prepareVariants(
    cases.map(([rootCause, root_cause]) => ({ rootCause, root_cause })),
  );
  for (const [index, [, , present, absent]] of cases.entries()) {
    const description = issues[index]!.description;
    for (const text of present) expect(description).toContain(text);
    for (const text of absent) expect(description).not.toContain(text);
  }
});

test("preserves canonical and legacy snippets with malformed metadata and duplicate IDs", async () => {
  const source = {
    ...canonical("first()"),
    role: "root_control",
    language: "python",
  };
  const description = await describeFinding({
    codeEvidence: [
      source,
      { ...source, code: "second()" },
      { ...canonical("blank"), code: " \t " },
    ],
    code_evidence: [
      { id: source.id, code: "shadow()" },
      { id: "fence", code: "````\nold()", language: "text\n## injected" },
      { id: "fence", code: "duplicate()" },
      {
        id: "broken",
        code: "unlabelled()",
        label: 42,
        path: false,
        role: {},
        language: [],
        explanation: true,
      },
      { id: "legacy-blank", code: " \t " },
      { id: "legacy-blank", code: "after_legacy_blank()" },
      { id: "blank", code: "after_canonical_blank()" },
      {
        id: "range",
        code: "range()",
        path: "old.py",
        startLine: 12,
        endLine: 8,
        explanation: "Legacy context",
      },
    ],
  });
  for (const text of [
    source.label,
    source.explanation,
    "Root control:",
    "```python\nfirst()\n```",
    "second()",
    "`````\n````\nold()\n`````",
    "unlabelled()",
    "after_legacy_blank()",
    "after_canonical_blank()",
    "old.py#L12)",
    "Legacy context",
  ])
    expect(description).toContain(text);
  for (const text of [
    "shadow()",
    "duplicate()",
    "injected",
    "undefined",
    "[object Object]",
  ])
    expect(description).not.toContain(text);
  expect(description.split("```\n \t \n```")).toHaveLength(3);
});

test("keeps top-level duplicates and every distinct embedded snippet from historical sections", async () => {
  const top = canonical("top()");
  const embedded = (code: string) => ({ code_evidence: [{ code }] });
  const shared = { id: top.id, code: "embedded()" };
  const description = await describeFinding({
    codeEvidence: [top, top],
    code_evidence: [{ id: "old", code: "legacy_top()" }],
    rootCause: {
      summary: "Root summary",
      codeEvidence: [
        shared,
        { code: "anon_a()" },
        { code: "anon_b()" },
        { code: "anon_a()" },
        null,
        {},
        { code: false },
        { code: " \t " },
      ],
      ...embedded("root_alias()"),
    },
    root_cause: {
      codeEvidence: [shared, { ...shared, code: "legacy_root()" }],
      ...embedded("old_alias()"),
    },
    validation: { codeEvidence: [{ code: "validation()" }] },
    attackPath: {
      ...embedded("attack()"),
      dataFlow: embedded("camel()"),
      dataflow: embedded("lower()"),
      data_flow: embedded("snake()"),
      reachability: embedded("reachability()"),
    },
  });
  expect(description).not.toContain(" \t ");
  const snippets = description
    .split("\n")
    .filter((line) => line.endsWith("()"));
  expect(snippets).toEqual([
    "top()",
    "top()",
    "legacy_top()",
    "embedded()",
    "anon_a()",
    "anon_b()",
    "root_alias()",
    "legacy_root()",
    "old_alias()",
    "validation()",
    "attack()",
    "camel()",
    "lower()",
    "snake()",
    "reachability()",
  ]);
});

test("links nested coordinates at the immutable revision, using plain Markdown source", async () => {
  const nested = (path: string, startLine?: unknown, endLine?: number) => ({
    id: path,
    code: "legacy_snippet()",
    path: "shadow.py",
    startLine: 1,
    location: { path, startLine, endLine },
  });
  const description = await describeFinding({
    codeEvidence: [
      {
        ...canonical("nested()", "shadow.py"),
        location: { path: "docs/guide.md", startLine: 20, endLine: 24 },
      },
      canonical("quoted()", "app/`id`/route.ts"),
    ],
    code_evidence: [
      nested("content/contents.lr", 12, 15),
      nested("docs/reversed.MDX", 48, 47),
      nested("path-only.py", true, 42),
      nested("`route`.ts"),
      nested("../outside.py", 10),
    ],
  });
  for (const suffix of [
    "src/extract.py#L41-L44",
    "docs/guide.md?plain=1#L20-L24",
    "content/contents.lr?plain=1#L12-L15",
    "docs/reversed.MDX?plain=1#L48",
    "app/%60id%60/route.ts#L12",
  ])
    expect(description).toContain(blob + suffix + ")");
  for (const label of [
    "`path-only.py`",
    "`../outside.py:10`",
    "`` `route`.ts ``",
  ]) {
    expect(description).toContain(label);
    expect(description).not.toContain("[" + label + "](");
  }
  expect(description).toContain("[``app/`id`/route.ts:12``]");
  expect(description).not.toContain("shadow.py");
  expect(description).toContain("Revision:** " + revision);
  expect(description).not.toContain("Snapshot digest");
});

test("treats string locations as literal labels in both catalogs", async () => {
  const description = await describeFinding({
    codeEvidence: [
      {
        ...canonical("source()", "shadow.py"),
        location: " src/a.py:12 \n  context ",
      },
    ],
    code_evidence: [
      {
        id: "a",
        code: "one()",
        path: "shadow.py",
        startLine: 1,
        location: "  `src/b.py:12` \n ",
      },
      { id: "b", code: "two()", location: "src/with``ticks.py:12" },
    ],
  });
  expect(description).not.toContain("shadow.py");
  for (const label of [
    "`src/a.py:12 context`",
    "`` `src/b.py:12` ``",
    "```src/with``ticks.py:12```",
  ]) {
    expect(description).toContain(label);
    expect(description).not.toContain("[" + label + "](");
  }
});

test("keeps SSH remotes as text", async () => {
  const remote = "ssh://github.com/example/repo";
  const description = await describeFinding({}, remote);
  expect(description).toContain(remote);
  expect(description).toContain("src/extract.py:41-44");
  expect(description).not.toContain("/blob/");
});

test("rejects traversal in a canonical path", async () => {
  await expect(
    describeFinding({
      codeEvidence: [canonical("unsafe()", "src/../outside.py")],
    }),
  ).rejects.toThrow(/safe repository-relative POSIX path/);
});

test("preserves unsafe-to-link snippets from both catalogs as text", async () => {
  const paths = [
    "src/./outside.py",
    "src//outside.py",
    "src/%2e%2e/outside.py",
    "src/%2foutside.py",
    "src/%5coutside.py",
  ];
  const description = await describeFinding({
    codeEvidence: paths.map((path, index) =>
      canonical("current_" + index + "()", path),
    ),
    code_evidence: paths.map((path, index) => ({
      id: "legacy-" + index,
      path,
      startLine: 12,
      code: "old_" + index + "()",
    })),
  });
  expect(description).toContain(blob + "src/extract.py#L41-L44");
  for (const [index, path] of paths.entries()) {
    expect(description).toContain("`" + path + ":12`");
    expect(description).not.toContain("[`" + path + ":12`](");
    expect(description).toContain("current_" + index + "()");
    expect(description).toContain("old_" + index + "()");
  }
});

test("Linear renders scan paths literally in Markdown", async () => {
  const { directory, prepare } = await example();
  const scope = {
    includePaths: ["src", "pkg/__init__.py", "@scope/pkg/__tests__"],
    excludePaths: [
      "src/__tests__",
      "pkg/_private_/index",
      "app/[id]",
      "src/@scope/__init__.py",
    ],
  };
  await writePublicationFindings(directory, scanId, 1, scope);
  const { issues } = await prepare();
  const html = Bun.markdown.html(issues[0]!.description);
  expect(html).toContain(scope.includePaths.join(", "));
  expect(html).toContain(scope.excludePaths.join(", "));
});

test("Linear keeps identifiers readable in rendered Markdown", async () => {
  const description = await describeFinding({
    summary:
      "Check __proto__ in pkg/__init__.py and merge_deep.\n\nUse `code\n2. __all__`.",
    rootCause: { summary: "Uses __dict__", code: "print(__name__)" },
    remediation:
      "1. Run `__main__`.\n2. Check __slots__, obj._value_ and _italics_.",
    validation: { method: "Inspect __all__" },
    codeEvidence: [{ ...canonical("x()"), label: "__init__" }],
  });
  const html = Bun.markdown.html(description);
  for (const text of [
    "Check __proto__ in pkg/__init__.py and merge_deep.",
    "<code>code 2. __all__</code>",
    "Uses __dict__",
    "print(__name__)",
    "<li>Run <code>__main__</code>.",
    "Check __slots__, obj._value_ and <em>italics</em>.",
    "Inspect __all__",
    "<h3>__init__</h3>",
  ])
    expect(html).toContain(text);
});

test("Linear resolves Markdown references defined in another finding field", async () => {
  const description = await describeFinding({
    summary: "See [__init__], [__init__][] and [docs][__init__] for __proto__.",
    remediation: "[__init__]: https://example.test/__guide__/page",
  });
  const html = Bun.markdown.html(description);
  expect(html).toContain("for __proto__.");
  expect(
    html.match(/<a href="https:\/\/example\.test\/__guide__\/page">/g),
  ).toHaveLength(3);
});

test("Linear leaves code spanning finding fields intact", async () => {
  const issues = await prepareVariants([
    {
      summary: "~~~~python\n~~~~\u2028not a closing fence",
      remediation: "print(__name__)\n~~~~~",
      validation: { method: "Inspect __all__" },
    },
    { summary: "<pre>", remediation: "print(__name__)\n</pre>" },
    { summary: "- ~~~py\n  ~~~\n\n~~~", remediation: "print(__name__)\n~~~" },
  ]);
  for (const issue of issues)
    expect(Bun.markdown.html(issue.description)).toContain("print(__name__)");
  expect(Bun.markdown.html(issues[0]!.description)).toContain(
    "Inspect __all__",
  );
});

test("Linear preserves Markdown links, code and emphasized phrases", async () => {
  const summaries = [
    "literal ` byte.\r\rUse `print(__name__)` and a final ` byte.",
    '[docs](/__guide__ "__title__") and https://example.test/__guide__/page',
    "Try HTTPS://example.test/__path__/page or https://example.test?q=__init__&v=1",
    'Open <a href="/__admin__">the page</a>.',
    ">     print(__name__)",
    "```py\nprint(__name__)\n````",
    "Use `code\n2. __all__` with _extra care_.",
    "a | b\n--- | ---\n1 ` | `__name__` and 2 `",
    "See __name__@example.test and www.example.test/a[b]/__path__.",
    "See [link](https://example.test/`) then `print(__name__)`.",
    "- Run\n\n    ```py\n  print(__name__)\n  ```",
  ];
  const issues = await prepareVariants(
    summaries.map((summary) => ({ summary })),
  );
  const render = (value: string) =>
    Bun.markdown.html(value, { autolinks: true });
  for (const [index, summary] of summaries.entries())
    expect(render(issues[index]!.description)).toContain(
      render(summary).trim(),
    );
});
