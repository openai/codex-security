import { join, sep } from "node:path";
import { stripVTControlCharacters } from "node:util";
import { describe, expect, test } from "bun:test";
import type { JsonObject } from "../src/config.js";
import { renderScanHistory } from "../src/scan-history-renderer.js";

const plain = { color: false };
const scan = {
  targetPath: "/demo/service",
  scanId: "12345678-abcd-4567-abcd-1234567890ab",
  mode: "standard",
  progress: { status: "complete" },
  findings: [],
};
const show = (fields: JsonObject) =>
  renderScanHistory({ ...scan, ...fields }, "show", plain);

describe("scan history renderer", () => {
  test("distinguishes recorded coverage from the saved recipe", () => {
    const recipe = { target: { kind: "paths", paths: ["src"] } };
    const text = show({
      recipe,
      coverage: {
        mode: "scoped_path",
        includePaths: ["src/a  b.ts", "src/trailing "],
        excludePaths: ["generated/**"],
        explicitExclusions: [{ pattern: "fixtures", reason: "Fixtures" }],
      },
    });
    expect(text).toContain(
      'SCOPE  scoped paths: "src/a  b.ts", "src/trailing ";',
    );
    expect(text).toContain("excluding generated/**, fixtures");
    const historical = show({ recipe });
    for (const output of [text, historical]) {
      expect(output).toContain("COMPLETE");
      expect(output).toContain('SAVED SCOPE  {"kind":"paths","paths":["src"]}');
    }
    expect(historical).not.toContain("scoped paths:");
  });

  test("orders severity totals and strips terminal controls from unknown labels", () => {
    const text = show({
      severityCounts: {
        "fu\u001b[2Jture": 6,
        low: 4,
        informational: 5,
        medium: 3,
        critical: 1,
        high: 2,
      },
    });
    expect(text).not.toContain("\u001b");
    expect(text).toContain("6 FUTURE");
    expect(text).toMatch(
      /1 CRITICAL.*2 HIGH.*3 MEDIUM.*4 LOW.*5 INFORMATIONAL/,
    );
  });

  test("wraps words and intact graphemes after a colored severity badge", () => {
    const combining = "e\u0301".repeat(31);
    const first = "界".repeat(15) + "👩‍💻";
    const line = "A title with several words";
    const title = first + combining + "中 " + line + " wrapped";
    const output = renderScanHistory(
      {
        repository: "/repo",
        findings: [{ title, severity: "high", path: "src/file.ts" }],
      },
      "findings",
      { columns: 48 },
    );
    expect(stripVTControlCharacters(output)).toContain(
      [
        "    HIGH      " + first,
        "              " + combining,
        "              中 " + line,
        "              wrapped",
        "              src/file.ts",
      ].join("\n"),
    );
  });

  test("aligns severity labels and uses their colors, with only paths dimmed", () => {
    const badges = [
      ["critical", "\u001B[31mCRITICAL"],
      ["high", "\u001B[31mHIGH    "],
      ["medium", "\u001B[33mMEDIUM  "],
      ["low", "\u001B[36mLOW     "],
      ["informational", "\u001B[37mINFO    "],
    ] as const;
    const findings = badges.map(([severity]) => ({
      title: severity,
      severity,
      path: severity + ".ts",
    }));
    const output = renderScanHistory(
      {
        ...scan,
        recipe: { knowledgeBasePaths: ["/demo/notes.md"] },
        findings,
      },
      "show",
    );
    for (const [title, badge] of badges)
      expect(output).toContain(badge + "\u001B[0m  " + title);
    expect(
      [...output.matchAll(/\u001B\[90m([^\u001B]*)\u001B\[0m/g)].map(
        ([, value]) => value,
      ),
    ).toEqual(["/demo/notes.md", ...findings.map((f) => f.path)]);
  });

  test("labels repository findings by confirmation in the latest scan", () => {
    const entry = { severity: { level: "high" }, locationPath: "source.ts" };
    const text = renderScanHistory(
      {
        repository: "/repo",
        findings: [
          { ...entry, title: "Current", confirmedInLatestScan: true },
          { ...entry, title: "Earlier", confirmedInLatestScan: false },
        ],
      },
      "findings",
      plain,
    );
    expect(text).toMatch(/Seen in latest scan\s+HIGH\s+Current\s+source.ts/);
    expect(text).toMatch(/Not confirmed in latest scan\s+HIGH\s+Earlier/);
  });

  test("groups comparison outcomes and counts grouped, singleton and absent sides", () => {
    const before = { beforeOccurrenceIds: ["id-1", "id-2"] };
    const after = { afterOccurrenceIds: ["id-3", "id-4"] };
    const outOfScope =
      "The affected path was excluded or outside the later scope.";
    const change = (status: string, title: string, extra: JsonObject = {}) => ({
      status,
      title,
      path: title + ".ts",
      severity: "high",
      ...extra,
    });
    const text = renderScanHistory(
      {
        repository: "/demo/service",
        beforeScanId: "aaaaaaaa-before",
        afterScanId: "bbbbbbbb-after",
        findings: [
          change("persisting", "Merge", {
            ...before,
            afterOccurrenceId: "id-3",
            matchReason: "Shared lookup",
            findingId: "id-private",
          }),
          change("persisting", "Split", {
            beforeOccurrenceId: "id-1",
            ...after,
          }),
          change("new", "Added", after),
          change("resolved", "Minor", { severity: "informational" }),
          change("resolved", "Fixed", { ...before, severity: "critical" }),
          change("unknown", "Excluded", { reason: outOfScope }),
          change("unknown", "Uncertain", { reason: "Different flows" }),
          change("not_observed", "Absent"),
        ],
      },
      "compare",
      plain,
    );
    expect(text).toContain("service");
    expect(text).toContain("aaaaaaaa → bbbbbbbb");
    expect(text).toMatch(
      /Resolved \(2 findings\).*CRITICAL\s+Fixed.*Fixed.ts.*2 → 0.*INFO\s+Minor.*New \(1 finding\).*Added.ts.*0 → 2.*Persisting \(2 findings\)/s,
    );
    expect(text).toMatch(/Merge.ts\s+·\s+2 → 1\s+↳ Shared lookup/);
    expect(text).toMatch(/Split.ts\s+·\s+1 → 2/);
    expect(text).toMatch(
      /Not observed \(1 finding\).*Absent.*Not rescanned \(1 finding\).*Outside follow-up scan coverage.*Excluded.*Unknown \(1 finding\).*Uncertain.*Different flows/s,
    );
    expect(text).not.toContain(outOfScope);
    expect(text).not.toContain("id-");
  });

  const listedScans = (paths: string[]) =>
    paths.map((targetPath, i) => ({
      ...scan,
      scanId: String(i + 1).repeat(36),
      targetPath,
      findingCount: 7,
      startedAt: "2026-07-24T12:00:00Z",
    }));

  test("switches multiple repositories to an aligned table at 97 columns", () => {
    const combining = "e\u0301".repeat(17);
    const joined = "界".repeat(8) + "👩‍💻";
    const long = "界".repeat(45);
    const names = [
      combining + "🚀-tail",
      joined + "-tail",
      "中",
      long + joined,
    ];
    const scans = listedScans(names.map((name) => join(sep, "demo", name)));
    const list = (columns: number) =>
      renderScanHistory({ scans }, "list", {
        ...plain,
        columns,
        scanRoot: "/demo/results",
      });
    const narrow = list(96);
    expect(narrow).toContain("results");
    expect(narrow).not.toContain("REPOSITORY");
    expect(narrow).toContain(names[0]!);
    expect(narrow).toContain(
      "7 findings  ·  ✓ COMPLETE\n    " + long + "\n    " + joined,
    );
    const wide = list(97);
    expect(wide).toContain("REPOSITORY         FINDINGS STATUS");
    const cells = [
      combining + " ",
      joined,
      "中" + " ".repeat(16),
      "界".repeat(9),
    ];
    for (const [i, cell] of cells.entries()) {
      expect(wide).toContain(
        scans[i]!.scanId +
          " 2026-07-24 standard " +
          cell +
          " 7        ✓ COMPLETE",
      );
    }
  });

  test.each([
    [60, "repository"],
    [96, "repository"],
    [100, "repository"],
    [100, "scanRoot"],
  ] as const)(
    "distinguishes linked checkouts at %i columns in %s history",
    (columns, filter) => {
      const root = join(sep, "demo");
      const current = join(root, "first", "service");
      const linked = join(root, "second", "service");
      const other = join(root, "other", "utility");
      const list = (...paths: string[]) =>
        renderScanHistory({ scans: listedScans(paths) }, "list", {
          ...plain,
          columns,
          [filter]: filter === "repository" ? current : join(root, "results"),
        });

      const output = list(current, linked, other);
      expect(output.includes("REPOSITORY")).toBe(columns >= 97);
      expect(output).toContain(current);
      expect(output).toContain(linked);
      expect(output).toContain("utility");
      expect(output).not.toContain(other);
      if (filter === "repository") {
        expect(list(linked, other)).toContain(linked);
        const single = list(linked, linked);
        expect(single.split(linked)).toHaveLength(2);
        expect(single.includes("FINDINGS STATUS")).toBe(columns >= 80);
        expect(list(other)).toContain(other);
        expect(list(current)).not.toContain(current);
      }
    },
  );

  test("shows a single source file in scope and one finding", () => {
    const scans = [{ ...scan, findingCount: 1, startedAt: "2026-07-24" }];
    const list = renderScanHistory({ scans }, "list", {
      ...plain,
      columns: 60,
    });
    expect(list).toContain("1 scan  ·  latest: 1 finding\n");
    expect(list).toContain("1 finding  ·  ✓ COMPLETE");
    const details = show({
      ...scans[0],
      sourceFileCountEstimated: false,
      updatedAt: "2026-07-25",
      progress: { status: "complete", coverage: { filesTotal: 1 } },
    });
    expect(details).toContain("STARTED  2026-07-24\n");
    expect(details).toContain("SOURCE FILES  1 in scope\n");
  });

  test("shows truncated findings and saved configuration with distinct input digests", () => {
    const output = show({
      lifecycle: { finishedAt: "2026-01-01T11:00:00Z" },
      updatedAt: "2026-01-01T12:00:00Z",
      parentScanId: "87654321-abcd",
      progress: {
        status: "complete",
        coverage: { closedRows: 12, worklistRows: 15, filesTotal: 9 },
      },
      sourceFileCountEstimated: true,
      coverage: {
        mode: "repository",
        includePaths: ["."],
        excludePaths: [],
        deferredReview: [
          { reason: "Review incomplete", paths: ["src/extract.py"] },
          { reason: "Waiting for review evidence", paths: [] },
        ],
      },
      findingCount: 75,
      findingsTruncated: true,
      findings: [
        {
          severity: { level: "high" },
          title: "Finding",
          locations: [{ path: "auth.ts", startLine: 9 }],
        },
      ],
      artifacts: { markdownReport: "/demo/results/report.md" },
      recipe: {
        deepScan: { workers: 2, subagents: 0 },
        scanInputs: {
          scanPromptSha256: "a".repeat(64),
          knowledgeBase: {
            sha256: "b".repeat(64),
            documents: [{ name: "notes.txt", sha256: "c".repeat(64) }],
          },
        },
        config: {
          model: "gpt-5.6-sol",
          features: { goals: true },
          trusted_paths: ["src"],
        },
      },
    });
    for (const text of [
      "FINISHED  2026-01-01T11:00:00Z",
      "UPDATED  2026-01-01T12:00:00Z",
      "PARENT SCAN  87654321\n",
      "FINDINGS  1 of 75",
      "auth.ts:9",
      'DEEP SCAN  {"workers":2,"subagents":0}',
      "SCAN INSTRUCTIONS  sha256:" + "a".repeat(64),
      "KNOWLEDGE SNAPSHOT  sha256:" + "b".repeat(64),
      "notes.txt  sha256:" + "c".repeat(64),
      "model=gpt-5.6-sol",
      'features={"goals":true}',
      'trusted_paths=["src"]',
      "SOURCE FILES  9 in scope (estimated)",
      "SOURCE REVIEW TASKS  12 of 15 closed",
      "DEFERRED REVIEW",
      "Review incomplete",
      "src/extract.py",
      "Waiting for review evidence",
      "/demo/results/report.md",
    ])
      expect(output).toContain(text);
  });

  test("distinguishes deferred counts from unavailable review state", () => {
    const coverage = {
      mode: "repository",
      includePaths: ["."],
      excludePaths: [],
    };
    const render = (deferredCount: number) =>
      show({ coverage: { ...coverage, deferredCount } });
    expect(render(2)).toContain("2 items deferred");
    expect(render(1)).toContain("1 item deferred");
    expect(render(0)).toContain("None recorded");
    expect(show({ coverage })).toContain("unavailable or unverifiable");
  });

  test("distinguishes completion warnings from failures", () => {
    const text = show({ warnings: ["HEAD changed"] });
    expect(text).toContain("COMPLETE");
    expect(text).toContain("WARNING  HEAD changed");
    expect(text).not.toContain("ERROR");
    expect(
      show({
        failureMessage: "Checkout disappeared",
        progress: { status: "failed" },
      }),
    ).toMatch(/FAILED.*ERROR  Checkout disappeared/s);
  });

  test("uses independent counts and singular nouns in match-all output", () => {
    const match = (fields: JsonObject) =>
      renderScanHistory(
        { repository: "/demo/service", ...fields },
        "match-all",
        plain,
      );
    const output = match({
      scanCount: 5,
      matchedPairs: 0,
      findingMatches: 3,
      unavailableScans: 2,
      relatedPairs: 2,
      uncertainPairs: 1,
    });
    expect(output).toMatch(/5 scans.*0 comparisons.*3 root-cause matches/);
    expect(output).toMatch(/2 related pairs recorded.*1 uncertain pair\n/);
    expect(output).toContain("2 scans unavailable");
    const single = match({
      scanCount: 1,
      matchedPairs: 1,
      findingMatches: 1,
      unavailableScans: 1,
    });
    expect(single).toMatch(/1 scan .*1 comparison .*1 root-cause match\n/);
    expect(single).toContain("1 scan unavailable");
  });

  test("reveals related findings in comparisons and expanded scan details", () => {
    const related = {
      title: "Reader",
      scanId: "87654321-abcd",
      reason: "Independent fixes",
    };
    const comparison = renderScanHistory(
      {
        beforeScanId: "before",
        afterScanId: "after",
        findings: [],
        related: [
          {
            beforeTitle: "Writer",
            afterTitle: "Reader",
            reason: related.reason,
          },
        ],
      },
      "compare",
      plain,
    );
    expect(comparison).toMatch(
      /Related findings, kept separate\s+Writer ↔ Reader\s+Independent fixes/,
    );
    const findings = [
      {
        title: "Writer",
        severity: "high",
        path: "writer.ts",
        related: [related],
      },
    ];
    const compact = show({ findings });
    expect(compact).toContain("1 related finding, kept separate");
    expect(compact).not.toContain(related.reason);
    const expanded = renderScanHistory({ ...scan, findings }, "show", {
      ...plain,
      showLinkedFindings: true,
    });
    expect(expanded).toMatch(
      /RELATED SCAN 87654321\s+↳ Reader\s+Independent fixes/,
    );
  });
});

const validationEvidenceCases: JsonObject[] = [
  { evidence: "Synthetic validation proof" },
  { evidence: ["Synthetic validation proof"] },
];
test.each(validationEvidenceCases)(
  "renders accepted scalar and array validation evidence: %j",
  (validation) => {
    const text = renderScanHistory(
      {
        title: "Synthetic saved finding",
        severity: { level: "high" },
        validation,
      },
      "finding",
      { color: false },
    );
    expect(text).toContain("Synthetic validation proof");
    expect(text).toContain("VALIDATION");
  },
);

test("renders accepted attack-path steps without a summary", () => {
  const text = renderScanHistory(
    {
      title: "Synthetic saved finding",
      severity: { level: "high" },
      attackPath: {
        steps: ["Upload a synthetic archive.", "Trigger extraction."],
      },
    },
    "finding",
    { color: false },
  );
  expect(text).toContain("Upload a synthetic archive.");
  expect(text).toContain("Trigger extraction.");
  expect(text).toContain("ATTACK PATH");
});

test.each(["dataflow", "dataFlow", "data_flow"])(
  "renders transformation-only attack paths in %s",
  (key) => {
    const output = renderScanHistory(
      {
        title: "Synthetic saved finding",
        severity: { level: "high" },
        attackPath: {
          [key]: { transformations: ["Decode payload", "Load sink"] },
        },
      },
      "finding",
      { color: false },
    );
    expect(output).toContain("ATTACK PATH");
    expect(output).toContain("Decode payload");
    expect(output).toContain("Load sink");
  },
);

test.each([
  "validation",
  "attackPath",
  "dataflow",
  "dataFlow",
  "data_flow",
  "reachability",
])("renders supported embedded code-evidence catalogs in %s", (key) => {
  const evidence = {
    codeEvidence: [{ code: "synthetic_section_source();" }],
    code_evidence: [{ code: "synthetic_section_legacy();" }],
  };
  const section: JsonObject =
    key === "validation" || key === "attackPath"
      ? { [key]: evidence }
      : { attackPath: { [key]: evidence } };
  const output = renderScanHistory(
    {
      title: "Synthetic saved finding",
      severity: { level: "high" },
      ...section,
    },
    "finding",
    { color: false },
  );
  expect(output).toContain("synthetic_section_source();");
  expect(output).toContain("synthetic_section_legacy();");
});

test.each(["rootCause", "root_cause"])(
  "renders embedded section evidence in %s alongside its summary",
  (key) => {
    const output = renderScanHistory(
      {
        title: "Synthetic saved finding",
        severity: { level: "high" },
        [key]: {
          summary: "Synthetic embedded root cause",
          codeEvidence: [{ id: "root", code: "synthetic_embedded_source();" }],
          code_evidence: [
            { id: "legacy", code: "synthetic_embedded_legacy();" },
          ],
        },
      },
      "finding",
      { color: false },
    );
    expect(output).toContain("Synthetic embedded root cause");
    expect(output).toContain("synthetic_embedded_source();");
    expect(output).toContain("synthetic_embedded_legacy();");
  },
);

test.each([false, true])(
  "keeps native reachability and complementary root evidence with catalogs %s",
  (catalog) => {
    const output = renderScanHistory(
      {
        title: "Synthetic saved finding",
        severity: { level: "high" },
        rootCause: {
          summary: "Synthetic modern root summary",
          code: "synthetic_modern_control();",
        },
        root_cause: { code: "synthetic_legacy_control();" },
        codeEvidence: catalog
          ? [
              {
                label: "Existing catalog",
                code: "synthetic_modern_control();",
              },
            ]
          : [],
        attackPath: {
          reachability: {
            summary: "Supported reachability",
            source: "Synthetic reachability input",
            sink: "Synthetic authorized filesystem sink",
          },
        },
      },
      "finding",
      { color: false },
    );
    for (const detail of [
      "Synthetic modern root summary",
      "synthetic_modern_control();",
      "synthetic_legacy_control();",
      "Synthetic reachability input",
      "Synthetic authorized filesystem sink",
    ]) {
      expect(output).toContain(detail);
    }
    expect(output.split("synthetic_modern_control();")).toHaveLength(2);
  },
);

test("keeps supported attack-path caveats", () => {
  const output = renderScanHistory(
    {
      title: "Synthetic saved finding",
      severity: { level: "high" },
      attackPath: {
        assumptions: ["Synthetic attacker can submit archives"],
        controls: ["Existing path authorization check"],
        blindspots: ["Unreviewed synthetic deployment setting"],
      },
    },
    "finding",
    { color: false },
  );
  for (const detail of [
    "Synthetic attacker can submit archives",
    "Existing path authorization check",
    "Unreviewed synthetic deployment setting",
  ]) {
    expect(output).toContain(detail);
  }
});

test("keeps supported validation outcomes and legacy dataflow details", () => {
  const output = renderScanHistory(
    {
      title: "Synthetic saved finding",
      severity: { level: "high" },
      validation: {
        status: "verified",
        disposition: "confirmed",
        result: "reachable",
      },
      attackPath: {
        data_flow: {
          source: "Synthetic upload handler",
          sink: "Synthetic filesystem write",
          outcome: "Writes outside the output path",
        },
      },
    },
    "finding",
    { color: false },
  );
  for (const detail of [
    "verified",
    "confirmed",
    "reachable",
    "Synthetic upload handler",
    "Synthetic filesystem write",
    "Writes outside the output path",
  ]) {
    expect(output).toContain(detail);
  }
});

test.each([false, true])(
  "keeps both evidence catalogs when modern evidence is %s",
  (modern) => {
    const output = renderScanHistory(
      {
        title: "Synthetic saved finding",
        severity: { level: "high" },
        codeEvidence: modern
          ? [
              {
                id: "modern",
                label: "Modern source",
                code: "modern_source();",
              },
            ]
          : [],
        code_evidence: [
          { id: "legacy", label: "Legacy source", code: "legacy_source();" },
        ],
      },
      "finding",
      { color: false },
    );
    expect(output).toContain("Legacy source");
    expect(output).toContain("legacy_source();");
    if (modern) {
      expect(output).toContain("Modern source");
      expect(output).toContain("modern_source();");
    }
  },
);

test("keeps finding links repository-scoped from checkout subdirectories", () => {
  const scan = {
    scanId: "11111111-1111-4111-8111-111111111111",
    targetPath: "/demo/repository",
    mode: "standard",
    progress: { status: "complete" },
    findingCount: 2,
    startedAt: "2026-07-23T12:00:00Z",
  };

  const current = stripVTControlCharacters(
    renderScanHistory({ scans: [scan] }, "list", {
      currentDirectory: "/demo/repository/src",
      repository: "/demo/repository/src",
    }),
  );
  expect(current).toContain("codex-security findings list");
  expect(current).not.toContain("codex-security findings list --scan");

  const other = stripVTControlCharacters(
    renderScanHistory({ scans: [scan] }, "list", {
      currentDirectory: "/demo/another-repository",
      repository: "/demo/repository",
    }),
  );
  expect(other).toContain("codex-security findings list --scan 11111111");
});

test("renders saved findings with identifiers and pagination", () => {
  const output = stripVTControlCharacters(
    renderScanHistory(
      {
        scanId: "31107fbe-abcd-4567-abcd-1234567890ab",
        findings: [
          {
            occurrenceId: "saved-occurrence",
            severity: { level: "high" },
            title: "Missing authorization",
            locations: [{ path: "routes/login.ts", startLine: 34 }],
            triage: { status: "open" },
          },
        ],
        offset: 20,
        nextOffset: 21,
        total: 25,
      },
      "findings",
    ),
  );

  for (const expected of [
    "SAVED FINDINGS",
    "21-21 of 25",
    "routes/login.ts:34",
    "ID saved-occurrence",
    "--offset 21",
    "findings show OCCURRENCE_ID",
  ]) {
    expect(output).toContain(expected);
  }
});

test("renders stored finding details and authoritative triage", () => {
  const output = stripVTControlCharacters(
    renderScanHistory(
      {
        occurrenceId: "saved-occurrence",
        scanId: "31107fbe-abcd-4567-abcd-1234567890ab",
        targetPath: "/demo/juice-shop",
        severity: { level: "high" },
        title: "Missing authorization",
        summary: "Customer records are accessible without a session.",
        locations: [{ path: "routes/login.ts", startLine: 34 }],
        remediation: "Require an authenticated session.",
        status: "closed",
        triage: { status: "open" },
      },
      "finding",
    ),
  );

  for (const expected of [
    "FINDING DETAILS",
    "juice-shop",
    "OPEN",
    "Customer records are accessible without a session.",
    "Require an authenticated session.",
    "findings false-positive saved-occurrence",
  ]) {
    expect(output).toContain(expected);
  }
  expect(output).not.toContain("CLOSED");
});

test.each([undefined, 25])(
  "offers recovery from an empty findings page with total %s",
  (total) => {
    const output = renderScanHistory(
      {
        findings: [],
        offset: 200,
        ...(total === undefined ? {} : { scanId: "saved-scan", total }),
      },
      "findings",
      { color: false, status: "closed" },
    );

    expect(output).toContain("offset 200");
    expect(output).toContain("--offset 0");
    expect(output).toContain("Status: closed");
    expect(output).not.toContain("No saved findings");
  },
);

test("renders repeated finding history without a semantic match", () => {
  const output = stripVTControlCharacters(
    renderScanHistory(
      {
        occurrenceId: "saved-occurrence",
        scanId: "latest-scan",
        targetPath: "/demo/repository",
        severity: { level: "high" },
        title: "Missing authorization",
        locations: [{ path: "routes/login.ts", startLine: 34 }],
        knownSince: "2026-01-01T00:00:00Z",
        knownScanIds: ["earlier-scan", "latest-scan"],
        occurrenceCount: 2,
        triage: { status: "open" },
      },
      "finding",
    ),
  );

  expect(output).toContain("Known since");
  expect(output).toContain("2 scans");
  expect(output).not.toContain("LINKED FINDINGS");
});

test("keeps linked occurrence identifiers available for inspection", () => {
  const output = renderScanHistory(
    {
      occurrenceId: "current-occurrence",
      scanId: "current-scan",
      severity: { level: "high" },
      title: "Missing authorization",
      matches: [
        {
          occurrenceId: "earlier-occurrence",
          scanId: "earlier-scan",
          title: "Earlier authorization finding",
          reason: "Same root cause.",
        },
      ],
    },
    "finding",
    { color: false },
  );
  expect(output).toContain("ID current-occurrence");
  expect(output).toContain("ID earlier-occurrence");
  expect(output).toContain("Earlier authorization finding");
});

test.each([
  [["latest-scan"], "1 scan"],
  [undefined, "2 occurrences"],
] as const)(
  "reports the distinct scan count for repeated finding occurrences",
  (knownScanIds, expected) => {
    const output = stripVTControlCharacters(
      renderScanHistory(
        {
          occurrenceId: "saved-occurrence",
          scanId: "latest-scan",
          targetPath: "/demo/repository",
          severity: { level: "high" },
          title: "Missing authorization",
          locations: [{ path: "routes/login.ts", startLine: 34 }],
          ...(knownScanIds ? { knownScanIds: [...knownScanIds] } : {}),
          occurrenceCount: 2,
          triage: { status: "open" },
        },
        "finding",
      ),
    );

    expect(output).toContain(expected);
    expect(output).not.toContain("2 scans");
  },
);

test.each([
  ["already_fixed", "FIXED", "Fixed"],
  ["false_positive", "FALSE POSITIVE", "False Positive"],
  ["wont_fix", "IGNORED", "Ignored"],
])("uses clear finding-status labels for %s", (reason, status, label) => {
  const finding = {
    occurrenceId: "saved-occurrence",
    scanId: "saved-scan",
    targetPath: "/demo/repository",
    severity: { level: "high" },
    title: "Missing authorization",
    locations: [{ path: "routes/login.ts", startLine: 34 }],
    triage: { closeReason: reason, status: "closed" },
  };
  for (const command of ["finding", "show"] as const) {
    const output = renderScanHistory(
      command === "finding"
        ? finding
        : {
            scanId: finding.scanId,
            targetPath: finding.targetPath,
            mode: "standard",
            progress: { status: "complete" },
            findings: [finding],
          },
      command,
      { color: false },
    );

    expect(output).toContain(status);
    expect(output).toContain("ID saved-occurrence");
    expect(output).toContain(
      command === "finding"
        ? `Reason: ${label}`
        : "findings show OCCURRENCE_ID",
    );
    expect(output).not.toContain(reason);
    expect(output).not.toContain("CLOSED");
  }
});
