import stringWidth from "string-width";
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
  test("quota pauses show the reason and how to resume in the owning thread", () => {
    const paused = {
      ...scan,
      mode: "deep",
      progress: {
        status: "running",
        resumeAvailable: true,
        resumeGeneration: 2,
        pauseReason: "usage_limit",
      },
    };
    const discoveryDeadlineAt = "2026-12-22T16:30:00.125Z";
    const deadline = Date.parse(discoveryDeadlineAt);
    const timed = {
      ...paused,
      progress: { ...paused.progress, discoveryDeadlineAt },
    };
    for (const now of [deadline - 1, deadline]) {
      const options = { ...plain, now, columns: 48 };
      const details = renderScanHistory(timed, "show", options);
      expect(details).toMatch(/owning\s+thread/);
      const history = renderScanHistory({ scans: [timed] }, "list", options);
      for (const output of [details, history]) {
        const text = output.replace(/\s+/gu, " ");
        expect(text).toContain("PAUSED");
        expect(text).toContain("Usage limit");
        expect(text).toContain("2026-12-22 16:30:00.125 UTC");
        expect(text).toContain(
          now < deadline ? "continue discovery" : "No new discovery",
        );
        if (now >= deadline) expect(text).toContain("may still use tokens");
        expect(text).not.toContain("RUNNING");
      }
    }
    const invalid = show({
      ...paused,
      progress: { ...paused.progress, resumeAvailable: false },
    }).replace(/\s+/gu, " ");
    expect(invalid).toContain("deadline unavailable. Cancel the paused scan");
    expect(invalid).not.toContain("ask Codex to resume");
    const resumed = show({
      ...paused,
      progress: { status: "running", discoveryDeadlineAt },
    });
    expect(resumed).toContain("RUNNING");
    expect(resumed).not.toContain("deadline");
  });

  const showFinding = (validation?: unknown) =>
    renderScanHistory(
      { finding: { severity: "high", title: "Example", validation } },
      "finding",
      { ...plain, columns: 56 },
    );

  test("shows the recorded validation result and wraps evidence without terminal escapes", () => {
    const output = showFinding({
      method: "Isolated test",
      result: "Reproduced",
      summary: "Ran the saved test",
      assertions: ["Destination changed"],
      evidenceRefs: ["sink"],
      evidence_refs: ["sink", "source"],
      evidenceRef: "source",
      evidence_ref: "guard",
      evidence: [
        "\x1b[31mObserved\x1b[0m the same result on both test runs",
        "Exit code 1",
      ],
      counterEvidence: ["Control passed"],
    });
    expect(output).toContain("Reproduced");
    expect(output).toContain("Ran the saved test");
    expect(output).toContain("Destination changed");
    expect(output).toContain("sink · source · guard");
    expect(output).not.toContain("sink · sink");
    expect(output.replace(/\s+/g, " ")).toContain(
      "Observed the same result on both test runs",
    );
    expect(output).toContain("Exit code 1");
    expect(output).toContain("Control passed");
    expect(output).not.toContain("\x1b");
    for (const line of output.split("\n")) {
      expect(stringWidth(line)).toBeLessThanOrEqual(56);
    }
  });

  test("distinguishes an unavailable validation method from a recorded blocker", () => {
    for (const validation of [undefined, null, { method: "  " }]) {
      const output = showFinding(validation);
      expect(output).toContain("Unavailable in preview");
      expect(output.toLowerCase()).not.toContain("blocked");
    }
    const blocked = showFinding({
      status: "blocked",
      conclusion: "Needs a runtime check",
      rationale: "No local runner",
      detail: "Remote access disabled",
      evidence: "Runner unavailable",
    });
    expect(blocked).toContain("Unavailable in preview");
    expect(blocked).toContain("blocked");
    expect(blocked).toContain("Needs a runtime check");
    expect(blocked).toContain("No local runner");
    expect(blocked).toContain("Remote access disabled");
    expect(blocked).toContain("Runner unavailable");
    expect(blocked).toContain("report.md");
  });

  test("rejects the wrong history reply before rendering an empty page", () => {
    expect(() => renderScanHistory({ scans: [] }, "compare", plain)).toThrow(
      "findings",
    );
  });

  test("uses the UTC day of a compact timestamp for linked findings", () => {
    const entry = {
      title: "Earlier finding",
      severity: "low",
      matches: [{ scanId: "earlier" }],
      knownSince: "20260616T015959.999999+0200",
    };
    expect(show({ findings: [entry] })).toContain("Known since Jun 15, 2026");
  });

  test("keeps saved activity timestamps intact at the 24-hour cutoff", () => {
    const running = {
      ...scan,
      progress: { status: "running" },
      startedAt: "20260720T120000Z",
      findingCount: 0,
      recipeAvailable: true,
      handoffStatus: "delivered",
      continuationThreadId: "saved",
    };
    const list = (updatedAt: string) =>
      renderScanHistory({ scans: [{ ...running, updatedAt }] }, "list", {
        ...plain,
        now: Date.parse("2026-07-24T12:00:00.000Z"),
      });
    const older = "20260723T105959.999999-0100";
    const inactive = list(older);
    expect(inactive).toContain(`Last activity: ${older}\n`);
    expect(inactive).toContain(`scans resume ${scan.scanId}`);
    expect(inactive).toMatch(/20260720\s/);
    expect(list("20260723T140000.000001+0200")).not.toContain("Last activity:");
    expect(list("2026-07-23T12:00:00.000001Z")).not.toContain("Last activity:");
  });

  test("incomplete historical evidence still shows the finding", () => {
    const matches: JsonObject[] = [
      { title: "Earlier" },
      { scanId: "historic" },
    ];
    const entry = {
      title: "Earlier finding",
      severity: "low",
      matches,
      knownSince: "unknown",
      locations: [],
    };
    const text = show({ findings: [entry] });
    expect(text).toContain(entry.title);
    expect(text).not.toContain("undefined");
    expect(text).not.toContain("Known since");
    const expanded = renderScanHistory({ ...scan, findings: [entry] }, "show", {
      ...plain,
      showLinkedFindings: true,
    });
    expect(expanded).toContain("↳ Earlier");
    expect(expanded).toContain("historic");
    expect(expanded).not.toContain("undefined");
    const progress = { status: "running", coverage: { worklistRows: 10 } };
    expect(show({ progress })).not.toContain("undefined");
  });

  test("unrecognized comparison outcomes do not hide findings", () => {
    const entry = {
      title: "Needs review",
      severity: "low",
      status: "future",
      path: "a.ts",
    };
    const text = renderScanHistory({ findings: [entry] }, "compare", plain);
    expect(text).toContain(entry.title);
    expect(text).not.toContain("undefine");
  });

  test("distinguishes recorded coverage from the saved recipe", () => {
    const recipe = {
      target: { kind: "paths", paths: ["src"] },
      leadSources: ["dependencies", "/data/re\u001b[2Jsults.sarif"],
      leadWorkers: 2,
      leadsSha256: "b".repeat(64),
    };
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
    expect(historical).toContain("dependencies, /data/results.sarif");
    expect(historical).toContain("Lead reviewer limit: 2");
    expect(historical).toContain("sha256:" + recipe.leadsSha256);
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
    expect(text).toMatch(/Seen this scan\s+HIGH\s+Current\s+source.ts/);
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
        coverage: {
          closedRows: 12,
          worklistRows: 15,
          filesTotal: 9,
          filesReviewed: 3,
        },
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
      "FILES REVIEWED  3 (recorded paths only)",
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
    const failed = show({
      failureMessage: "Checkout disappeared",
      progress: {
        status: "failed",
        phase: "threat_model",
        coverage: {
          filesTotal: 3,
          filesReviewed: 0,
          closedRows: 0,
          worklistRows: 0,
        },
        lastObservedPhase: {
          phase: "discovery",
          observedAt: "2026-01-02T12:01:00Z",
        },
      },
    });
    expect(failed).toMatch(/FAILED.*ERROR  Checkout disappeared/s);
    expect(failed).not.toContain("0 of 0 reviewed");
    expect(failed).not.toContain("FILES REVIEWED");
    expect(failed).toContain("3 files");
    expect(failed).toContain(
      "LAST REPORTED PHASE  discovery  ·  2026-01-02T12:01:00Z",
    );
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

test("narrow history wraps wide names but keeps scan IDs copyable", () => {
  const scans = [
    {
      ...scan,
      targetPath: "界".repeat(100),
      findingCount: 5,
      startedAt: "2026-07-24",
    },
  ];
  for (const columns of [24, 32, 37, 40]) {
    const list = renderScanHistory({ scans }, "list", { columns });
    expect(list).toContain(scan.scanId);
    for (const line of list.split("\n"))
      if (line !== scan.scanId)
        expect(stringWidth(line)).toBeLessThanOrEqual(columns);
  }
});
