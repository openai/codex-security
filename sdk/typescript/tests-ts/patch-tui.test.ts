import { afterEach, expect, spyOn, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { setImmediate as nextTurn } from "node:timers/promises";
import { cleanup, render } from "ink-testing-library";
import { act, createElement } from "react";
import type { Finding, SeverityLevel } from "../src/index.js";
import {
  PatchTui,
  runPatchTui,
  type PatchSelection,
} from "../src/patch-tui.js";
import { isReportableFinding } from "../src/scan-settings.js";
import { graphemes } from "../src/terminal-columns.js";
import { fakeResult } from "./cli-fixtures.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

import {
  buildNodeModule,
  runTestInSubprocess,
} from "./support/test-subprocess.js";
afterEach(cleanup);

function findings(severities: readonly SeverityLevel[]): Finding[] {
  return fakeResult(severities).findings.findings.map((finding, index) => ({
    ...finding,
    occurrenceId: "occ_" + (index + 1),
    title: "Finding " + (index + 1),
    summary: "Issue " + (index + 1),
  }));
}

function renderSelection(
  inputFindings: Finding[],
  repository = "/work/example",
  options: { color?: boolean; createPullRequest?: boolean } = { color: false },
) {
  const selected: (PatchSelection | null)[] = [];
  const app = render(
    createElement(PatchTui, {
      repository,
      findings: inputFindings.filter(isReportableFinding),
      ...options,
      onComplete: (value) => selected.push(value),
    }),
  );
  return { app, selected };
}

async function update(action: () => void): Promise<void> {
  const environment = globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean };
  const previous = environment.IS_REACT_ACT_ENVIRONMENT;
  environment.IS_REACT_ACT_ENVIRONMENT = true;
  try {
    await act(async () => {
      action();
      await nextTurn();
    });
  } finally {
    if (previous === undefined) delete environment.IS_REACT_ACT_ENVIRONMENT;
    else environment.IS_REACT_ACT_ENVIRONMENT = previous;
  }
}

const down = "\u001B[B";
const pageDown = "\u001B[6~";
const enter = "\r";
const backspace = "\u007F";
type App = ReturnType<typeof render>;
async function press(app: App, ...keys: string[]) {
  for (const key of keys) await update(() => app.stdin.write(key));
}

async function readDetails(app: App) {
  const frames = [app.lastFrame()];
  for (let page = 0; page < 12; page++) {
    await press(app, pageDown);
    const next = app.lastFrame();
    if (next === frames.at(-1)) break;
    frames.push(next);
  }
  return frames.join("\n");
}

test("informational findings are excluded from the patch selection", async () => {
  const { app, selected } = renderSelection(
    findings(["high", "informational", "low"]),
  );
  await press(app, enter);
  expect(selected).toEqual([
    { severity: "low", occurrenceIds: ["occ_1", "occ_3"] },
  ]);
});

test("orders findings by severity while keeping navigation and selection aligned", async () => {
  const inputFindings = findings(["low", "high", "medium", "critical", "high"]);
  const originalOrder = inputFindings.map(({ occurrenceId }) => occurrenceId);
  const { app, selected } = renderSelection(inputFindings);

  const displayedFindings = (app.lastFrame() ?? "")
    .split("\n")
    .flatMap(
      (line) => line.match(/(?:CRITICAL|HIGH|MEDIUM|LOW) Finding \d+/gu) ?? [],
    );
  expect(displayedFindings).toEqual([
    "CRITICAL Finding 4",
    "HIGH Finding 2",
    "HIGH Finding 5",
    "MEDIUM Finding 3",
    "LOW Finding 1",
  ]);
  expect(app.lastFrame()).toContain("Issue 4");

  await press(app, "n", " ", "j");
  expect(app.lastFrame()).toContain("Issue 2");
  await press(app, " ", enter);

  expect(selected).toEqual([
    { severity: "high", occurrenceIds: ["occ_4", "occ_2"] },
  ]);
  expect(inputFindings.map(({ occurrenceId }) => occurrenceId)).toEqual(
    originalOrder,
  );
});

test("scrolling shows nested validation, referenced evidence, numbered code and extra fields", async () => {
  const item = findings(["high"])[0]!;
  Object.assign(item, {
    rootCause: { summary: "Tenant bypass", evidenceRefs: ["evidence-1"] },
    validation: {
      method: "trace",
      checks: ["Probe reproduced"],
      environment: { sandboxed: true },
    },
    attackPath: { dataflow: { source: "User input", sink: "SQL query" } },
    codeEvidence: [
      {
        id: "evidence-1",
        label: "Unsafe query",
        path: "src/query.ts",
        startLine: 18,
        code: "if input:\n    query(input)",
      },
    ],
    remediationTests: ["Reject cross-tenant requests"],
    taxonomy: { cwe: ["CWE-89"] },
  });
  const { app } = renderSelection([item]);
  const details = await readDetails(app);
  for (const value of [
    "• Unsafe query · src/query.ts:18",
    "Method: trace",
    "• Probe reproduced",
    "Sandboxed: true",
    "Source: User input",
    "Sink: SQL query",
    "18 │ if input:",
    "19 │     query(input)",
    "Reject cross-tenant requests",
    "CWE: CWE-89",
    "occ_1",
  ])
    expect(details).toContain(value);
});

test("caches the selected source excerpt across resize and excludes links outside the checkout", async () => {
  await using dir = await scopedTemporaryDirectory("patch-sources-");
  const directory = dir.path;
  const repository = join(directory, "repository");
  await mkdir(join(repository, "src"), { recursive: true });
  await writeFile(
    join(repository, "src", "finding-1.ts"),
    [
      'import { database } from "./database";',
      "export function loadTenant(request) {",
      "  const tenant = request.params.tenant;",
      "  const input = request.query.id;",
      "  const query = buildQuery(input);",
      "  return database.query(query, { tenant, includeDeleted: false });",
      "  audit.record(tenant);",
      "}",
      'const token = "sk-proj-SYNTHETIC_KEY_123";',
    ].join("\n"),
  );
  await writeFile(join(repository, "eof.ts"), "\r\n".repeat(10));
  const outside = join(directory, "outside.ts");
  await writeFile(outside, "OUTSIDE_PRIVATE_SOURCE");
  await symlink(outside, join(repository, "src", "outside-link.ts"));

  const [finding] = findings(["high"]);
  finding!.locations = [
    {
      path: "src/finding-1.ts",
      startLine: 5,
      endLine: 6,
      role: "sink",
    },
    { path: "eof.ts", startLine: 10 },
    { path: "deleted.ts", startLine: 4 },
    { path: "../outside.ts", startLine: 1 },
    { path: "src/outside-link.ts", startLine: 1 },
  ];

  const { app } = renderSelection([finding!], repository);
  // Resizing rewraps the source excerpt already displayed for this finding.
  await writeFile(join(repository, "src", "finding-1.ts"), "file changed");
  Object.defineProperty(app.stdout, "columns", { value: 110 });
  await update(() => app.stdout.emit("resize"));

  const reviewed = await readDetails(app);
  expect(reviewed).toContain("src/finding-1.ts:5–6 · sink");
  expect(reviewed).toContain("2 │ export function loadTenant(request)");
  expect(reviewed).toContain("› 5 │   const query = buildQuery(input);");
  expect(reviewed).toContain("› 6 │   return database.query(query,");
  expect(reviewed).toContain("›   │");
  expect(reviewed).toContain("includeDeleted: false");
  expect(reviewed).toContain("7 │   audit.record(tenant);");
  expect(reviewed).toContain('const token = "sk-proj-SYNTHETIC_KEY_123";');
  expect(reviewed).toContain("› 10 │");
  expect(reviewed).not.toContain(" 11 │");
  expect(reviewed).toContain("deleted.ts:4");
  expect(reviewed).toContain("../outside.ts:1");
  expect(reviewed).toContain("src/outside-link.ts:1");
  expect(reviewed).not.toContain("OUTSIDE_PRIVATE_SOURCE");
});

test("combines the high severity preset, individual selection and an optional draft PR", async () => {
  const { app, selected } = renderSelection(
    findings(["high", "medium", "low"]),
  );
  await press(app, "2");
  expect(app.lastFrame()).toContain("1/3 selected");
  await press(app, down + " ", "r");
  expect(app.lastFrame()).toContain("[✓] Create draft pull request");
  await press(app, enter);
  expect(selected).toEqual([
    {
      severity: "medium",
      occurrenceIds: ["occ_1", "occ_2"],
      createPullRequest: true,
    },
  ]);
});

test("submits the current selection when keys arrive together", async () => {
  for (const [keys, expected] of [
    ["n" + enter, null],
    [
      "r" + enter,
      {
        severity: "low",
        occurrenceIds: ["occ_1", "occ_2", "occ_3"],
        createPullRequest: true,
      },
    ],
    ["n" + down + enter, null],
    ["nj" + down + enter, null],
    ["n " + down + enter, { severity: "critical", occurrenceIds: ["occ_1"] }],
    ["1" + down + enter, { severity: "critical", occurrenceIds: ["occ_1"] }],
    [
      "n" + down + " " + down + enter,
      { severity: "high", occurrenceIds: ["occ_2"] },
    ],
  ] satisfies [string, PatchSelection | null][]) {
    const { app, selected } = renderSelection(
      findings(["critical", "high", "low"]),
    );
    await press(app, keys);
    expect(selected).toEqual([expected]);
  }
});

test("buffered editing and PR toggles cannot submit stale instructions or consent", async () => {
  const { app, selected } = renderSelection(
    findings(["high"]),
    "/work/example",
    { createPullRequest: true, color: false },
  );
  expect(app.lastFrame()).toContain("[✓] Create draft pull request");
  await press(app, "i" + down + "p");
  expect(app.lastFrame()).toContain("Enter save");
  expect(app.lastFrame()).not.toContain("Enter patch");
  expect(selected).toEqual([]);
  await press(app, enter + down + "r" + down + enter);
  expect(selected).toEqual([
    {
      severity: "high",
      occurrenceIds: ["occ_1"],
      instructions: { occ_1: "p" },
    },
  ]);
});

test("modified keys cannot submit a patch or enable publication", async () => {
  // Ctrl, Alt, and Kitty protocol Shift with P, R, or Enter.
  for (const keys of [
    ["\u0010", "\u0012"],
    ["\u001bp", "\u001br"],
    ["\u001b[112;2u", "\u001b[114;2u", "\u001b[13;2u"],
  ]) {
    const { app, selected } = renderSelection(findings(["high"]));
    await press(app, ...keys);
    expect(selected).toEqual([]);
    await press(app, enter);
    expect(selected).toEqual([{ severity: "high", occurrenceIds: ["occ_1"] }]);
  }
});

test("unbracketed paste stays in the instructions editor until Enter saves it", async () => {
  const { app, selected } = renderSelection(findings(["high"]));
  await press(app, "i", "Review this change\rr\r");
  expect(selected).toEqual([]);
  expect(app.lastFrame()).toContain("Enter save");
  await press(app, enter);
  expect(selected).toEqual([]);
  await press(app, enter);
  expect(selected).toEqual([
    {
      severity: "high",
      occurrenceIds: ["occ_1"],
      instructions: { occ_1: "Review this change\rr" },
    },
  ]);
});

test("opening the editor in a buffered event keeps the remaining input as text", async () => {
  const { app, selected } = renderSelection(findings(["critical", "high"]));
  await press(app, "1iUse middleware\r\nr\r\n");
  expect(app.lastFrame()).toContain("Enter save");
  await press(app, enter, "r");
  expect(selected).toEqual([]);
  await press(app, enter);
  expect(selected).toEqual([
    {
      severity: "critical",
      occurrenceIds: ["occ_1"],
      instructions: { occ_1: "Use middleware\r\nr" },
      createPullRequest: true,
    },
  ]);
});

test("bracketed paste is text only and cannot authorize a patch", async () => {
  const { app, selected } = renderSelection(findings(["high"]));
  const paste = (text: string) => "\u001b[200~" + text + "\u001b[201~";
  await press(app, paste("p"), paste("r"), paste("r" + enter));
  expect(selected).toEqual([]);
  await press(app, "i" + paste("p\nr\rp") + enter + enter);
  expect(selected).toEqual([]);
  await press(app, enter, enter);
  expect(selected).toEqual([
    {
      severity: "high",
      occurrenceIds: ["occ_1"],
      instructions: { occ_1: "p\nr\rp" },
    },
  ]);
});

test("Ctrl+C while editing cancels even if submission is buffered", async () => {
  const { app, selected } = renderSelection(findings(["high"]));
  await press(app, "i", "notes", "\u0003" + down + enter);
  expect(selected).toEqual([null]);
});

test("wraps a long mixed-width line without segmenting each remaining suffix", () => {
  const item = findings(["high"])[0]!;
  item.summary = "a".repeat(4096) + "界";
  using segment = spyOn(graphemes, "segment");
  renderSelection([item]);
  const scans = segment.mock.calls.filter(([text]) => text.endsWith("界"));
  expect(scans).toHaveLength(1);
});

test("wraps wide details and preserves controls after a narrow resize", async () => {
  const item = findings(["high"])[0]!;
  item.title = "日".repeat(24) + "TAIL";
  item.summary = "界👩‍💻".repeat(12) + "IMPORTANT-END";
  const { app } = renderSelection([item]);
  for (const [columns, rows] of [
    [80, 24],
    [60, 15],
    [40, 16],
    [32, 10],
  ]) {
    Object.defineProperties(app.stdout, {
      columns: { configurable: true, value: columns },
      rows: { configurable: true, value: rows },
    });
    await update(() => app.stdout.emit("resize"));
    const frame = app.lastFrame()!;
    expect(frame).toContain("q skip");
    expect(frame).toContain("r toggle");
    expect(frame.split("\n").length).toBeLessThan(rows!);
    if (columns === 80) {
      expect(frame).toContain("TAIL");
      expect(frame).toContain("IMPORTANT-END");
    } else if (columns === 60) expect(frame).toContain("DETAILS");
    else {
      await press(app, "\t");
      expect(app.lastFrame()).toContain("DETAILS");
      if (columns === 40)
        expect(app.lastFrame()!.match(/👩‍💻/gu)).toHaveLength(12);
      await press(app, "\u001B[Z"); // Shift+Tab
      expect(app.lastFrame()).toContain("FINDINGS");
    }
  }
});

test("returns only saved instructions for selected occurrences", async () => {
  const { app, selected } = renderSelection(findings(["high", "medium"]));
  await press(
    app,
    "i",
    "A",
    "sk 👩‍💻",
    backspace,
    "the owner 👍🏽",
    backspace,
    enter,
  );
  expect(app.lastFrame()).toContain("Ask the owner");
  await press(app, down, "i", "Use middleware", enter);
  expect(app.lastFrame()).toContain("Use middleware");
  await press(app, " ", enter);
  expect(selected).toEqual([
    {
      severity: "high",
      occurrenceIds: ["occ_1"],
      instructions: { occ_1: "Ask the owner" },
    },
  ]);
});

test("Escape discards edits and saving empty instructions clears existing guidance", async () => {
  const { app, selected } = renderSelection(findings(["high"]));
  await press(app, "i", "x", enter, "i", "discard", "\u001B[27u");
  expect(app.lastFrame()).not.toContain("discard");
  await press(app, "i", backspace, enter, enter);
  expect(selected).toEqual([{ severity: "high", occurrenceIds: ["occ_1"] }]);
});

test("shows the final source line of a large excerpt under Node", async () => {
  await using repository = await scopedTemporaryDirectory(
    "patch-large-excerpt-",
  );
  const lineCount = 150_000;
  const path = "large.ts";
  await writeFile(
    join(repository.path, path),
    "x\n".repeat(lineCount - 1) + "last source line\n",
  );
  const finding = {
    ...fakeResult(["high"]).findings.findings[0]!,
    title: "Large excerpt",
    occurrenceId: "occ_large",
    locations: [{ path, startLine: 1, endLine: lineCount }],
  };
  const module = await buildNodeModule(
    "tests-ts/fixtures/patch-large-excerpt.ts",
  );
  const result = spawnSync(
    "node",
    [module, repository.path, JSON.stringify(finding)],
    {
      cwd: join(import.meta.dirname, ".."),
      encoding: "utf8",
    },
  );
  expect(result.status, result.stderr).toBe(0);
});

test("uses the current finding and viewport for every buffered scroll key", async () => {
  const items = findings(["high", "medium"]);
  items[1]!.summary = "Review this long finding. ".repeat(200);
  const { app } = renderSelection(items);
  const pageUp = "\u001B[5~";
  const detailRange = () =>
    app.lastFrame()!.match(/DETAILS\s+(\d+)–\d+\/(\d+)/u)!;

  await press(app, down + "\t" + pageDown.repeat(40));
  expect(app.lastFrame()).toContain("occ_2");
  await press(app, pageUp.repeat(40) + down.repeat(3));
  expect(app.lastFrame()).toContain("DETAILS  4–16/");
  await press(app, pageDown.repeat(2));
  expect(app.lastFrame()).toContain("DETAILS  30–42/");

  const wideRows = Number(detailRange()[2]);
  Object.defineProperty(app.stdout, "columns", { value: 50 });
  await update(() => app.stdout.emit("resize"));
  expect(Number(detailRange()[2])).toBeGreaterThan(wideRows);
  await press(app, pageDown.repeat(40));
  expect(app.lastFrame()).toContain("occ_2");
  const lastPageStart = Number(detailRange()[1]);
  Object.defineProperty(app.stdout, "rows", { value: 38 });
  await update(() => app.stdout.emit("resize"));
  expect(app.lastFrame()).toContain(`DETAILS  ${lastPageStart - 10}–`);
  await press(app, pageDown + pageUp);
  const previousPage = app.lastFrame();
  expect(previousPage).not.toContain("occ_2");
  await press(app, pageDown);
  await press(app, pageUp);
  expect(app.lastFrame()).toBe(previousPage);
});

test("allows selecting none and canceling without patching", async () => {
  for (const input of ["q", "\r"]) {
    const { app, selected } = renderSelection(findings(["high"]));
    if (input === "\r") {
      await press(app, "n");
      expect(app.lastFrame()).toContain("0/1 selected");
    }
    await press(app, input);
    expect(selected).toEqual([null]);
    app.unmount();
  }
});

test("strips terminal escapes and preserves credential-shaped finding details", () => {
  const [finding] = findings(["high"]);
  finding!.title = "\u001B[31mUnsafe title\u001B[0m\nforged line";
  finding!.summary = "sk-proj-SYNTHETIC_KEY_123";

  const { app } = renderSelection([finding!]);
  expect(app.lastFrame()).toContain("Unsafe title forged line");
  expect(app.lastFrame()).toContain("sk-proj-SYNTHETIC_KEY_123");
  expect(app.lastFrame()).not.toContain("\u001B[31m");
});

for (const color of [true, false]) {
  const name = color
    ? "highlights critical severity with color enabled"
    : "respects NO_COLOR in the finding browser";
  test(name, () => {
    if (
      runTestInSubprocess(import.meta.path, name, {
        FORCE_COLOR: color ? "1" : undefined,
        NO_COLOR: color ? undefined : "1",
        TERM: "xterm-256color",
      })
    )
      return;
    const { app } = renderSelection(
      findings(["critical"]),
      "/work/example",
      {},
    );
    const frame = app.lastFrame();
    if (color) expect(frame).toContain("\u001B[91m● Critical");
    else {
      expect(frame).toContain("Critical");
      expect(frame).not.toMatch(/\u001B\[\d+m/u);
    }
  });
}

test.each(["q", "\x03", "i\x03"])(
  "patch review distinguishes a skip from Ctrl+C even while editing (%j)",
  async (keys) => {
    const input = Object.assign(new PassThrough(), {
      isTTY: true,
      setRawMode() {},
      ref() {},
      unref() {},
    });
    const output = Object.assign(new PassThrough(), {
      isTTY: true,
      columns: 80,
      rows: 24,
    });
    const selection = runPatchTui(
      "/work/project",
      findings(["high"]).filter(isReportableFinding),
      {
        stdin: input as unknown as NodeJS.ReadStream,
        stdout: output as unknown as NodeJS.WriteStream,
      },
    );
    input.write(keys);
    if (keys === "q") await expect(selection).resolves.toBeNull();
    else
      await expect(selection).rejects.toMatchObject({
        name: "ExitPromptError",
      });
  },
);
