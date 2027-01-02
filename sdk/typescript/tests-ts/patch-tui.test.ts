import { expect, test } from "bun:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { once } from "node:events";
import { mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { setImmediate as nextTurn } from "node:timers/promises";
import { stripVTControlCharacters } from "node:util";
import { findingDetails, runPatchTui } from "../src/patch-tui.js";
import {
  isReportableFinding,
  type FailureSeverity,
} from "../src/scan-settings.js";
import { resultWithFindings } from "./cli-fixtures.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import {
  buildNodeModule,
  runTestInSubprocess,
} from "./support/test-subprocess.js";

function findings(severities: readonly FailureSeverity[]) {
  const rows = resultWithFindings(severities).findings.findings;
  assert(rows.every(isReportableFinding));
  return rows;
}

const down = "\x1b[B";
const up = "\x1b[A";
const enter = "\r";
const backspace = "\x7f";
const paste = (text: string) => "\x1b[200~" + text + "\x1b[201~";
const severity = "Skip patching";
const review = "Continue to selection";
const instructions = "Enter to save";
const choose = "Findings to patch";
const publish = "Create a draft";
const patch = "Patch ";
const yes = "y" + enter;

function terminal(
  items = findings(["high"]),
  createPullRequest = false,
  color?: boolean,
) {
  const input = Object.assign(new PassThrough(), {
    isTTY: true,
    isRaw: false,
    setRawMode(raw: boolean) {
      this.isRaw = raw;
    },
  });
  const output = Object.assign(new PassThrough(), {
    isTTY: true,
    columns: 80,
    rows: 24,
  });
  let transcript = "";
  let history = "";
  output.setEncoding("utf8").on("data", (chunk) => {
    transcript += chunk;
    history += chunk;
  });
  const result = runPatchTui("/work/example", items, {
    stdin: input as unknown as NodeJS.ReadStream,
    stdout: output as unknown as NodeJS.WriteStream,
    createPullRequest,
    color,
  });
  async function answer(message: string, ...keys: string[]) {
    while (!stripVTControlCharacters(transcript).includes(message))
      await once(output, "data");
    await nextTurn();
    const frame = transcript;
    transcript = "";
    for (const key of keys) input.write(key);
    return stripVTControlCharacters(frame);
  }
  return {
    input,
    output,
    result,
    answer,
    transcript: () => transcript,
    history: () => history,
  };
}

test("lists reportable findings in stable severity order and keeps the original order intact", async () => {
  const items = findings(["low", "high", "medium", "critical", "high"]);
  const original = structuredClone(items);
  const { answer, result } = terminal(items);
  await answer(severity, enter);
  const menu = await answer(review, enter);
  expect(menu.match(/(?:CRITICAL|HIGH|MEDIUM|LOW) Finding \d+/gu)).toEqual([
    "CRITICAL Finding 4",
    "HIGH Finding 2",
    "HIGH Finding 5",
    "MEDIUM Finding 3",
    "LOW Finding 1",
  ]);
  await answer(choose, enter);
  await answer(publish, enter);
  await answer(patch, yes);
  expect(await result).toEqual({
    severity: "low",
    occurrenceIds: ["occ_4", "occ_2", "occ_5", "occ_3", "occ_1"],
  });
  expect(items).toEqual(original);
});

test.each([
  ["low", down + up, 4],
  ["medium", down, 3],
  ["high", down.repeat(2), 2],
  ["critical", down.repeat(3), 1],
] as const)(
  "shows and applies the last buffered severity choice (%s)",
  async (level, keys, count) => {
    const { answer, result } = terminal(
      findings(["critical", "high", "medium", "low"]),
    );
    expect(await answer(severity, keys + enter)).toContain(
      `${level} and above (${count})`,
    );
    await answer(review, enter);
    await answer(choose, enter);
    await answer(publish, enter);
    await answer(patch, yes);
    expect(await result).toEqual({
      severity: level,
      occurrenceIds: ["occ_1", "occ_2", "occ_3", "occ_4"].slice(0, count),
    });
  },
);

test("individual overrides change the severity and only the final selection is published", async () => {
  const { answer, result } = terminal(
    findings(["low", "high", "medium", "critical"]),
  );
  await answer(severity, down.repeat(2) + enter);
  await answer(review, enter);
  await answer(choose, " " + down + down + " " + enter);
  await answer(publish, yes);
  expect(await answer(patch, yes)).toContain("draft PR/MR");
  expect(await result).toEqual({
    severity: "medium",
    occurrenceIds: ["occ_2", "occ_3"],
    createPullRequest: true,
  });
});

test.each([true, false])(
  "can accept or override --create-pr (publish %j)",
  async (accept) => {
    const { answer, result } = terminal(undefined, true);
    await answer(severity, enter);
    await answer(review, enter);
    await answer(choose, enter);
    expect(await answer(publish, accept ? enter : "n" + enter)).toContain(
      "Y/n",
    );
    expect(await answer(patch, yes)).toContain(
      accept ? "draft PR/MR" : "locally",
    );
    expect(await result).toEqual({
      severity: "high",
      occurrenceIds: ["occ_1"],
      ...(accept && { createPullRequest: true }),
    });
  },
);

test("keeps notes by occurrence, removes whole graphemes and drops deselected instructions", async () => {
  const items = findings(["medium", "critical"]);
  items[1]!.title = items[0]!.title;
  const { answer, result } = terminal(items);
  await answer(severity, enter);
  await answer(review, down + enter);
  expect(
    await answer(
      instructions,
      "Ask 👩‍💻",
      backspace,
      "the owner 👍🏽",
      backspace,
      enter,
    ),
  ).toContain("Summary 2");
  await answer(review, down + down + enter);
  expect(await answer(instructions, "Use middleware", enter)).toContain(
    "Summary 1",
  );
  await answer(review, enter);
  await answer(choose, down + " " + enter);
  await answer(publish, enter);
  await answer(patch, yes);
  expect(await result).toEqual({
    severity: "critical",
    occurrenceIds: ["occ_2"],
    instructions: { occ_2: "Ask the owner" },
  });
});

test.each([true, false])(
  "discarding an edit keeps instructions and saving blank clears them (discard %j)",
  async (discard) => {
    const { answer, result } = terminal();
    await answer(severity, enter);
    await answer(review, down + enter);
    await answer(instructions, "Use the owner check", enter);
    await answer(review, down + enter);
    expect(
      await answer(
        instructions,
        ...(discard ? ["discard", "\x1b"] : ["  ", enter]),
      ),
    ).toContain("Current instructions: Use the owner check");
    await answer(review, enter);
    await answer(choose, enter);
    await answer(publish, enter);
    await answer(patch, yes);
    expect((await result)?.instructions).toEqual(
      discard ? { occ_1: "Use the owner check" } : undefined,
    );
  },
);

test.each([
  { keys: [paste("\x1b[31mReview!\x1b[0m"), backspace], text: "Review" },
  { keys: ["👩‍💻p", "r\nq"], text: "👩‍💻pr\nq" },
  { keys: ["Review\ry\r"], text: "Review\ry" },
  { keys: ["Review\r\ny\r\n"], text: "Review\r\ny" },
  { keys: [paste("p\nr\rp")], text: "p\nr\rp" },
  {
    keys: ["\x1b[20", "0~Allow\n", "y\r", "y\r\x1b[201~"],
    text: "Allow\ny\ry",
  },
])(
  "pasted instructions need a separate Enter and cannot answer later prompts (%j)",
  async ({ keys, text }) => {
    const { answer, result, transcript } = terminal();
    await answer(severity, enter);
    await answer(review, down + enter);
    await answer(instructions, ...keys);
    await nextTurn();
    expect(transcript()).not.toContain(review);
    await answer(instructions, enter);
    await answer(review, enter);
    await answer(choose, enter);
    await answer(publish, enter);
    await answer(patch, yes);
    expect(await result).toEqual({
      severity: "high",
      occurrenceIds: ["occ_1"],
      instructions: { occ_1: text },
    });
  },
);

const openingNote = "Check tenant\ry\r";
test.each([
  { keys: [down + enter + openingNote] },
  { keys: [down + enter + paste(openingNote)] },
  { keys: [down + enter + "Check ", "tenant\ry\r"] },
  { keys: [down, enter, paste(openingNote)] },
  { keys: [down + enter + "\x1b[20", "0~" + openingNote + "\x1b[201~"] },
])(
  "preserves paste across reads while opening the editor (%j)",
  async ({ keys }) => {
    const { answer, input, output, result } = terminal();
    await answer(severity, enter);
    // Deliver the next read as the finding opens, before the first prompt render.
    output.on("data", (chunk: string) => {
      if (chunk.includes("Summary 1"))
        queueMicrotask(() => input.write(paste("then ")));
    });
    await answer(review, ...keys);
    expect(await answer(instructions, "save", enter, "later")).toContain(
      "Check tenant y then",
    );
    await answer(review, enter);
    await answer(choose, enter);
    await answer(publish, enter);
    await answer(patch, yes);
    expect((await result)?.instructions).toEqual({
      occ_1: openingNote + "then save",
    });
  },
);

test("a large paste redraws the note once", async () => {
  const { answer, result } = terminal();
  const note = "Check ownership. " + "x".repeat(1024);
  await answer(severity, enter);
  await answer(review, down + enter);
  await answer(instructions, paste(note));
  const display = await answer(instructions, enter);
  expect(display.match(/Check ownership/gu)).toHaveLength(1);
  await answer(review, enter);
  await answer(choose, enter);
  await answer(publish, enter);
  await answer(patch, yes);
  expect((await result)?.instructions).toEqual({ occ_1: note });
});

test("bracketed paste and modified shortcuts cannot select, publish, or confirm", async () => {
  const { answer, result } = terminal();
  await answer(severity, paste("skip\r"), enter);
  await answer(review, enter);
  await answer(choose, paste("a\r"), enter);
  await answer(
    publish,
    paste(yes),
    "\x10",
    "\x12",
    "\x1bp",
    "\x1br",
    "\x1b[112;2u",
    "\x1b[114;2u",
    "\x1b[13;2u",
    enter,
  );
  expect(await answer(patch, paste(yes), enter)).toContain("locally");
  expect(await result).toBeNull();
});

test.each(["skip", "none", "decline"])(
  "allows deliberate cancellation without patching (%s)",
  async (action) => {
    const { answer, input, result, history } = terminal();
    await answer(severity, action === "skip" ? down.repeat(4) + enter : enter);
    if (action !== "skip") {
      await answer(review, enter);
      await answer(choose, action === "none" ? "a" + enter : enter);
      if (action === "decline") {
        await answer(publish, yes);
        await answer(patch, enter);
      }
    }
    expect(await result).toBeNull();
    expect(input.isRaw).toBeFalse();
    expect(input.listenerCount("data")).toBe(0);
    expect(history()).toMatch(/\x1b\[\?2004h.*\x1b\[\?2004l$/su);
  },
);

test.each([severity, review, instructions, choose, publish, patch])(
  "Ctrl+C interrupts the %s prompt and restores the terminal",
  async (step) => {
    const { answer, input, result, history } = terminal();
    const interrupted = result.catch((error: unknown) => error);
    for (const message of [
      severity,
      review,
      instructions,
      choose,
      publish,
      patch,
    ]) {
      if (message === step) {
        await answer(message, "\x03" + down + enter);
        break;
      }
      if (message !== instructions)
        await answer(
          message,
          message === review && step === instructions ? down + enter : enter,
        );
    }
    expect(await interrupted).toMatchObject({ name: "ExitPromptError" });
    expect(input.isRaw).toBeFalse();
    expect(input.listenerCount("data")).toBe(0);
    expect(history()).toMatch(/\x1b\[\?2004h.*\x1b\[\?2004l$/su);
  },
);

test("empty reviews skip prompts and nonterminals cannot select patches", async () => {
  const { result, transcript } = terminal([]);
  expect(await result).toBeNull();
  expect(transcript()).toBe("");
  const pipe = new PassThrough();
  await expect(
    runPatchTui(".", findings(["high"]), {
      stdin: pipe as unknown as NodeJS.ReadStream,
    }),
  ).rejects.toThrow("requires a terminal");
});

test("strips controls from titles, fields and code while preserving diagnostic text", async () => {
  const item = findings(["critical"])[0]!;
  item.title = "\x1b[31mUnsafe title\x1b[0m\nforged line";
  item.summary = "sk-proj-SYNTHETIC_KEY_123";
  item.codeEvidence = [
    {
      id: "query",
      label: "\x1b[2JQuery",
      path: "src/a.ts",
      startLine: 6,
      code: "\x1b[31mquery(input)",
      explanation: "\x07sink",
    },
  ];
  const { answer, result } = terminal([item]);
  await answer(severity, enter);
  expect(await answer(review, down + enter)).toContain(
    "Unsafe title forged line",
  );
  const displayed = await answer(instructions, enter);
  expect(displayed).toContain("sk-proj-SYNTHETIC_KEY_123");
  const text = findingDetails(".", item);
  expect(text).not.toMatch(/[\x1b\x07]/u);
  expect(text).toContain("6 │ query(input)");
  await answer(review, enter);
  await answer(choose, "a" + enter);
  expect(await result).toBeNull();
});

test("highlights critical severity with color enabled", async () => {
  const { answer, result, history } = terminal(
    findings(["critical"]),
    false,
    true,
  );
  await answer(severity, enter);
  await answer(review, enter);
  await answer(choose, "a" + enter);
  expect(await result).toBeNull();
  expect(history()).toContain("\x1b[91mCRITICAL");
});

test("keeps long, wide text in the review transcript with NO_COLOR", async () => {
  const name = "keeps long, wide text in the review transcript with NO_COLOR";
  if (
    runTestInSubprocess(import.meta.path, name, {
      NO_COLOR: "1",
      FORCE_COLOR: undefined,
      TERM: "xterm-256color",
    })
  )
    return;
  const item = findings(["high"])[0]!;
  item.title = "日".repeat(24) + "TAIL";
  item.summary = "a".repeat(4096) + "界👩‍💻".repeat(12) + "IMPORTANT-END";
  const { answer, result, history } = terminal([item]);
  await answer(severity, enter);
  await answer(review, down + enter);
  const detail = await answer(instructions, enter);
  expect(detail).toContain(item.summary);
  expect(detail).toContain(item.title);
  await answer(review, enter);
  await answer(choose, "a" + enter);
  expect(await result).toBeNull();
  expect(history()).not.toMatch(/\x1b\[\d+m/u);
});

test("review shows nested validation, referenced evidence, numbered code and extra fields", async () => {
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
  const details = findingDetails(".", item);
  for (const value of [
    "• Unsafe query · src/query.ts:18",
    "method: trace",
    "Probe reproduced",
    "sandboxed: true",
    "source: User input",
    "sink: SQL query",
    "18 │ if input:",
    "19 │     query(input)",
    "Reject cross-tenant requests",
    "cwe: CWE-89",
    "occ_1",
  ])
    expect(details).toContain(value);
});

test("shows numbered source context and excludes links outside the checkout", async () => {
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

  const reviewed = findingDetails(repository, finding!);
  expect(reviewed).toContain("src/finding-1.ts:5–6 · sink");
  expect(reviewed).toContain("2 │ export function loadTenant(request)");
  expect(reviewed).toContain("› 5 │   const query = buildQuery(input);");
  expect(reviewed).toContain("› 6 │   return database.query(query,");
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
    ...findings(["high"])[0]!,
    title: "Large excerpt",
    summary: "Inspect all lines",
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
