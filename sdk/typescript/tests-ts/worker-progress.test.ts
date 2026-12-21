import { expect, test } from "bun:test";
import { ScanExecutionEventSchema } from "../src/scan-executor.js";
import {
  formatScanProgressCount,
  scanPhaseLabel,
  scanPhaseSchema,
  type ScanProgress,
  scanProgressUpdatesFromEvent,
  workerStatusFromEvent,
} from "../src/worker-progress.js";

test("each scan and worker phase has a visible progress label", () => {
  for (const phase of [
    ...scanPhaseSchema.options,
    "ranking",
    "file_review",
  ] as const) {
    expect(scanPhaseLabel(phase)).toMatch(/\S/u);
  }
});

test("file counts stay visible until there are review items", () => {
  const progress: ScanProgress = {
    phase: "discovery",
    filesCompleted: 0,
    filesTotal: 1_234,
  };
  expect(formatScanProgressCount(progress, "phase")).toBe(
    "1,234 files inventoried",
  );
  progress.reviewItems = { completed: 0, total: 0 };
  progress.filesTotal = 0;
  expect(formatScanProgressCount(progress, "component")).toBe("0 files");
  progress.filesTotal = 1;
  expect(formatScanProgressCount(progress, "phase")).toBe("1 file inventoried");
  expect(formatScanProgressCount(progress, "status")).toBe("File inventory: 1");
  expect(formatScanProgressCount(progress, "component")).toBe("—/1 files");
  progress.filesCompleted = 1;
  expect(formatScanProgressCount(progress, "status")).toBe("Files: 1/1");
});

test("pending reviews take precedence over completed files", () => {
  const progress = {
    phase: "validation" as const,
    filesCompleted: 10,
    filesTotal: 10,
    reviewItems: { completed: 0, total: 3 },
  };
  expect(formatScanProgressCount(progress, "status")).toBe("Reviews: 0/3");
  expect(formatScanProgressCount(progress, "phase")).toBe("0/3 reviews");
  progress.reviewItems.completed = 2;
  expect(formatScanProgressCount(progress, "component")).toBe("2/3 reviews");
});

function message(text: string) {
  return { type: "item.completed", item: { type: "agent_message", text } };
}

function command(output: string) {
  return {
    type: "item.completed",
    item: { type: "command_execution", aggregated_output: output },
  };
}

function progress(completed: number) {
  return `CODEX_SECURITY_SCAN_PROGRESS {"phase":"discovery","filesCompleted":${completed},"filesTotal":2}`;
}

function dispatch(started: number) {
  return `CODEX_SECURITY_WORKER_STATUS {"phase":"ranking","started":${started},"planned":2}`;
}

test("ignores incomplete and unrelated events", () => {
  const text = `${progress(1)}\n${dispatch(1)}`;
  for (const event of [
    { ...message(text), type: "item.started" },
    { ...message(text), type: "item.updated" },
    { type: "item.completed", item: null },
    {
      type: "item.completed",
      item: { type: "reasoning", text, aggregated_output: text },
    },
    { type: "item.completed", item: { type: "agent_message", text: null } },
    message(`Example: ${progress(1)}\nExample: ${dispatch(1)}`),
    message(
      "CODEX_SECURITY_SCAN_PROGRESS not-json\nCODEX_SECURITY_WORKER_STATUS null",
    ),
    message(
      'CODEX_SECURITY_SCAN_PROGRESS {"phase":"ranking","filesCompleted":1,"filesTotal":2}\n' +
        'CODEX_SECURITY_WORKER_STATUS {"phase":"discovery","started":1,"planned":2,"filesCompleted":1,"filesTotal":2}',
    ),
  ]) {
    expect(workerStatusFromEvent(event)).toBeNull();
    expect(scanProgressUpdatesFromEvent(event)).toEqual([]);
  }
});

test.each([
  [0, 0, true],
  [2, 2, true],
  [-1, 2, false],
  [3, 2, false],
] as const)(
  "checks %i of %i files in local and hosted progress",
  (filesCompleted, filesTotal, valid) => {
    const files: ScanProgress = {
      phase: "discovery",
      filesCompleted,
      filesTotal,
    };
    const progress = { ...files, reviewItems: { completed: 1, total: 2 } };
    const marker = message(
      `CODEX_SECURITY_SCAN_PROGRESS ${JSON.stringify(progress)}`,
    );
    expect(scanProgressUpdatesFromEvent(marker)).toEqual(valid ? [files] : []);
    expect(
      ScanExecutionEventSchema.safeParse({ type: "progress", progress })
        .success,
    ).toBe(valid);
  },
);

test("reports valid progress in order through mixed command output, ignoring dispatch markers", () => {
  const event = command(
    [
      progress(0),
      "--- server.py ---",
      progress(3),
      dispatch(1),
      `50%\r   \r${progress(2)}`,
    ].join("\r\n"),
  );
  expect(scanProgressUpdatesFromEvent(event)).toEqual([
    { phase: "discovery", filesCompleted: 0, filesTotal: 2 },
    { phase: "discovery", filesCompleted: 2, filesTotal: 2 },
  ]);
  expect(workerStatusFromEvent(event)).toBeNull();
});

test("reads multiple updates, extra fields and large worker counts after verbose output", () => {
  const event = message(
    [
      "x".repeat(65 * 1024),
      'CODEX_SECURITY_WORKER_STATUS {"phase":"ranking","planned":2048,"started":1025,"timestamp":1}',
      'CODEX_SECURITY_SCAN_PROGRESS {"phase":"discovery","filesCompleted":1,"filesTotal":2,"path":"/repository"}',
      progress(2),
    ].join("\n"),
  );
  expect(scanProgressUpdatesFromEvent(event)).toEqual([
    { phase: "discovery", filesCompleted: 1, filesTotal: 2 },
    { phase: "discovery", filesCompleted: 2, filesTotal: 2 },
  ]);
  expect(workerStatusFromEvent(event)).toEqual({
    kind: "dispatch",
    phase: "ranking",
    planned: 2048,
    started: 1025,
  });
});

test("ignores command output inside indented and nested Markdown fences", () => {
  const event = command(
    [
      "   ````markdown",
      "````text",
      progress(0),
      "```",
      progress(1),
      "   ````  ",
      "Inline ``` is not a fence.",
      progress(2),
    ].join("\n"),
  );
  expect(scanProgressUpdatesFromEvent(event)).toEqual([
    { phase: "discovery", filesCompleted: 2, filesTotal: 2 },
  ]);
});

test("reports only the live progress and dispatch after fenced and inline examples", () => {
  const event = message(
    [
      "~~~text",
      "```",
      "    ~~~",
      progress(1),
      dispatch(1),
      "~~~",
      "```example with `ticks```",
      progress(2),
      dispatch(2),
    ].join("\n"),
  );
  expect(scanProgressUpdatesFromEvent(event)).toEqual([
    { phase: "discovery", filesCompleted: 2, filesTotal: 2 },
  ]);
  expect(workerStatusFromEvent(event)).toEqual({
    kind: "dispatch",
    phase: "ranking",
    planned: 2,
    started: 2,
  });
});

test.each([
  ["<!--", "-->"],
  ['  <PRE class="example">', "</pre>"],
])("ignores markers and fences inside %s", (open, close) => {
  const block = [open, progress(0), dispatch(0), "~~~", "    ~~~"];
  expect(scanProgressUpdatesFromEvent(command(block.join("\n")))).toEqual([]);
  const fenced = ["~~~", open, progress(1), dispatch(1), "~~~"];
  const text = [
    ...block,
    close,
    open + close,
    ...fenced,
    progress(2),
    dispatch(2),
  ].join("\r\n");
  for (const event of [message(text), command(text)])
    expect(scanProgressUpdatesFromEvent(event)).toEqual([
      { phase: "discovery", filesCompleted: 2, filesTotal: 2 },
    ]);
  expect(workerStatusFromEvent(message(text))?.started).toBe(2);
});

test("keeps live and quoted markers distinct after a wrapped list item", () => {
  const list =
    "- Run a command that\nprints paths:\n\n  ```sh\n    git ls-files\n    ```\n\n";
  const markers = [progress(1), dispatch(1)].join("\n");
  const live = message(list + markers);
  expect(scanProgressUpdatesFromEvent(live)).toHaveLength(1);
  expect(workerStatusFromEvent(live)?.started).toBe(1);

  const quoted = message(list + "```\n" + markers + "\n```");
  expect(scanProgressUpdatesFromEvent(quoted)).toEqual([]);
  expect(workerStatusFromEvent(quoted)).toBeNull();
});

test("requires a single live dispatch marker", () => {
  expect(
    workerStatusFromEvent(message(["```text", dispatch(1), "```"].join("\n"))),
  ).toBeNull();
  for (const count of [0, 1]) {
    expect(
      workerStatusFromEvent(message(`${dispatch(1)}\n${dispatch(count)}`)),
    ).toBeNull();
  }
});
