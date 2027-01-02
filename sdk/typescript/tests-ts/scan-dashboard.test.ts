import stringWidth from "string-width";
import { EventEmitter } from "node:events";
import { Writable } from "node:stream";
import { pathToFileURL } from "node:url";
import { stripVTControlCharacters } from "node:util";
import { afterEach, expect, test, mock, jest } from "bun:test";
import type { ComponentReceipt } from "../src/component-scan.js";
import type { ScanActivity } from "../src/scan-activity.js";
import { measurementFromUsage } from "../src/scan-measurement.js";
import { ScanDashboard } from "../src/scan-dashboard.js";
import { capture } from "./cli-fixtures.js";

afterEach(() => jest.useRealTimers());

const STARTED_AT = new Date(2026, 6, 29, 9, 41, 0).getTime();

function fakeClock(now: () => number = () => STARTED_AT) {
  return {
    now,
    queueMicrotask: (callback: () => void) => callback(),
    setInterval: () => ({}) as NodeJS.Timeout,
    clearInterval: () => {},
  };
}

type DashboardOptions = Partial<ConstructorParameters<typeof ScanDashboard>[1]>;

function createDashboard(
  stream: ConstructorParameters<typeof ScanDashboard>[0],
  options: DashboardOptions = {},
) {
  return new ScanDashboard(stream, {
    repository: "/code/juice-shop",
    clock: fakeClock(),
    ...options,
  });
}

function pricedMeasurement() {
  return measurementFromUsage(
    { input_tokens: 100, output_tokens: 1 },
    "gpt-5.6-sol",
  );
}

const fakeCost = () => pricedMeasurement().cost!;

function budgetRequest(
  cost = fakeCost(),
  signal = new AbortController().signal,
) {
  return { maxCostUsd: 20, cost, signal };
}

function record(
  dashboard: ScanDashboard,
  id: string,
  description: string,
  options: Partial<Omit<ScanActivity, "id" | "description">> = {},
) {
  dashboard.record({
    id,
    description,
    kind: "message",
    status: "completed",
    paths: [],
    ...options,
  });
}

function recordActions(dashboard: ScanDashboard, count: number): void {
  for (let index = 1; index <= count; index += 1) {
    record(dashboard, `action-${index}`, `rg -n finding-${index} routes.ts`, {
      kind: "command",
    });
  }
}

class DashboardTestInput extends EventEmitter {
  readonly isTTY = true;
  isRaw = false;

  setRawMode(value: boolean): this {
    this.isRaw = value;
    return this;
  }

  resume(): this {
    return this;
  }

  pause(): this {
    return this;
  }
}

function terminal(options: DashboardOptions = {}, columns = 80, rows = 24) {
  const input = new DashboardTestInput();
  const interrupt = mock(() => {});
  const output = capture(true);
  const stream = { ...output.stream, columns, rows, writableNeedDrain: false };
  const dashboard = createDashboard(stream, {
    input,
    onInterrupt: interrupt,
    ...options,
  });
  const raw = () => output.text().split("\u001B[H").at(-1)!;
  const frame = () => stripVTControlCharacters(raw());
  const send = (...chunks: (string | Uint8Array)[]) => {
    for (const chunk of chunks) input.emit("data", chunk);
  };
  dashboard.start();
  return {
    dashboard,
    stream,
    input,
    send,
    interrupt,
    raw,
    frame,
    all: () => output.text(),
    [Symbol.dispose]: () => dashboard.stop(),
  };
}

function toolOutput(
  dashboard: ScanDashboard,
  output: string,
  worker?: number,
  timestamp?: string,
) {
  dashboard.recordDetails({
    threadId: "synthetic-thread",
    parentThreadId: null,
    worker,
    event: {
      type: "response_item",
      payload: { type: "function_call_output", output },
      timestamp,
    },
  });
}

function fits(frame: string, columns: number, rows: number) {
  const lines = frame.split("\n");
  expect(lines).toHaveLength(rows);
  expect(
    Math.max(...lines.map((line) => stringWidth(line))),
  ).toBeLessThanOrEqual(columns);
}

test("partial and unavailable usage supersede complete totals", () => {
  using t = terminal({
    showCost: true,
    model: { model: "gpt-5.6-sol", reasoningEffort: "high" },
  });
  expect(t.frame()).toMatch(/COST\s+waiting for usage/);
  const usage = {
    input_tokens: 100,
    cached_input_tokens: 0,
    cache_write_input_tokens: 0,
    output_tokens: 5,
    reasoning_output_tokens: 0,
    total_tokens: 105,
  };
  const sample = {
    usage,
    cost: { ...fakeCost(), outputTokens: 5 },
    threadCount: 1,
    missingThreadCount: 0,
    observedAt: "2026-07-29T12:34:56Z",
  };
  t.dashboard.setMeasurement({ ...sample, coverage: "complete" });
  expect(t.frame()).toMatch(/105\s+total/);
  expect(t.frame()).not.toContain("partial");
  const partial = {
    ...sample,
    coverage: "partial",
    missingThreadCount: 1,
  } as const;
  t.stream.columns = 40;
  t.stream.rows = 8;
  t.dashboard.setMeasurement(partial);
  expect(t.frame()).toMatch(/TOKENS\s+\(partial\) 100/);
  expect(t.frame()).toContain("Full readings in details");
  t.stream.rows = 12;
  t.dashboard.setMeasurement(partial);
  expect(t.frame()).toMatch(/COST\s+\(partial\) \$/);
  t.dashboard.setMeasurement({
    ...sample,
    coverage: "unavailable",
    usage: null,
    cost: null,
    threadCount: 0,
    missingThreadCount: 2,
  });
  expect(t.frame()).toContain("usage unavailable");
  expect(t.frame()).not.toContain("105");
  expect(t.frame()).toMatch(/COST\s+unavailable/);
  expect(t.frame()).not.toContain("waiting for usage");

  t.dashboard.setMeasurement({ ...sample, coverage: "complete", cost: null });
  expect(t.frame()).toMatch(/105\s+total/);
  expect(t.frame()).toMatch(/COST\s+unavailable/);

  t.dashboard.setMeasurement({ ...sample, coverage: "complete" });
  expect(t.frame()).toMatch(/COST\s+\$/);
});

test("backpressure retains events and still allows the terminal to close", () => {
  using t = terminal();
  t.stream.writableNeedDrain = true;
  const initial = t.all();
  t.dashboard.note("First event");
  expect(t.all()).toBe(initial);
  t.stream.writableNeedDrain = false;
  t.dashboard.note("Second event");
  expect(t.frame()).toMatch(/First event.*Second event/s);
  t.stream.writableNeedDrain = true;
  t.dashboard.stop();
  expect(t.raw()).toContain("\u001B[?25h\u001B[?1049l");
});

test("activity and session bursts redraw once and stay interruptible, even with a final event queued", async () => {
  using t = terminal({ clock: { ...fakeClock(), queueMicrotask } });
  const frames = () => t.all().split("\u001B[H").length;
  for (const recordEvent of [
    (text: string) => t.dashboard.note(text),
    (text: string) => toolOutput(t.dashboard, text),
  ]) {
    const initial = frames();
    for (let i = 0; i < 600; i++) recordEvent("Replay entry " + i);
    t.send("\u0003");
    expect(frames()).toBe(initial);
    await Promise.resolve();
    expect(frames()).toBe(initial + 1);
    expect(t.frame()).toMatch(/Replay entry 598.*Replay entry 599/s);
    t.send("d");
  }
  expect(t.interrupt).toHaveBeenCalledTimes(2);
  t.dashboard.note("Final event");
  t.dashboard.stop();
  expect(t.frame()).toContain("Final event");
  const stopped = t.all();
  await Promise.resolve();
  expect(t.all()).toBe(stopped);
});

const escape = "\u001B";
const ctrlC = "\u0003";

test("details distinguish worker digits from Delete and fragmented function keys", () => {
  using t = terminal();
  t.send(
    "d",
    "\u001B[3~",
    "\u001B[15~",
    "\u001BO1;5P",
    escape,
    "\u001BO1;",
    "5P",
    "\u001B\u001B\u001B[1;",
    "2Q",
  );
  expect(t.frame()).not.toContain("DETAILS · worker");
  t.send("3");
  expect(t.frame()).toContain("DETAILS · worker 3");
});

test("restarting discards Escape timers and partial function keys and restores external input listeners", async () => {
  jest.useFakeTimers();
  const input = new DashboardTestInput();
  input.isRaw = true;
  const observer = mock();
  input.on("data", observer);
  input.on("keypress", observer);
  const output = capture(true);
  const dashboard = createDashboard(output.stream, { input });
  dashboard.start();
  input.emit("data", escape);
  expect(jest.getTimerCount()).toBe(1);
  dashboard.stop();
  await Promise.resolve();
  expect(jest.getTimerCount()).toBe(0);
  expect(input.isRaw).toBe(true);
  expect(input.listeners("data")).toEqual([observer]);
  expect(input.listeners("keypress")).toEqual([observer]);
  dashboard.start();
  input.emit("data", "d\u001BO1;");
  dashboard.stop();
  dashboard.start();
  input.emit("data", "3");
  expect(stripVTControlCharacters(output.text())).toContain(
    "DETAILS · worker 3",
  );
  dashboard.stop();
  expect(observer).toHaveBeenCalledTimes(3);
});

test("budgets distinguish fragmented navigation from a separate Escape before navigation", async () => {
  using t = terminal();
  const request = () => t.dashboard.requestBudgetIncrease(budgetRequest());
  const answer = request();
  t.send(
    escape,
    "[A",
    "\u001B[5",
    "~",
    "\u001BO",
    "1;",
    "5P",
    "\u001B[1",
    ";5Q",
    "30\r",
  );
  await expect(answer).resolves.toBe(30);
  for (const chunks of [
    [escape, "\u001B[A"],
    ["\u001B\u001B\u001B[5~"],
    ["\u001B\u001BO", "1;5P"],
    [escape, escape, "[1;", "3A"],
  ]) {
    const answer = request();
    t.send("30", ...chunks, "\r");
    await expect(answer).resolves.toBeUndefined();
  }
});

test.each([
  [["\u001B\u0003d"], 0, false],
  [[escape, "\u0003d"], 1, true],
  [["\u001B[", ctrlC], 1, false],
  [["\u001B[1;", escape], 0, false],
  [["\u001BO", ctrlC], 1, false],
  [[escape, escape, "[", ctrlC], 1, false],
  [["\u001B\u001B\u001BO1;", "5P\u0003"], 1, false],
  [[escape, "\u001B[1;", "2Q\u0003"], 1, false],
  [["\u0004"], 1, false],
] as const)(
  "budget cancellation only replays input belonging to the next chunk (%j)",
  async (chunks, interrupts, details) => {
    using t = terminal();
    const answer = t.dashboard.requestBudgetIncrease(budgetRequest());
    t.send(...chunks);
    expect(t.frame()).not.toContain("Raise total USD limit");
    await expect(answer).resolves.toBeUndefined();
    expect(t.interrupt).toHaveBeenCalledTimes(interrupts);
    expect(t.frame().includes("DETAILS")).toBe(details);
  },
);

test("a replayed modified key after budget dismissal cannot select a worker", async () => {
  using t = terminal();
  t.send("d");
  for (const chunks of [
    [escape, "\u001BO1;", "5P"],
    ["\u001B\u001B[1;", "2Q"],
    ["\u001BO", "1;5P\u001B\u001B[A"],
  ]) {
    const answer = t.dashboard.requestBudgetIncrease(budgetRequest());
    t.send(...chunks);
    expect(t.frame()).not.toContain("Raise total USD limit");
    await expect(answer).resolves.toBeUndefined();
    expect(t.frame()).not.toContain("DETAILS · worker");
  }
  t.send("3");
  expect(t.frame()).toContain("DETAILS · worker 3");
});

test("starting or finishing a budget discards buffered input at the boundary", async () => {
  jest.useFakeTimers();
  using t = terminal({}, 80, 14);
  recordActions(t.dashboard, 20);
  t.send(escape);
  const request = (signal?: AbortSignal) =>
    t.dashboard.requestBudgetIncrease(budgetRequest(fakeCost(), signal));
  const answer = request();
  await Promise.resolve();
  expect(jest.getTimerCount()).toBe(0);
  t.send("30\rd\u0003\u001B[");
  await expect(answer).resolves.toBe(30);
  t.send("A");
  expect(t.frame()).not.toContain("above live");
  expect(t.frame()).not.toContain("DETAILS");
  expect(t.interrupt).not.toHaveBeenCalled();
  t.send("d");
  const controller = new AbortController();
  const aborted = request(controller.signal);
  t.send("\u001BO1;");
  controller.abort();
  await expect(aborted).resolves.toBeUndefined();
  t.send("3");
  expect(t.frame()).toContain("DETAILS · worker 3");
  const expired = request();
  t.send(escape);
  jest.advanceTimersToNextTimer();
  await expect(expired).resolves.toBeUndefined();
  const stopped = request();
  t.dashboard.stop();
  await expect(stopped).resolves.toBeUndefined();
  expect(t.input.isRaw).toBe(false);
  expect(t.input.listenerCount("data")).toBe(0);
});

test("a live cost increase raises the minimum editable budget", async () => {
  using t = terminal({ maxCostUsd: 20 });
  const cost = (min: number) => ({
    ...fakeCost(),
    estimatedUsd: min,
    estimatedUsdRange: { min, max: min * 2, context: "unknown" as const },
  });
  t.dashboard.setCost(cost(16));
  const answer = t.dashboard.requestBudgetIncrease(budgetRequest(cost(16)));
  for (const byte of Buffer.from("é🙂")) t.send(Uint8Array.of(byte));
  expect(t.frame()).toContain("é🙂_");
  t.send("\u0015Infinity\r", "\u001520\r");
  expect(t.frame()).toContain("Enter a finite total above $20.00");
  t.dashboard.setCost(cost(21));
  t.send("\u001520.5\r");
  expect(t.frame()).toContain("above $21.00");
  expect(t.frame()).toContain("$21.00–$42.00");
  expect(t.frame().replace(/\s+/gu, " ")).toContain(
    "short-context budget baseline: $21.00 / $20.00",
  );
  t.send("\u0015300\u007F\r");
  await expect(answer).resolves.toBe(30);
  t.dashboard.setCost(cost(21), 30);
  expect(t.frame().replace(/\s+/gu, " ")).toContain(
    "short-context budget baseline: $21.00 / $30.00",
  );
});

test("large session results keep both ends accessible through mixed text and unterminated controls", () => {
  using t = terminal({}, 88);
  t.send("d");
  // Exercise each long-word and repeated-word path at its original scale.
  const words = Array.from({ length: 40_000 }, (_, i) => "日本語" + i).join(
    " ",
  );
  toolOutput(
    t.dashboard,
    [
      "START",
      "x".repeat(4 * 1024 * 1024) + "界",
      "界".repeat(500_000),
      "ordinary tool output with small words ".repeat(50_000),
      "日本語の出力です ".repeat(50_000),
      words,
      "\u001B]".repeat(40_000) + " END",
    ].join("\n"),
  );
  expect(t.frame()).toContain("END");
  t.send("\u001B[H");
  expect(t.frame()).toContain("START");
  t.send("\u001B[F");
  expect(t.frame()).toContain("END");
  fits(t.frame(), 88, 24);
});

test("prose and fenced code wrap without splitting graphemes after ASCII spans", () => {
  using t = terminal({}, 40, 100);
  const clusters = ["A\u0301", "A\uFE0F", "1\uFE0F\u20E3", "\u0600A", "👩‍💻"];
  const lines = Array.from(
    { length: 40 },
    (_, n) => "x".repeat(n) + clusters.join(""),
  );
  for (const description of [
    lines.join("\n"),
    ["```ts", ...lines, "```"].join("\n"),
  ]) {
    record(t.dashboard, "mixed", description);
    expect(t.frame().replace(/\s+/gu, "")).toContain(lines.join(""));
    for (const cluster of clusters)
      expect(t.frame().split(cluster).length - 1).toBe(lines.length);
  }
});

test.each([16, 25])(
  "narrow worker activity and details retain full graphemes and markup at %d columns",
  (columns) => {
    using t = terminal({ color: true }, columns, 60);
    const text = "界👩‍💻";
    const marked = "`1` [x](https://example.test/report)";
    const check = (raw: string) => {
      expect(raw).toContain("\u001B[2m1\u001B[22m");
      expect(t.frame().split("界")).toHaveLength(3);
      expect(t.frame().split("👩‍💻")).toHaveLength(3);
      fits(t.frame(), columns, 60);
    };
    record(t.dashboard, "message", marked + " " + text, { worker: 1 });
    record(t.dashboard, "reasoning", "```sh\n" + text + "\n```", {
      worker: 2,
      kind: "reasoning",
    });
    expect(t.raw()).toContain(
      "\u001B]8;;https://example.test/report\u0007x\u001B]8;;\u0007",
    );
    check(t.raw());
    t.send("d");
    t.dashboard.recordDetails({
      threadId: "worker",
      parentThreadId: "main",
      worker: 1,
      event: {
        type: "event_msg",
        payload: { type: "agent_message", message: marked + " " + text },
      },
    });
    toolOutput(t.dashboard, "\n" + text, 2);
    check(t.raw());
  },
);

test("terminal controls are stripped in activity, tool output and repository paths", () => {
  using t = terminal({ color: false }, 120, 40);
  const controls = [
    ["\u001B[31mred\u001B[0m", "red"],
    ["\u001B]8;;https://unsafe\u0007界\u001B]8;;\u0007", "界"],
    ["\u001B]0;title\u001B\\one\u001B]0;title\u009Ctwo", "onetwo"],
    [
      "\u001B]!!!before\u001B[31mafter\u001B[0m\u0007tail",
      " ]!!!beforeafter tail",
    ],
    ["\u001B[", " ["],
    ["\u001B]!!!", " ]!!!"],
  ] as const;
  for (const [text, display] of controls) {
    record(t.dashboard, "escaped", "MARK" + text);
    expect(t.frame()).toContain("MARK" + display);
  }
  record(t.dashboard, "source", "cat source", {
    kind: "command",
    paths: ["src/\u001B[31mspoofed.ts"],
  });
  expect(t.frame()).toContain("src/spoofed.ts");
  t.stream.columns = 40;
  record(t.dashboard, "code", "```ts\n\t\u0007callWithLongName(value123)\n```");
  expect(t.frame().replace(/\s+/gu, "")).toContain(
    "callWithLongName(value123)",
  );
  t.send("d");
  toolOutput(t.dashboard, "\u001B[31mA\u001B]0;title\u0007B");
  expect(t.frame()).toContain("AB");
  expect(t.all()).not.toMatch(/\u001B\]|\u001B\[31m|\u0007/);
});

test.each([
  [
    "openai.gpt-5.6-cyber",
    { provider: "amazon-bedrock", region: "us-gov-east-1" },
    true,
  ],
  [
    "openai.gpt-5.6-cyber",
    { provider: "amazon-bedrock", region: "us-gov-west-1" },
    false,
  ],
  ["gpt-6-astra", { provider: "gcp" }, false],
  ["openai/gpt-oss-120b-maas", { provider: "gcp" }, true],
  [
    "openai/gpt-oss-120b-maas",
    { provider: "gcp", managedEndpoint: false },
    false,
  ],
] as const)(
  "shows cost for %s only where %j provides a rate",
  (model, pricingContext, priced) => {
    using t = terminal({
      model: { model, reasoningEffort: "xhigh" },
      pricingContext,
      showCost: true,
    });
    const cost = () => /^\s*COST\b(.*)/m.exec(t.frame())?.[1]?.trim();
    expect(cost()).toBe(priced ? "waiting for usage" : undefined);
    t.dashboard.setMeasurement(measurementFromUsage(null, model));
    expect(cost()).toBe(priced ? "unavailable" : undefined);
  },
);

test("unpriced usage keeps the budget and coverage visible in details", () => {
  const model = "openai/gpt-oss-120b-maas";
  const pricingContext = { provider: "gcp", managedEndpoint: false } as const;
  using t = terminal({
    model: { model, reasoningEffort: "xhigh" },
    pricingContext,
    maxCostUsd: 20,
  });
  expect(t.frame()).toMatch(/COST\s+— \/ \$20\.00/);
  const usage = { input_tokens: 100, output_tokens: 1 };
  t.stream.rows = 8;
  t.dashboard.setMeasurement({
    ...measurementFromUsage(usage, model, pricingContext),
    coverage: "partial",
    missingThreadCount: 1,
  });
  expect(t.frame()).toMatch(/TOKENS\s+\(partial\)/);
  expect(t.frame()).toContain("Full readings in details");
  t.send("d");
  expect(t.frame()).toMatch(/COST\s+\(partial\) — \/ \$20\.00/);
  t.dashboard.setMeasurement(measurementFromUsage(null, model, pricingContext));
  expect(t.frame()).toMatch(/COST\s+— \/ \$20\.00 \(usage unavailable\)/);
});

test("narrow cost ranges show why the estimate is uncertain", () => {
  using t = terminal({ showCost: true }, 60);
  t.dashboard.setCost({
    ...fakeCost(),
    cacheWriteInputTokensReported: false,
    estimatedUsd: 1,
    estimatedUsdRange: { min: 1, max: 2, context: "unknown" },
  });
  expect(t.frame().replace(/\s+/gu, " ")).toContain(
    "$1.00–$2.00 (standard, context unknown, cache writes unknown)",
  );
  fits(t.frame(), 60, 24);
});

const measured = "2026-07-29T12:34:56Z";
function allowance(limitId: string, usedPercent: number) {
  return {
    limitId,
    observedAt: "2026-07-29T13:15:07Z",
    primary: { usedPercent, windowMinutes: 300, resetsAt: null },
    secondary: null,
  };
}

test("independent allowance and usage timestamps survive timer redraw and resize", () => {
  let now = Date.parse(measured);
  let redraw!: () => void;
  using t = terminal(
    {
      showCost: true,
      clock: {
        ...fakeClock(() => now),
        setInterval(callback) {
          redraw = callback;
          return {} as NodeJS.Timeout;
        },
      },
    },
    60,
  );
  t.dashboard.setUsageObservation({
    tokensUpdatedAt: measured,
    accountRateLimits: [],
  });
  expect(t.frame()).not.toMatch(/^\s*(?:USAGE|LIMITS)\b/m);
  t.dashboard.setCost(fakeCost());
  now += 42 * 60_000;
  redraw();
  expect(t.frame().match(/12:34:56/g)).toHaveLength(1);
  expect(t.frame()).toMatch(/TIME\s+42:00/);
  expect(t.frame().replace(/\s+/gu, " ")).toContain("in-flight usage");
  fits(t.frame(), 60, 24);
  t.stream.columns = 80;
  t.stream.rows = 12;
  t.dashboard.setUsageObservation({
    tokensUpdatedAt: "2026-07-29T13:15:05Z",
    accountRateLimits: [
      {
        ...allowance("codex", 73),
        secondary: { usedPercent: 87, windowMinutes: 10080, resetsAt: null },
      },
    ],
  });
  expect(t.frame()).not.toContain("12:34:56");
  expect(t.frame()).toContain("13:15:05");
  expect(t.frame()).toContain("13:15:07");
  expect(t.frame()).toContain("5h 73% used, 7d 87% used");
  fits(t.frame(), 80, 12);
});

test("large allowance readings move to scrollable details without hiding the clock or budget", async () => {
  using t = terminal({ maxCostUsd: 20 }, 48, 16);
  const limits = Array.from({ length: 8 }, (_, i) =>
    allowance("pool-" + i, i + 11),
  );
  t.dashboard.setCost(fakeCost());
  t.dashboard.setUsageObservation({
    tokensUpdatedAt: measured,
    accountRateLimits: limits,
  });
  expect(t.frame()).toContain("Full readings in details");
  const budget = t.dashboard.requestBudgetIncrease(budgetRequest());
  fits(t.frame(), 48, 16);
  expect(t.frame()).toContain("BUDGET");
  expect(t.frame().split("\n").at(-1)).toMatch(/TIME.*Enter to apply/);
  t.send("\r");
  await expect(budget).resolves.toBeUndefined();
  t.send("d");
  t.dashboard.scroll(1);
  const reading = t.frame();
  expect(reading).toContain("pool-1");
  toolOutput(t.dashboard, "Background event");
  expect(t.frame()).toEqual(reading);
  t.send("\u001B[F");
  const pages = new Set<string>();
  while (!pages.has(t.frame())) {
    pages.add(t.frame());
    t.send("\u001B[5~");
  }
  const details = [...pages].join(" ").replace(/\s+/gu, " ");
  for (const limit of limits) {
    expect(details).toContain(limit.limitId);
    expect(details).toContain(limit.primary.usedPercent + "% used");
  }
});

test("Deep scans display ChatGPT allowances before tokens and use spare rows for activity", () => {
  using t = terminal({ mode: "deep" }, 80, 12);
  t.dashboard.setStage("inspecting files");
  t.dashboard.setFiles({
    phase: "preflight",
    filesCompleted: 0,
    filesTotal: 1258,
  });
  recordActions(t.dashboard, 6);
  expect(t.frame()).not.toMatch(/\b(?:FILES|STAGE|LIMITS)\b/);
  expect(t.frame()).toMatch(/finding-2.*finding-6/s);
  t.dashboard.setChatGptAuth(true);
  expect(t.frame()).toMatch(/allowance not reported/i);
  t.dashboard.setUsageObservation({
    tokensUpdatedAt: null,
    accountRateLimits: [allowance("codex", 73)],
  });
  expect(t.frame()).toMatch(/TOKENS\s+waiting for usage/);
  expect(t.frame()).not.toMatch(/\b(?:COST|USAGE)\b/);
  expect(t.frame()).toContain("73%");
  expect(t.frame()).toContain("13:15:07");
  fits(t.frame(), 80, 12);
});

function components(names: string[]): ComponentReceipt[] {
  return names.map((name, index) => ({
    id: String(index),
    name,
    paths: ["src"],
    status: "pending",
    outputDir: "/synthetic/results/" + index,
  }));
}

test("component costs distinguish unpriced usage from pending and priced scans", () => {
  const model = { model: "gpt-5.6-sol", reasoningEffort: "high" };
  using t = terminal({ presentation: "components", showCost: true, model });
  const receipts = components(["API", "Web"]);
  t.dashboard.setComponents(receipts);
  expect(t.frame()).toContain("waiting for usage");

  const measurement = measurementFromUsage(
    { input_tokens: 100, output_tokens: 1 },
    "unpriced-model",
  );
  for (const receipt of receipts)
    t.dashboard.updateComponent({ ...receipt, status: "started", measurement });
  expect(t.frame()).toMatch(/COST\s+unavailable/);
  expect(t.frame()).not.toContain("waiting for usage");
  t.send("\r");
  expect(t.frame()).toMatch(/COST\s+unavailable/);
  t.send("b");

  for (const [index, receipt] of receipts.entries()) {
    t.dashboard.recordComponentEvent({
      componentId: receipt.id,
      type: "cost",
      value: fakeCost(),
    });
    expect(t.frame()).toMatch(/COST\s+(?:at least )?\$/);
    expect(t.frame().includes("(partial)")).toBe(index === 0);
  }
});

test("a failed component without a measurement stops waiting for usage", () => {
  using t = terminal({ presentation: "components", showCost: true });
  const receipts = components(["API"]);
  t.dashboard.setComponents(receipts);
  t.dashboard.updateComponent({ ...receipts[0]!, status: "failed" });
  expect(t.frame()).toMatch(/COST\s+unavailable/);
});

test("concurrent components combine costs but isolate activity, session details and account usage", () => {
  using t = terminal({ presentation: "components", showCost: true }, 110, 20);
  const { dashboard, frame, send } = t;
  const receipts = components(["API", "Web", "Shared"]);
  const cost = fakeCost();
  dashboard.setComponents(receipts);
  for (const receipt of receipts.slice(0, 2))
    dashboard.updateComponent({ ...receipt, status: "started" });
  for (const [index, receipt] of receipts.slice(0, 2).entries()) {
    dashboard.recordComponentEvent(
      {
        componentId: receipt.id,
        type: "authentication",
        value: {
          method: "stored_credentials",
          credentialType: index === 0 ? "chatgpt" : "api_key",
          verified: false,
        },
      },
      "auto",
    );
    dashboard.recordComponentEvent({
      componentId: receipt.id,
      type: "progress",
      value: {
        phase: index === 0 ? "discovery" : "validation",
        filesCompleted: index,
        filesTotal: 10,
      },
    });
    dashboard.recordComponentEvent({
      componentId: receipt.id,
      type: "cost",
      value: {
        ...cost,
        estimatedUsd: index + 1,
        estimatedUsdRange: {
          min: index + 1,
          max: (index + 1) * 2,
          context: "unknown",
        },
      },
    });
    dashboard.recordComponentEvent({
      componentId: receipt.id,
      type: "activity",
      value: {
        id: "same-activity-id",
        kind: "message",
        status: "completed",
        description: `${receipt.name} only activity`,
        paths: [],
      },
    });
    dashboard.recordComponentEvent({
      componentId: receipt.id,
      type: "session",
      value: {
        threadId: receipt.id,
        parentThreadId: null,
        event: {
          type: "event_msg",
          payload: {
            type: "agent_message",
            message: `${receipt.name} session detail`,
          },
        },
      },
    });
  }
  expect(frame()).toContain("2 running · 1 queued");
  expect(frame()).toContain("validating findings");
  expect(frame()).toContain("—/10 files");
  expect(frame()).toContain("1/10 files");
  expect(frame()).toContain("$3.00–$6.00 (standard, context unknown");
  expect(frame()).toContain("component scans only");
  expect(frame()).toContain("before deduplication");
  expect(frame().split("\n")).toHaveLength(20);
  dashboard.recordComponentEvent({
    componentId: receipts[0]!.id,
    type: "usage-observation",
    value: {
      tokensUpdatedAt: "2026-07-29T12:34:56Z",
      accountRateLimits: [],
    },
  });
  send("\r");
  expect(frame()).toContain("API only activity");
  expect(frame()).toContain("10 in scope");
  expect(frame()).toContain("12:34:56");
  expect(frame()).toMatch(/ChatGPT allowance not reported/i);
  expect(frame()).not.toContain("Web only activity");
  expect(frame()).toContain("$1.00");
  send("d");
  expect(frame()).toContain("API session detail");
  expect(frame()).not.toContain("Web session detail");

  // Escape leaves the detail panel before the following down-arrow selects a peer.
  send("\u001B\u001B\u001B[", "B\r");
  expect(frame()).toContain("Web only activity");
  expect(frame()).not.toContain("API only activity");
  expect(frame()).not.toContain("12:34:56");
  expect(frame()).not.toContain("ChatGPT allowance");
  dashboard.updateComponent({
    ...receipts[0]!,
    status: "completed",
    findingCount: 1,
    scanId: "scan-api",
  });
  dashboard.showComponents("Combining duplicate findings");
  expect(frame()).toContain("1 complete · 1 running · 1 queued");
  expect(frame()).toContain("1 finding before deduplication");
  send("\u001B[A\rd");
  expect(frame()).toContain("Complete · 1 finding before deduplication");
  dashboard.finishComponents({
    total: 3,
    completed: 2,
    failed: 1,
    planPath: "/synthetic/plan.json",
    sourceFindingCount: 3,
    findingCount: 1,
    deduplication: {
      status: "failed",
      confirmedGroups: 1,
      uncertainPairs: 0,
    },
  });
  expect(frame()).toContain("3 findings → 1 group (matching failed)");
  expect(frame()).toContain("Finished with errors");

  send(escape, "\u0003");
  expect(t.interrupt).toHaveBeenCalledTimes(1);
});

test("component dashboard explains why the cost limit kept findings separate", () => {
  using t = terminal({ presentation: "components" }, 100, 14);
  t.dashboard.setComponents(components(["api", "ui"]));
  t.dashboard.finishComponents({
    total: 2,
    completed: 2,
    failed: 0,
    planPath: "/synthetic/plan.json",
    sourceFindingCount: 2,
    findingCount: 2,
    deduplication: { status: "skipped", confirmedGroups: 0, uncertainPairs: 0 },
  });
  expect(t.frame()).toContain(
    "2 findings → 2 groups (matching skipped under total cost limit)",
  );
});

test("component navigation pages through the viewport and opens the selected worker", () => {
  using t = terminal({ presentation: "components" }, 80, 14);
  const receipts = components(
    Array.from({ length: 20 }, (_, i) => "Component\u0085" + i),
  );
  t.dashboard.setComponents(receipts);
  t.dashboard.updateComponent({
    ...receipts[19]!,
    status: "failed",
    error: "Credential unavailable",
  });
  const pageSize = t.frame().match(/Component \d+/gu)!.length;
  expect(pageSize).toBeGreaterThan(1);
  for (const [key, index] of [
    ["\u001B[6~", pageSize],
    ["\u001B[6~", 2 * pageSize],
    ["\u001B[5~", pageSize],
    ["\u001B[A", pageSize - 1],
    ["\u001B[H", 0],
  ] as const) {
    t.send(key, "\r");
    expect(t.frame().match(/juice-shop  ·  Component (\d+)/u)?.[1]).toBe(
      String(index),
    );
    t.send("b");
  }
  t.send("\u001B[F");
  expect(t.frame()).toContain("Component 19");
  expect(t.frame()).not.toContain("Component 0 ");
  expect(t.frame()).toContain("Credential unavailable");
  fits(t.frame(), 80, 14);
  t.send("\r");
  expect(t.frame()).toContain("juice-shop  ·  Component 19");
  expect(t.frame()).not.toContain("COST");
  t.send(escape, ctrlC);
  expect(t.interrupt).toHaveBeenCalledTimes(1);
});

test("cost columns align across wide names, file counts, review counts and missing prices", () => {
  using t = terminal({ presentation: "components", showCost: true });
  const dashboard = t.dashboard;
  const receipts = components([
    "a".repeat(74),
    "界".repeat(37),
    "e\u0301".repeat(37),
    "unpriced",
  ]);
  dashboard.setComponents(receipts);
  for (const [index, receipt] of receipts.slice(0, -1).entries()) {
    if (index < 2) {
      dashboard.updateComponent({ ...receipt, status: "started" });
      dashboard.recordComponentEvent({
        componentId: receipt.id,
        type: "progress",
        value: {
          phase: "attack_path",
          filesCompleted: 2,
          filesTotal: 8,
          ...(index === 1 && {
            reviewItems: { completed: 1_234, total: 12_345 },
          }),
        },
      });
    }
    const max = index === 2 ? 1 : 12.34;
    dashboard.recordComponentEvent({
      componentId: receipt.id,
      type: "cost",

      value: {
        ...fakeCost(),
        estimatedUsd: 1,
        estimatedUsdRange: { min: 1, max, context: "unknown" },
      },
    });
  }
  for (const width of [80, 160]) {
    t.stream.columns = width;
    dashboard.showComponents("Reviewing components");
    const frame = t.frame();
    const lines = frame.split("\n");
    const header = lines.findIndex((line) =>
      /Status\s+Progress\s+Findings\s+Cost/u.test(line),
    );
    expect(header).toBeGreaterThanOrEqual(0);
    const rows = lines.slice(header + 1, header + 1 + receipts.length);
    expect(rows).toHaveLength(receipts.length);
    expect(rows[0]).toContain("2/8 files");
    expect(rows[1]).toContain("1,234/12,345 reviews");
    expect(rows[2]).toMatch(/Queued\s+—\s+—\s+\$1\.00(?:\s|$)/u);
    const column = (line: string, value: string) =>
      stringWidth(line.slice(0, line.lastIndexOf(value)));
    const costColumn = column(lines[header]!, "Cost");
    for (const row of rows.slice(0, 2)) expect(row).toContain("$1.00–$12.34");
    for (const row of rows.slice(0, -1)) {
      expect(column(row, "$1.00")).toBe(costColumn);
    }
    expect(column(rows.at(-1)!, "—")).toBe(costColumn);
  }
});

test("component cost rows identify partial amounts on narrow terminals", () => {
  using t = terminal({ presentation: "components", showCost: true }, 80);
  const receipts = components(["Backend", "Frontend"]);
  t.dashboard.setComponents(receipts);
  for (const [index, receipt] of receipts.entries()) {
    t.dashboard.updateComponent({
      ...receipt,
      status: "completed",
      measurement: {
        ...pricedMeasurement(),
        coverage: index === 0 ? "partial" : "complete",
        missingThreadCount: index === 0 ? 1 : 0,
      },
    });
  }
  const rows = t.frame().split("\n");
  expect(rows.find((row) => row.includes("Backend"))).toMatch(/partial.*\$/u);
  expect(rows.find((row) => row.includes("Frontend"))).not.toContain("partial");
});

test("keeps the budget value and cursor visible at 32 columns", async () => {
  using t = terminal({ maxCostUsd: 20 }, 32, 10);
  const response = t.dashboard.requestBudgetIncrease(budgetRequest());
  t.send("19.123456\r");
  expect(t.frame()).toContain("19.123456_");
  expect(t.frame()).toContain("above $20.00");
  t.send("\u0015", "9".repeat(40));
  expect(t.frame()).toContain("999_");
  t.send("\u0015", "121.50💰e\u0301", "\u007f");
  expect(t.frame()).toContain("USD: 121.50💰_");
  t.send("\b");
  fits(t.frame(), 32, 10);
  expect(t.frame()).toContain("USD: 121.50_");
  expect(t.frame()).toContain("Ctrl+C");
  t.send("\r");
  expect(await response).toBe(121.5);
});

test("small component dashboards preserve selection, status, findings and cost", () => {
  using t = terminal(
    { presentation: "components", showCost: true, maxTotalCostUsd: 60 },
    40,
    12,
  );
  const receipts = components(["API", "Web"]);
  t.dashboard.setComponents(receipts);
  t.dashboard.updateComponent({
    ...receipts[1]!,
    status: "completed",
    findingCount: 3,
    cost: {
      ...fakeCost(),
      estimatedUsd: 1,
      estimatedUsdRange: { min: 1, max: 12.987654321, context: "unknown" },
    },
  });
  t.send("\u001b[B");
  fits(t.frame(), 40, 12);
  for (const text of ["1 done", "Web", "Findings: 3", "Cost: $", "Ctrl+C"])
    expect(t.frame()).toContain(text);
  expect(t.frame()).toContain("$12.987654321");
  // The cost range still needs the stacked layout at a normal table width.
  t.stream.columns = 60;
  t.stream.rows = 24;
  t.dashboard.showComponents("Reviewing components");
  expect(t.frame()).toContain("$12.987654321");
});

test("publication displays findings progress and ignores scan-only input", () => {
  using t = terminal({ presentation: "publication" }, 100, 18);
  t.send("d");
  expect(t.frame()).toContain("PUBLISH  ·  juice-shop");
  expect(t.frame()).toContain("waiting for findings");
  expect(t.frame()).not.toMatch(/FILES|TOKENS|COST|DETAILS|d details/);
  t.dashboard.setPublicationProgress(2, 5);
  record(t.dashboard, "reasoning", "Preparing the next issue.", {
    kind: "reasoning",
  });
  expect(t.frame()).toContain("2 / 5 processed");
  expect(t.frame()).toContain("Preparing the next issue.");
  using verification = terminal({ presentation: "verification" });
  fits(verification.frame(), 80, 24);
});

function failingDashboardOutput(output: string[]) {
  return (chunk: string): boolean => {
    output.push(chunk);
    if (chunk.includes("\u001B[H")) {
      throw new Error("Dashboard rendering failed.");
    }
    return true;
  };
}

test.each(["render", "raw setup", "raw cleanup"])(
  "rolls back terminal state on %s failure",
  (failure) => {
    const input = new DashboardTestInput();
    const writes: string[] = [];
    const clearInterval = mock();
    input.setRawMode = (enabled) => {
      if (failure === "raw setup" || (!enabled && failure === "raw cleanup"))
        throw new Error(enabled ? "raw setup" : "raw cleanup");
      input.isRaw = enabled;
      return input;
    };
    const dashboard = createDashboard(
      { write: failingDashboardOutput(writes) },
      { input, clock: { ...fakeClock(), clearInterval } },
    );
    expect(() => dashboard.start()).toThrow(
      failure === "raw setup" ? "raw setup" : "rendering failed",
    );
    expect(input.listenerCount("data")).toBe(0);
    expect(writes.join("")).toContain("\u001B[?25h\u001B[?1049l");
    if (failure !== "raw setup") {
      expect(writes.join("")).toContain("\u001B[?1007l");
      expect(clearInterval).toHaveBeenCalled();
    }
    if (failure === "render") expect(input.isRaw).toBe(false);
  },
);

test("stopping restores the screen even if terminal input has closed", () => {
  using t = terminal();
  t.input.setRawMode = () => {
    throw new Error("closed input");
  };
  expect(() => t.dashboard.stop()).toThrow("closed input");
  expect(t.input.listenerCount("data")).toBe(0);
  expect(t.all()).toContain("\u001B[?1007l\u001B[?25h\u001B[?1049l");
});

test("a synchronous redraw failure lets later activity render", () => {
  using t = terminal();
  const write = t.stream.write;
  t.stream.write = () => {
    throw new Error("closed terminal");
  };
  t.dashboard.note("Temporary failure");
  t.stream.write = write;
  t.dashboard.note("Next event");
  expect(t.frame()).toMatch(/Temporary failure.*Next event/s);
});

test("keeps dashboard stream errors protected through a restart and the final write", async () => {
  let redraw: (() => void) | undefined;
  let failRedraw = false;
  const stream = new Writable({
    autoDestroy: false,
    write(_chunk, _encoding, callback) {
      if (failRedraw) {
        setImmediate(() => callback(new Error("Dashboard output failed.")));
      } else {
        callback();
      }
    },
  });
  const dashboard = new ScanDashboard(stream, {
    repository: "/synthetic/repository",
    clock: {
      ...fakeClock(),
      setInterval: (callback) => {
        redraw = callback;
        return {} as NodeJS.Timeout;
      },
    },
  });

  dashboard.start();
  dashboard.stop();
  dashboard.start();
  expect(stream.listenerCount("error")).toBe(1);
  const failure = new Promise<[Error, number]>((resolve) =>
    stream.once("error", (error) =>
      resolve([error, stream.listenerCount("error")]),
    ),
  );
  failRedraw = true;
  redraw?.();
  dashboard.stop();
  expect(stream.listenerCount("error")).toBe(2);

  await expect(failure).resolves.toEqual([
    new Error("Dashboard output failed."),
    1,
  ]);
  await new Promise<void>((resolve) => queueMicrotask(resolve));
  expect(stream.listenerCount("error")).toBe(0);
});

test("file counts become review counts when saved reviews arrive", () => {
  using t = terminal();
  const progress = { filesCompleted: 0, filesTotal: 1258 };
  t.dashboard.setFiles({ ...progress, phase: "discovery" });
  expect(t.frame()).toContain("1,258 in scope");
  t.dashboard.setStage("validating findings");
  t.dashboard.setFiles({
    ...progress,
    phase: "validation",
    reviewItems: { completed: 11, total: 13 },
  });
  expect(t.frame()).toContain("REVIEWS  11 / 13 completed");
  expect(t.frame()).not.toContain("FILES");
});

test("a completed inventory updates the first timestamp and keeps workers separate", () => {
  let now = STARTED_AT;
  using t = terminal({ clock: fakeClock(() => now) });
  record(t.dashboard, "one", "rg --files --hidden", {
    kind: "command",
    status: "running",
  });
  expect(t.frame()).toContain("◐ rg --files");
  now += 24_000;
  record(t.dashboard, "two", "git ls-files", { kind: "command" });
  record(t.dashboard, "two", "git ls-files", {
    kind: "command",
    paths: ["src/login.ts"],
  });
  record(t.dashboard, "worker", "rg --files --hidden", {
    kind: "command",
    worker: 1,
  });
  expect(t.frame()).toContain(
    "[09:41:00] ✓ git ls-files\n               src/login.ts",
  );
  expect(t.frame()).toContain("[09:41:24] ✓ worker 1 · rg --files --hidden");
  expect(t.frame().match(/rg --files/g)).toHaveLength(1);
  expect(t.frame()).toContain("00:24");
});

test("scrolling reveals rows within a long activity and across its boundary", () => {
  using t = terminal({}, 80, 11);
  const rows = () => t.frame().match(/row-\d+/gu);
  record(t.dashboard, "prior", "row-0");
  record(t.dashboard, "current", "row-1", {
    paths: ["row-2", "row-3", "row-4", "row-5", "row-6"],
  });
  expect(rows()).toEqual(["row-3", "row-4", "row-5", "row-6"]);
  t.dashboard.scroll(2);
  expect(rows()).toEqual(["row-1", "row-2", "row-3", "row-4"]);
  t.dashboard.scroll(2);
  expect(rows()).toEqual(["row-0", "row-1", "row-2", "row-3"]);
  t.stream.rows = 14;
  t.dashboard.setStage("Reviewing");
  expect(rows()).toHaveLength(7);
  expect(t.frame()).not.toContain("above live");
});

test("keyboard and trackpad navigate the same selectable history", () => {
  using t = terminal({}, 80, 14);
  recordActions(t.dashboard, 30);
  const frames = () => t.all().split("\u001B[H").length;
  const start = frames();
  t.send(Buffer.from("\u001B[A".repeat(6)));
  expect(t.frame()).toContain("6 lines above live");
  expect(t.frame()).not.toContain("finding-30");
  expect(frames()).toBe(start + 1);
  t.send("\u001B[B".repeat(4));
  expect(t.frame()).toContain("2 lines above live");
  expect(frames()).toBe(start + 2);
  t.send("\u001B[", "H");
  expect(t.frame()).toContain("finding-1 ");
  t.send(escape, "[F");
  expect(t.frame()).toContain("finding-30");
  t.send("\u0015");
  expect(t.frame()).toContain("3 lines above live");
  t.send("\u0004");
  expect(t.frame()).not.toContain("above live");
  t.send("\u001B[5", "~");
  expect(t.frame()).toContain("7 lines above live");
  t.send(escape, "[6~");
  expect(t.frame()).toContain("finding-30");
  t.send("\u001B\u001B[\u0003");
  expect(t.interrupt).toHaveBeenCalledTimes(1);
  expect(t.all()).toContain("\u001B[?1007h");
  expect(t.all()).not.toMatch(/\u001B\[\?100[06]h/);
});

test("a nested activity update preserves the scrolled viewport", () => {
  let update: (() => void) | undefined;
  const clock = fakeClock(() => {
    const callback = update;
    update = undefined;
    callback?.();
    return STARTED_AT;
  });
  using t = terminal({ clock }, 80, 15);
  for (let i = 1; i <= 20; i++) record(t.dashboard, String(i), `step ${i}`);
  t.dashboard.scroll(2);
  const before = t.frame();

  // The same activity grows while measuring its one-line replacement.
  update = () => record(t.dashboard, "17", "one\ntwo\nthree\nfour");
  record(t.dashboard, "17", "step 17");
  expect(t.frame()).toBe(before);
  t.dashboard.scroll(-2);
  expect(t.frame()).toContain("step 20");
});

test("returning to live while measuring activity preserves the newest rows", () => {
  using t = terminal({}, 80, 15);
  const readPath = mock(() => "last.ts");
  const paths = Object.defineProperty([], 0, { get: readPath });
  recordActions(t.dashboard, 19);
  record(t.dashboard, "last", "latest", { paths });
  t.dashboard.scroll(2);
  expect(t.frame()).toContain("above live");

  // Resizing rewraps the later activity when the older one grows.
  t.stream.columns = 90;
  readPath.mockImplementationOnce(() => {
    t.dashboard.scroll(-2);
    return "last.ts";
  });
  record(t.dashboard, "action-12", "one\ntwo\nthree\nfour");
  expect(t.frame()).toContain("last.ts");
  expect(t.frame()).not.toContain("above live");
});

test("keeps scrolled history in place once the oldest activity is dropped", () => {
  const stderr = capture(true);
  const input = new DashboardTestInput();
  const dashboard = createDashboard(
    { ...stderr.stream, columns: 80, rows: 14 },
    { input },
  );
  const visible = () =>
    stripVTControlCharacters(stderr.text().split("\u001B[H").at(-1)!).match(
      /finding-\d+/gu,
    );

  recordActions(dashboard, 2_000);
  const readPath = mock(() => "offscreen.ts");
  const paths = Object.defineProperty([], 0, { get: readPath });
  record(dashboard, "action-3", "waiting", { paths });
  dashboard.start();
  input.emit("data", "\u001B[A".repeat(6));
  const before = visible();
  expect(before).toContain("finding-1994");

  record(dashboard, "action-2001", "rg -n finding-2001 routes.ts", {
    kind: "command",
  });
  expect(visible()).toEqual(before);
  expect(
    stripVTControlCharacters(stderr.text().split("\u001B[H").at(-1)!),
  ).toContain("7 lines above live");

  // A worker finishes an old action above the viewport with a longer result.
  record(dashboard, "action-2", "finished", {
    kind: "command",
    paths: ["first.ts", "second.ts"],
  });
  expect(visible()).toEqual(before);
  expect(readPath).not.toHaveBeenCalled();

  // A streaming action below the viewport grows and then shrinks.
  for (const paths of [["third.ts", "fourth.ts"], []]) {
    record(dashboard, "action-2001", "finished", { kind: "command", paths });
    expect(visible()).toEqual(before);
  }
  input.emit("data", "\u001B[H");
  expect(stderr.text()).toContain("offscreen.ts");
  dashboard.stop();
});

test("session details merge duplicate descriptions in timestamp order and keep only visible payloads", () => {
  using t = terminal({ color: true }, 140);
  const dashboard = t.dashboard;
  t.send("d");
  for (const [seconds, type, payload] of [
    [
      2,
      "turn_context",
      { model: "gpt-5.6-sol", developer_instructions: "Check boundaries." },
    ],
    [0, "session_meta", { base_instructions: { text: "Inspect safely." } }],
    [1, "message", { role: "user", content: [{ text: "Find bugs." }] }],
    [
      3,
      "function_call",
      {
        name: "exec_command",
        arguments:
          "synthetic-secret `literal` **glob** \u001B[31mspoofed\u001B[0m\u0007",
      },
    ],
    [
      4,
      "function_call_output",
      {
        output: [
          {
            text: "result\nfunction inspect() {\n  if (input) {\n    return input;\n  }\n\n  return null;\n}",
          },
        ],
      },
    ],
    [5, "agent_reasoning", { text: "Inspect **critical** `db.raw(input)`." }],
    [
      5,
      "reasoning",
      {
        summary: [
          { text: "Inspect **critical** `db.raw(input)`." },
          { text: "New final detail." },
        ],
        encrypted_content: "never-display-encrypted-reasoning",
      },
    ],
    [6, "agent_message", { message: "Confirmed." }],
    [6, "message", { role: "assistant", content: [{ text: "Confirmed." }] }],
    [7, "token_count", {}],
    [8, "reasoning", { summary: [] }],
    [9, "agent_reasoning", { text: "   " }],
  ] as [number, string, Record<string, unknown>][]) {
    dashboard.recordDetails({
      threadId: "scan-thread",
      parentThreadId: null,
      event: {
        type: ["session_meta", "turn_context"].includes(type)
          ? type
          : type.startsWith("agent_") || type === "token_count"
            ? "event_msg"
            : "response_item",
        payload: { type, ...payload },
        timestamp: new Date(STARTED_AT + seconds * 1_000).toISOString(),
      },
    });
  }

  const frame = t.frame();
  for (const line of [
    "main · system: Inspect safely.",
    "main · user: Find bugs.",
    "main · context: gpt-5.6-sol · Check boundaries.",
    "main · tool exec_command: synthetic-secret `literal` **glob** spoofed",
    "main · result: result",
    "main · reasoning: Inspect critical db.raw(input).",
    "main · reasoning: New final detail.",
    "main · assistant: Confirmed.",
  ]) {
    expect(frame).toContain(line);
  }
  expect(frame.indexOf("main · system:")).toBeLessThan(
    frame.indexOf("main · context:"),
  );
  const continuation = " ".repeat("  [09:41:04] main · ".length);
  expect(frame).toContain(`${continuation}  if (input) {`);
  expect(frame).toContain(`\n${continuation}\n${continuation}  return null;`);
  expect(frame).not.toContain("main · token count");
  expect(frame.match(/main · reasoning:/gu)).toHaveLength(2);
  expect(frame.match(/Inspect critical db\.raw\(input\)\./gu)).toHaveLength(1);
  expect(frame.match(/Confirmed\./gu)).toHaveLength(1);

  expect(t.raw()).not.toContain("never-display-encrypted-reasoning");
});

test("session details order late worker replies within a millisecond and keep ties stable", () => {
  using t = terminal({}, 120, 18);
  t.send("d");
  toolOutput(t.dashboard, "later reply", 1, "2026-01-01T00:00:00.0000101Z");
  expect(t.frame()).toContain("later reply");
  toolOutput(
    t.dashboard,
    "earlier reply",
    2,
    "2026-01-01T01:00:00.000010+01:00",
  );
  toolOutput(t.dashboard, "tied reply", 1, "2026-01-01T00:00:00.000010000000Z");
  expect(t.frame().match(/(?:earlier|tied|later) reply/gu)).toEqual([
    "earlier reply",
    "tied reply",
    "later reply",
  ]);
});

test("unrenderable tool arguments leave later session details visible", () => {
  using t = terminal({}, 120, 14);
  const call = (args: unknown) =>
    t.dashboard.recordDetails({
      threadId: "synthetic-thread",
      parentThreadId: null,
      event: {
        type: "response_item",
        payload: { type: "function_call", name: "lookup", arguments: args },
      },
    });
  // Simulate a runtime stack overflow without relying on the engine's recursion limit.
  const nested = {
    toJSON() {
      throw new RangeError("stack exhausted");
    },
  };
  call(nested);
  call({ path: "src/main.ts" });
  toolOutput(t.dashboard, "Following reply");
  t.send("d");
  expect(t.frame()).toContain("tool lookup: arguments unavailable");
  expect(t.frame()).not.toContain("stack exhausted");
  expect(t.frame()).toContain('tool lookup: {"path":"src/main.ts"}');
  expect(t.frame()).toContain("Following reply");

  for (let i = 0; i < 10; i++) toolOutput(t.dashboard, "row " + i);
  t.dashboard.scroll(3);
  const visible = () => t.frame().match(/row \d+/gu);
  const before = visible();
  expect(before).toContain("row 6");
  call(nested);
  toolOutput(t.dashboard, "Latest reply");
  expect(visible()).toEqual(before);
  t.stream.columns = 90;
  t.send("\u001B[F");
  expect(t.frame()).toContain("Latest reply");
});

test("returning to live details during event capture keeps the newest result visible", () => {
  using t = terminal({}, 90, 10);
  for (let i = 0; i < 10; i++) toolOutput(t.dashboard, "row " + i);
  t.send("d");
  t.dashboard.scroll(3);
  expect(t.frame()).toContain("above live");

  t.dashboard.recordDetails({
    threadId: "synthetic-thread",
    parentThreadId: null,
    event: {
      type: "response_item",
      get timestamp() {
        t.dashboard.scroll(-3);
        return undefined;
      },
      payload: { type: "function_call_output", output: "Newest result" },
    },
  });
  t.dashboard.note("Background activity");
  expect(t.frame()).toContain("Newest result");
  expect(t.frame()).not.toContain("above live");
});

test("switching to Activity during a Details update keeps the selected Activity rows", () => {
  using t = terminal({}, 90, 10);
  recordActions(t.dashboard, 10);
  for (let i = 0; i < 10; i++) toolOutput(t.dashboard, "row " + i);
  t.send("d");
  t.dashboard.scroll(3);

  let switched = false;
  t.dashboard.recordDetails({
    threadId: "synthetic-thread",
    parentThreadId: null,
    event: {
      type: "response_item",
      get payload() {
        if (!switched) {
          switched = true;
          t.send("d");
          t.dashboard.scroll(3);
        }
        return { type: "function_call_output", output: "Newest result" };
      },
    },
  });

  expect(t.frame()).toContain("finding-7");
  t.dashboard.scroll(0);
  expect(t.frame()).toContain("3 lines above live");
});

test("scrolling and filtering details stays independent of live activity", () => {
  using t = terminal({}, 120, 14);
  const event = (text: string, worker?: number) =>
    t.dashboard.recordDetails({
      threadId: String(worker),
      parentThreadId: null,
      worker,
      event: {
        type: "event_msg",
        payload: { type: "agent_message", message: text },
      },
    });
  event("Worker one", 1);
  event("Main");
  event("Worker two", 2);
  for (let i = 0; i < 10; i++) event("trace " + i);
  t.send("d", "1");
  expect(t.frame()).toContain("Worker one");
  expect(t.frame()).not.toContain("Worker two");
  t.send("m");
  expect(t.frame()).toContain("trace 9");
  t.send("a", "\u001B[H");
  expect(t.frame()).toMatch(/Worker one.*Main.*Worker two/s);
  event("Live result\nsecond line");
  t.dashboard.note("Background activity");
  expect(t.frame()).toMatch(/Worker one.*Main.*Worker two/s);
  expect(t.frame()).not.toContain("Live result");
  t.send("d");
  expect(t.frame()).toContain("Background activity");
  expect(t.frame()).not.toContain("above live");
});

test("streamed reasoning updates in place without clipping the last sentence", () => {
  using t = terminal({}, 72, 45);
  const options = { kind: "reasoning" as const, worker: 2 };
  record(t.dashboard, "worker", "Initial thought", {
    ...options,
    status: "running",
  });
  record(
    t.dashboard,
    "worker",
    "Tracing the login route. ".repeat(45) + "Final tenant-isolation check.",
    options,
  );
  record(t.dashboard, "answer", "Finding confirmed", { worker: 2 });
  expect(t.frame()).not.toContain("Initial thought");
  expect(t.frame()).toMatch(
    /◦ worker 2.*Final\s+tenant-isolation check\..*● worker 2 · Finding confirmed/s,
  );
  expect(t.frame().match(/\[09:41:00\]/g)).toHaveLength(2);
});

test("numeric markup is restricted to message content, after a worker prefix", () => {
  using t = terminal({ color: true });
  record(
    t.dashboard,
    "one",
    "See `1` [09](https://example.test/report) `[2m`",
    {
      worker: 1,
    },
  );
  const raw = t.raw();
  expect(raw).toContain("\u001B[2m[09:41:00]\u001B[22m");
  const marked = raw
    .replaceAll("\u001B[2m1\u001B[22m", "<code>")
    .replaceAll(
      "\u001B]8;;https://example.test/report\u000709\u001B]8;;\u0007",
      "<link>",
    );
  expect(stripVTControlCharacters(marked).replace(/\s+/gu, " ")).toContain(
    "worker 1 · See <code> <link> [2m",
  );
  expect(raw).toContain("\u001B[2m[2m\u001B[22m");
});

test("Markdown fences preserve indentation with a single timestamp", () => {
  using t = terminal();
  record(
    t.dashboard,
    "code",
    "Found the query:\n```ts\n  const query = db.raw(input);\n    return query;\n```\nCheck its caller.",
  );
  expect(t.frame()).toContain(
    "Found the query:\n                 const query = db.raw(input);\n                   return query;\n               Check its caller.",
  );
  expect(t.frame().match(/\[09:41:00\]/gu)).toHaveLength(1);
});

test("only safe Markdown links outside inline code and commands become clickable", () => {
  using t = terminal({ color: false }, 120);
  const path = "/tmp/security reports/local.md";
  const remote = "https://example.test/report?token=synthetic";
  record(
    t.dashboard,
    "links",
    "Inspect `db.raw(  input  )` and `[literal](/tmp/example.md)`. [local](" +
      path +
      ") [remote](" +
      remote +
      ") [unsafe](javascript:alert) [control](/tmp/\u001B]2;spoof\u0007)",
  );
  expect(t.frame()).toContain(
    "db.raw(  input  ) and [literal](/tmp/example.md). local remote unsafe control",
  );
  expect(t.raw()).toContain(
    "\u001B]8;;" + pathToFileURL(path).href + "\u0007local\u001B]8;;\u0007",
  );
  expect(t.raw()).toContain(
    "\u001B]8;;" + remote + "\u0007remote\u001B]8;;\u0007",
  );
  expect(t.raw()).not.toMatch(/javascript:|spoof/);
  const command =
    "printf '`input` [literal](/tmp/example.md) client_secret= SYNTHETIC_SECRET_VALUE'";
  t.stream.columns = 50;
  record(t.dashboard, "command", command, { kind: "command" });
  expect(t.frame().replace(/\s+/gu, " ")).toContain(command);
  expect(t.raw()).not.toContain(pathToFileURL("/tmp/example.md").href);
});

test.each([false, true])(
  "a wrapped link stays clickable only on its own text (color=%s)",
  (color) => {
    using t = terminal({ color }, 32);
    record(
      t.dashboard,
      "links",
      "See [artifact reference](https://example.test/a) and [next](https://example.test/b)",
    );
    const links = () =>
      Array.from(
        t
          .raw()
          .matchAll(
            /\u001B\]8;;([^\u0007]+)\u0007([^\u001B]+)\u001B\]8;;\u0007/gu,
          ),
        (match) => [match[1], match[2]],
      );
    expect(links()).toEqual([
      ["https://example.test/a", "artifact"],
      ["https://example.test/a", "reference"],
      ["https://example.test/b", "next"],
    ]);
    fits(t.frame(), 32, 24);

    const repeated = "X".repeat(17);
    record(
      t.dashboard,
      "links",
      `\u001B[31m[Long label ${repeated}](https://example.test/a)\u001B[0m X ` +
        "[unsafe](https://example.test/\u001B[31mblocked)",
    );
    expect(links()).toEqual([
      ["https://example.test/a", "Long label"],
      ["https://example.test/a", repeated],
    ]);
    expect(t.frame()).toContain("X unsafe");
    fits(t.frame(), 32, 24);

    record(
      t.dashboard,
      "links",
      "\u001B]2;title [hidden](https://example.test/hidden)\u0007ordinary",
    );
    expect(links()).toEqual([]);
    expect(t.frame()).toContain("ordinary");
    expect(t.raw()).not.toContain("hidden");

    record(
      t.dashboard,
      "links",
      "\u001B]!!!before\u001B[31mafter\u001B[0m\u0007\u0085 [link](https://example.test/a)",
    );
    expect(links()).toEqual([["https://example.test/a", "link"]]);
    expect(t.frame()).toContain("beforeafter");
  },
);

test("link labels cannot select text inside an earlier hyperlink target", () => {
  using t = terminal({ color: true });
  record(
    t.dashboard,
    "links",
    "See [source](https://example.test/report) and [report](https://example.test/view).",
  );
  expect(t.raw()).toContain(
    "\u001B]8;;https://example.test/report\u0007source\u001B]8;;\u0007 and " +
      "\u001B]8;;https://example.test/view\u0007report\u001B]8;;\u0007",
  );
});

test.each([false, true])(
  "repeated link labels keep their own destinations across rows (color=%s)",
  (color) => {
    using t = terminal({ color }, 48);
    record(
      t.dashboard,
      "links",
      "See report and [report](https://example.test/a) then the other [report](https://example.test/b).",
    );
    expect(t.raw()).toContain(
      "See report and \u001B]8;;https://example.test/a\u0007report\u001B]8;;\u0007",
    );
    expect(t.raw()).toContain(
      "\u001B]8;;https://example.test/b\u0007report\u001B]8;;\u0007.",
    );
  },
);

test("milestones and warnings stay distinguishable with and without color", () => {
  for (const color of [true, false]) {
    using t = terminal({ color });
    t.dashboard.note("Started reviewing files");
    t.dashboard.note("Preflight: worker delegation unavailable.");
    expect(t.frame()).toContain("◆ Started reviewing files");
    expect(t.frame()).toContain("▲ Preflight: worker delegation unavailable.");
    if (color) {
      expect(t.raw()).toContain("\u001B[32m◆");
      expect(t.raw()).toContain("\u001B[33m▲");
    } else expect(t.raw()).not.toMatch(/\u001B\[[\d;]*m/u);
  }
});

test.each(["complete", "partial", "missing"] as const)(
  "unstarted components preserve %s cost coverage for dispatched scans",
  (coverage) => {
    using t = terminal({ presentation: "components", showCost: true }, 110, 20);
    const receipts = components(["API", "Web", "Shared"]);
    t.dashboard.setComponents(receipts);
    t.dashboard.updateComponent({
      ...receipts[0]!,
      status: "completed",
      cost: fakeCost(),
    });
    t.dashboard.updateComponent({
      ...receipts[1]!,
      status: "failed",
      notStarted: true,
    });
    t.dashboard.updateComponent({
      ...receipts[2]!,
      status: coverage === "complete" ? "completed" : "failed",
      measurement:
        coverage === "missing"
          ? undefined
          : {
              ...pricedMeasurement(),
              coverage,
              missingThreadCount: coverage === "partial" ? 1 : 0,
            },
    });
    expect(t.frame()).toContain("Not started");
    const cost = t
      .frame()
      .split("\n")
      .find((line) => line.includes("COST"));
    expect(cost).toMatch(/COST\s+(?:at least )?\$/);
    expect(cost?.includes("(partial)")).toBe(coverage !== "complete");
  },
);

test("a late earlier worker event does not move the scrolled Details viewport", () => {
  using t = terminal({}, 100, 10);
  const event = (second: number, label: string, worker = 1) =>
    toolOutput(
      t.dashboard,
      label,
      worker,
      new Date(STARTED_AT + second * 1_000).toISOString(),
    );
  for (let i = 0; i < 12; i++) event(i * 2, "row " + i);
  t.send("d");
  t.dashboard.scroll(3);
  const visible = () => t.frame().match(/row \d+/gu);
  const before = visible();
  expect(before).toContain("row 6");
  // A worker's older output arrives after the user has scrolled back.
  event(1, "late earlier worker output\nsecond line", 2);
  expect(visible()).toEqual(before);
  // An out-of-order event below the viewport also keeps the same anchor.
  event(19, "late later worker output", 2);
  expect(visible()).toEqual(before);
  // So does a normal append at the end.
  event(23, "late newest worker output", 2);
  expect(visible()).toEqual(before);
  t.send("\u001B[F");
  expect(t.frame()).toContain("late newest worker output");
  t.send("1");
  t.dashboard.scroll(3);
  const filtered = visible();
  event(3, "hidden worker output", 2);
  expect(visible()).toEqual(filtered);
  event(5, "visible worker output", 1);
  expect(visible()).toEqual(filtered);

  event(24, "wrapped ".repeat(100));
  t.stream.columns = 64;
  t.send("\u001B[F");
  t.dashboard.scroll(2);
  const wrapped = t.frame();
  expect(wrapped).toContain("wrapped");
  event(7, "earlier after resize");
  expect(t.frame()).toEqual(wrapped);

  // A terminal layout callback can return to live during row measurement.
  const width = mock(() => 64).mockImplementationOnce(() => {
    t.send("\u001B[F");
    return 64;
  });
  Object.defineProperty(t.stream, "columns", { get: width });
  event(25, "live output");
  expect(t.frame()).toContain("live output");
  expect(t.frame()).not.toContain("above live");
});
