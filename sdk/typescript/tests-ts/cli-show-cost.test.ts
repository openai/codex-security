import { expect, test } from "bun:test";
import { main } from "../src/cli.js";
import {
  ScanResult,
  type ScanOptions,
  type ScanTokenUsage,
} from "../src/index.js";
import {
  dependencies,
  fakeResult,
  fakeSecurity,
  savedRecipe,
} from "./cli-fixtures.js";
import { expectCliExit } from "./support/cli-expect.js";
import { createCliTest, captureCli } from "./support/cli-run.js";

const result = fakeResult([], "complete", {
  input_tokens: 1250,
  cached_input_tokens: 200,
  output_tokens: 30,
});

test.each([false, true])("scan cost visibility with TTY %p", async (tty) => {
  for (const costFlags of [
    [],
    ["--show-cost"],
    ["--show-cost=false", "--max-cost", "20"],
  ]) {
    const { stdout, stderr: text } = await expectCliExit(
      0,
      ["scan", ".", ...costFlags, ...(tty ? [] : ["--json"])],
      dependencies({
        result,
        costUpdates: [result.cost!],
      }),
      { stderr: tty },
    );
    const showCost = costFlags.length > 0;
    expect(text.includes("COST")).toBe(showCost);
    expect(text).toContain("1,280 total");
    const progress = text.split("REPORT")[0]!;
    expect(progress.includes("$0.00625")).toBe(showCost);
    if (!tty) expect(JSON.parse(stdout)).toEqual(result.toJSON());
  }
});

test.each(["resume", "rerun"])(
  "scans %s uses the display flag and saved cost limit",
  async (command) => {
    for (const [flags, maxCostUsd, showCost] of [
      [[], undefined, false],
      [["--show-cost"], undefined, true],
      [[], 20, true],
    ] as const) {
      const { stderr } = await expectCliExit(
        0,
        ["scans", command, "scan-original", ...flags],
        dependencies({
          result,
          costUpdates: [result.cost!],
          onWorkbench: () => ({
            ...savedRecipe(),
            scanDir: "/tmp/scan",
            recipe: {
              ...savedRecipe().recipe,
              ...(maxCostUsd === undefined ? {} : { maxCostUsd }),
            },
          }),
        }),
      );
      expect(stderr.includes("$0.00625")).toBe(showCost);
    }
  },
);

test.each([false, true])(
  "missing pricing follows cost visibility: %j",
  async (showCost) => {
    const stderr = captureCli(main, "stderr");
    expect(
      await stderr.run(
        ["scan", ...(showCost ? ["--show-cost"] : [])],
        dependencies(),
      ),
    ).toBe(0);
    expect(
      stderr.text().includes("unavailable (model pricing or usage missing)"),
    ).toBe(showCost);
  },
);

const observedUsage: ScanTokenUsage = {
  input_tokens: 1250,
  cached_input_tokens: 200,
  cache_write_input_tokens: 0,
  cache_write_input_tokens_reported: false,
  output_tokens: 30,
  reasoning_output_tokens: 0,
  total_tokens: 1280,
};

test.each([
  [0, false],
  [25, false],
  [0, true],
  [180, undefined],
] as const)(
  "verbose cost updates show cache writes (%i, reported: %p)",
  async (writes, reported) => {
    const scan = fakeResult([], "complete", {
      input_tokens: 200,
      cached_input_tokens: 20,
      cache_write_input_tokens: writes,
      cache_write_input_tokens_reported: reported,
      output_tokens: 0,
    });
    const { stdout, stderr, runCli } = createCliTest(main);
    expect(
      await runCli(
        ["scan", "--verbose", "--json"],
        dependencies({ result: scan, costUpdates: [scan.cost!] }),
      ),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toEqual(scan.toJSON());
    const update = stderr
      .text()
      .split("\n")
      .find((line) => line.includes("debug: cost.updated "));
    expect(update).toContain(
      `input_tokens=200 cached_input_tokens=20 cache_write_input_tokens=${writes} `,
    );
    expect(update).toContain(
      `cache_write_input_tokens_reported=${reported ?? true}`,
    );
    expect(stderr.text()).not.toContain("estimated_usd=");
    expect(stderr.text()).not.toContain("cost_estimate=");
  },
);

test("headless scan reports account limits independently of token receipts", async () => {
  const { stdout, stderr, runCli } = createCliTest(main);
  const deps = dependencies();
  deps.createSecurity = () =>
    fakeSecurity(async (_repository, options = {}) => {
      options.onAuthentication?.({
        method: "stored_credentials",
        credentialType: "chatgpt",
        verified: false,
      });
      options.onScanStarted?.();
      expect(stderr.text()).toContain("ChatGPT allowance not reported");
      const accountRateLimits = [
        {
          limitId: "codex",
          observedAt: "2026-01-01T14:02:00.000Z",
          primary: null,
          secondary: { usedPercent: 87, windowMinutes: 10080, resetsAt: null },
        },
      ];
      await options.onUsageObservation?.({
        tokensUpdatedAt: null,
        accountRateLimits,
      });
      expect(stderr.text()).toContain("7d 87% used");
      expect(stderr.text()).not.toContain("Last usage report");
      options.onUsageObservation?.({
        tokensUpdatedAt: "2026-01-01T14:03:00.000Z",
        accountRateLimits,
      });
      await options.onUsage?.(observedUsage);
      options.onScanStarted?.();
      const progress = stderr.text().trim().split("\n").at(-1)!;
      expect(progress).toContain("1,280 total");
      expect(progress).toContain("14:03:00 UTC");
      expect(progress).toContain("in-flight");
      expect(progress).toContain("14:02:00 UTC");
      expect(progress).not.toContain("$");
      // A worker can report zero tokens, changing the measurement but not the total.
      const receipt = options.onUsageObservation?.({
        tokensUpdatedAt: "2026-01-01T14:04:00.000Z",
        accountRateLimits,
      });
      options.onMeasurement?.(
        measurement({ ...observedUsage }, false, "complete"),
      );
      await receipt;
      expect(stderr.text()).toContain("14:04:00 UTC");
      return result;
    });
  const code = await runCli(["scan", ".", "--headless", "--json"], deps);
  expect(code, stderr.text()).toBe(0);
  expect(JSON.parse(stdout.text())).toEqual(result.toJSON());
});

const increasedUsage = {
  ...observedUsage,
  input_tokens: 1350,
  total_tokens: 1380,
};
const measurement = (
  usage: ScanTokenUsage,
  priced: boolean,
  coverage: "partial" | "complete",
) => ({
  usage,
  cost: priced ? fakeResult([], "complete", usage).cost : null,
  coverage,
  observedAt: "2026-01-01T00:00:00Z",
  threadCount: 2,
  missingThreadCount: coverage === "partial" ? 1 : 0,
});

async function runProgress(
  observe: (options: ScanOptions, text: () => string) => Promise<void>,
  finalResult = result,
  flags: readonly string[] = ["--show-cost"],
) {
  const { stderr, runCli } = createCliTest(main);
  const deps = dependencies();
  deps.createSecurity = () =>
    fakeSecurity(async (_repository, options = {}) => {
      options.onScanStarted?.();
      await observe(options, stderr.text);
      return finalResult;
    });
  expect(await runCli(["scan", ...flags], deps), stderr.text()).toBe(0);
  return stderr.text();
}

test("shows live unpriced usage and retains the final token total", async () => {
  const unpriced = new ScanResult({
    ...result,
    turnResult: {
      ...result.turnResult,
      model: "synthetic-unpriced-model",
      usage: observedUsage,
    },
  });
  expect(unpriced.cost).toBeNull();
  const output = await runProgress(
    async (options, text) => {
      await options.onUsage?.(observedUsage);
      expect(text()).toContain("1,280 total");
      expect(text()).toContain("Usage report time unavailable");
    },
    unpriced,
    [],
  );
  expect(output.split("REPORT")[1]).toContain("1,280 total");
});

test.each([true, false])(
  "refreshes successive partial totals (priced: %p)",
  async (priced) => {
    await runProgress(async (options, text) => {
      let previousCost: string | undefined;
      for (const [usage, total] of [
        [observedUsage, "1,280"],
        [increasedUsage, "1,380"],
      ] as const) {
        const start = text().length;
        await options.onMeasurement?.(measurement(usage, priced, "partial"));
        const update = text().slice(start);
        expect(update).toContain(`${total} total (partial)`);
        const cost = update.split(" | Cost: ")[1];
        if (priced) {
          expect(cost).toContain("(partial)");
          expect(cost).not.toBe(previousCost);
          previousCost = cost;
        } else expect(cost).toBeUndefined();
      }
      expect(text().match(/Usage is partial/g)).toHaveLength(1);
    });
  },
);

test.each([
  { priced: false, changed: false },
  { priced: false, changed: true },
  { priced: true, changed: false },
  { priced: true, changed: true },
])(
  "redraws once on coverage recovery (priced: $priced, totals changed: $changed)",
  async ({ priced, changed }) => {
    await runProgress(async (options, text) => {
      const initial = measurement(observedUsage, priced, "complete");
      const measured = options.onMeasurement?.(initial);
      const firstUsage = options.onUsage?.(observedUsage);
      if (initial.cost) options.onCost?.(initial.cost);
      await Promise.all([measured, firstUsage]);
      await options.onMeasurement?.(
        measurement(observedUsage, priced, "partial"),
      );
      expect(text()).toContain("1,280 total (partial)");
      const start = text().length;
      const recovered = measurement(
        changed ? increasedUsage : observedUsage,
        priced,
        "complete",
      );
      // A poll can recover provenance even if no legacy total changed.
      const observed = options.onMeasurement?.(recovered);
      const usage = changed ? options.onUsage?.(recovered.usage) : undefined;
      if (recovered.cost) options.onCost?.(recovered.cost);
      await Promise.all([observed, usage]);
      const update = text().slice(start);
      expect(update).toContain(changed ? "1,380 total" : "1,280 total");
      expect(update).not.toContain("(partial)");
      expect(update.match(/Running scan/g)).toHaveLength(1);
    });
  },
);

test.each([
  { flags: ["--show-cost"], deferred: false, overBudget: false },
  { flags: ["--max-cost", "20"], deferred: true, overBudget: false },
  { flags: ["--max-cost", "0.001"], deferred: true, overBudget: true },
])(
  "pairs usage with cost before redrawing progress for $flags",
  async ({ flags, deferred, overBudget }) => {
    await runProgress(
      async (options, text) => {
        const start = text().length;
        await options.onMeasurement?.(
          measurement(observedUsage, true, "complete"),
        );
        expect(text().length).toBe(start);
        const usage = () => options.onUsage?.(observedUsage);
        const cost = () => options.onCost?.(result.cost!);
        if (deferred)
          await Promise.all([
            Promise.resolve().then(usage),
            Promise.resolve().then(cost),
          ]);
        else await Promise.all([usage(), cost()]);
        const update = text().slice(start);
        expect(update).toContain("$0.00625");
        expect(update.match(/Running scan/g) ?? []).toHaveLength(
          overBudget ? 0 : 1,
        );
      },
      result,
      flags,
    );
  },
);

test.each([
  { priced: true, showCost: true },
  { priced: false, showCost: true },
  { priced: true, showCost: false },
])(
  "keeps partial usage in the final report (priced: $priced, showCost: $showCost)",
  async ({ priced, showCost }) => {
    const output = await runProgress(
      async (options) => {
        await options.onMeasurement?.(
          measurement(observedUsage, priced, "complete"),
        );
        await options.onMeasurement?.(
          measurement(increasedUsage, priced, "partial"),
        );
      },
      fakeResult(),
      showCost ? ["--show-cost"] : [],
    );
    const summary = output.split("REPORT")[1]!;
    expect(summary).toContain("1,380 subtotal");
    expect(summary).not.toContain("1,280 total");
    expect(summary).toContain("total unknown");
    expect(summary.includes("COST")).toBe(showCost);
    if (showCost) {
      expect(summary).toMatch(
        priced ? /COST.*\$.*partial/ : /COST.*unavailable/,
      );
    } else expect(summary).not.toContain("$");
  },
);

test("clears a stale subtotal when the last measurement is unavailable", async () => {
  const output = await runProgress(async (options) => {
    const partial = measurement(observedUsage, true, "partial");
    await options.onMeasurement?.(partial);
    await options.onMeasurement?.({
      ...partial,
      coverage: "unavailable",
      usage: null,
      cost: null,
    });
  }, fakeResult());
  const summary = output.split("REPORT")[1]!;
  expect(summary).not.toContain("1,280");
  expect(summary).not.toContain("$");
  expect(summary).toMatch(/COST.*unavailable/);
});
