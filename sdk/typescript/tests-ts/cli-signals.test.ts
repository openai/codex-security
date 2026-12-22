import { describe, expect, test, mock } from "bun:test";
import { main } from "../src/cli.js";
import { ScanInterruptedError } from "../src/errors.js";
import {
  FakeSignals,
  capture,
  dependencies,
  fakeResult,
  fakeSecurity,
} from "./cli-fixtures.js";
import { throwing } from "./support/errors.js";
import { createCliTest } from "./support/cli-run.js";

describe("CLI signals", () => {
  test("maps Ctrl-C and SIGTERM to conventional exits and preserves the output location", async () => {
    for (const [signal, expectedExit, phrase] of [
      ["SIGINT", 130, "Scan canceled by Ctrl-C."],
      ["SIGTERM", 143, "Scan terminated by SIGTERM."],
    ] as const) {
      const { stdout, stderr, runCli } = createCliTest(main);

      const signals = new FakeSignals();
      const onInterrupt = mock();
      const exit = await runCli(
        ["scan", "."],
        dependencies({
          signals,
          onRun: () => signals.emit(signal),
          onInterrupt,
        }),
      );
      expect(exit).toBe(expectedExit);
      expect(stdout.text()).toBe("");
      expect(stderr.text()).toContain(phrase);
      expect(stderr.text()).toContain("Output directory: /tmp/scan");
      expect(onInterrupt).toHaveBeenCalled();
      expect(signals.listeners.get(signal)?.size).toBe(0);
    }
  });

  test("cancels runtime preparation when a signal arrives", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const signals = new FakeSignals();
    const deps = dependencies({ signals });
    deps.createSecurity = () =>
      fakeSecurity(async (_repository, options) => {
        signals.emit("SIGINT");
        const signal = (options as { signal?: AbortSignal }).signal;
        expect(signal?.aborted).toBe(true);
        throw new DOMException("aborted", "AbortError");
      });
    expect(await runCli(["scan", "."], deps)).toBe(130);
    expect(stdout.text()).toBe("");
    expect(stderr.text()).toContain("Scan canceled by Ctrl-C.");
    expect(stderr.text()).not.toMatch(/output directory|partial output/i);
  });

  test("uses the SDK output directory when archive registration is interrupted", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);
    const scanDir = "/tmp/pending-registration";
    const signals = new FakeSignals();
    const deps = dependencies({ signals });
    deps.createSecurity = () =>
      fakeSecurity(async () => {
        signals.emit("SIGINT");
        throw new ScanInterruptedError("Scan interrupted", scanDir);
      });
    expect(
      await runCli(
        [
          "scan",
          ".",
          "--archive-existing",
          "--output-dir",
          "pending-registration",
        ],
        deps,
      ),
    ).toBe(130);
    expect(stdout.text()).toBe("");
    expect(stderr.text()).toContain(`Output directory: ${scanDir}`);
    expect(stderr.text()).not.toContain("scans show");
  });

  test("retains completed scan output when SIGTERM interrupts validation", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);
    const signals = new FakeSignals();
    const result = fakeResult();
    const exit = await runCli(
      ["scan", ".", "--validate"],
      dependencies({
        currentDirectory: process.cwd(),
        result,
        signals,
        onWorkbench: () => {
          signals.emit("SIGTERM");
          return { scan: { targetPath: process.cwd() } };
        },
      }),
    );
    expect(exit).toBe(143);
    expect(stderr.text()).toContain("Validation interrupted.");
    expect(stdout.text()).toContain(
      "validation:\n  status: failed\n  findings: 0\n  exitCode: 143",
    );
    expect(stdout.text()).toContain(result.scanDir);
  });

  test("preserves signals received during client cleanup", async () => {
    const { stdout, stderr, runCli } = createCliTest(main);

    const signals = new FakeSignals();
    const exit = await runCli(
      ["scan", "."],
      dependencies({
        signals,
        onClose: () => signals.emit("SIGTERM"),
      }),
    );
    expect(exit).toBe(143);
    expect(stdout.text()).toBe("");
    expect(stderr.text()).toContain("Scan terminated by SIGTERM.");
    expect(signals.listeners.get("SIGTERM")?.size).toBe(0);
  });

  test("forces exit at 500 ms from the first interrupt and ignores delivery at 499 ms", async () => {
    const { stderr, runCli } = createCliTest(main, { stderr: true });

    const signals = new FakeSignals();
    const forced: { signal: string; at: number; listeners: number }[] = [];
    const synchronousWrites: string[] = [];
    let now = 1000;
    const deps = dependencies({ signals });
    deps.now = () => now;
    deps.writeSynchronously = (_stream, value) => synchronousWrites.push(value);
    deps.forceExit = (signal) =>
      forced.push({
        signal,
        at: now,
        listeners:
          (signals.listeners.get("SIGINT")?.size ?? 0) +
          (signals.listeners.get("SIGTERM")?.size ?? 0),
      });
    deps.createSecurity = () =>
      fakeSecurity(async () => {
        signals.emit("SIGINT");
        now = 1499;
        signals.emit("SIGINT");
        now = 1500;
        signals.emit("SIGINT");
        return fakeResult();
      });

    expect(await runCli(["scan", "."], deps)).toBe(130);
    expect(forced).toEqual([{ signal: "SIGINT", at: 1500, listeners: 0 }]);
    expect(synchronousWrites).toEqual(["\u001B[?25h"]);
    expect(stderr.text()).toContain("\u001B[?25h");
  });

  test("forces exit for a different signal within the debounce window even if terminal restoration fails", async () => {
    const signals = new FakeSignals();
    const forced: string[] = [];
    let now = 0;
    const deps = dependencies({ signals });
    deps.now = () => now;
    deps.writeSynchronously = throwing("terminal unavailable");
    deps.forceExit = (signal) => forced.push(signal);
    deps.createSecurity = () =>
      fakeSecurity(async () => {
        signals.emit("SIGINT");
        now = 100;
        signals.emit("SIGTERM");
        return fakeResult();
      });

    await main(["scan", "."], capture().stream, capture(true).stream, deps);
    expect(forced).toEqual(["SIGTERM"]);
  });
});
