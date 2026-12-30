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
import { expectCliExit } from "./support/cli-expect.js";

describe("CLI signals", () => {
  test("maps Ctrl-C and SIGTERM to conventional exits and preserves the output location", async () => {
    for (const [signal, expectedExit, phrase] of [
      ["SIGINT", 130, "Scan canceled by Ctrl-C."],
      ["SIGTERM", 143, "Scan terminated by SIGTERM."],
    ] as const) {
      const signals = new FakeSignals();
      const onInterrupt = mock();
      const { stdout, stderr } = await expectCliExit(
        expectedExit,
        ["scan", "."],
        dependencies({
          signals,
          onRun: () => signals.emit(signal),
          onInterrupt,
        }),
      );
      expect(stdout).toBe("");
      expect(stderr).toContain(phrase);
      expect(stderr).toContain("Output directory: /tmp/scan");
      expect(onInterrupt).toHaveBeenCalled();
      expect(signals.listeners.get(signal)?.size).toBe(0);
    }
  });

  test("cancels runtime preparation when a signal arrives", async () => {
    const signals = new FakeSignals();
    const deps = dependencies({ signals });
    deps.createSecurity = () =>
      fakeSecurity(async (_repository, options) => {
        signals.emit("SIGINT");
        const signal = (options as { signal?: AbortSignal }).signal;
        expect(signal?.aborted).toBe(true);
        throw new DOMException("aborted", "AbortError");
      });
    const { stdout, stderr } = await expectCliExit(130, ["scan", "."], deps);
    expect(stdout).toBe("");
    expect(stderr).toContain("Scan canceled by Ctrl-C.");
    expect(stderr).not.toMatch(/output directory|partial output/i);
  });

  test("uses the SDK output directory when archive registration is interrupted", async () => {
    const scanDir = "/tmp/pending-registration";
    const signals = new FakeSignals();
    const deps = dependencies({ signals });
    deps.createSecurity = () =>
      fakeSecurity(async () => {
        signals.emit("SIGINT");
        throw new ScanInterruptedError("Scan interrupted", scanDir);
      });
    const { stdout, stderr } = await expectCliExit(
      130,
      [
        "scan",
        ".",
        "--archive-existing",
        "--output-dir",
        "pending-registration",
      ],
      deps,
    );
    expect(stdout).toBe("");
    expect(stderr).toContain(`Output directory: ${scanDir}`);
    expect(stderr).not.toContain("scans show");
  });

  test("retains completed scan output when SIGTERM interrupts validation", async () => {
    const signals = new FakeSignals();
    const result = fakeResult();
    const { stdout, stderr } = await expectCliExit(
      143,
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
    expect(stderr).toContain("Validation interrupted.");
    expect(stdout).toContain(
      "validation:\n  status: failed\n  findings: 0\n  exitCode: 143",
    );
    expect(stdout).toContain(result.scanDir);
  });

  test("preserves signals received during client cleanup", async () => {
    const signals = new FakeSignals();
    const { stdout, stderr } = await expectCliExit(
      143,
      ["scan", "."],
      dependencies({
        signals,
        onClose: () => signals.emit("SIGTERM"),
      }),
    );
    expect(stdout).toBe("");
    expect(stderr).toContain("Scan terminated by SIGTERM.");
    expect(signals.listeners.get("SIGTERM")?.size).toBe(0);
  });

  test("forces exit at 500 ms from the first interrupt and ignores delivery at 499 ms", async () => {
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

    const { stderr } = await expectCliExit(130, ["scan", "."], deps, {
      stderr: true,
    });
    expect(forced).toEqual([{ signal: "SIGINT", at: 1500, listeners: 0 }]);
    expect(synchronousWrites).toEqual(["\u001B[?25h"]);
    expect(stderr).toContain("\u001B[?25h");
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
