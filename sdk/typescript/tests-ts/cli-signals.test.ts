import { describe, expect, test, mock } from "bun:test";
import { ScanInterruptedError } from "../src/errors.js";
import {
  FakeSignals,
  dependencies,
  fakeResult,
  fakeSecurity,
} from "./cli-fixtures.js";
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

  test.each([
    ["SIGINT", 500, 130, 1000],
    ["SIGTERM", 100, 143, 0],
  ] as const)(
    "forces %s after %i ms and removes both listeners before exit",
    async (last, delay, exit, start) => {
      const signals = new FakeSignals();
      let elapsed = 0;
      const deps = dependencies({
        signals,
        onRun() {
          signals.emit("SIGINT");
          if (last === "SIGINT") {
            elapsed = 499;
            signals.emit("SIGINT");
          }
          elapsed = delay;
          signals.emit(last);
        },
      });
      deps.now = () => start + elapsed;
      const writes: string[] = [];
      deps.writeSynchronously = (_stream, value) => {
        writes.push(value);
        if (last === "SIGTERM") throw new Error("terminal unavailable");
      };
      const forced: { signal: string; elapsed: number; listeners: number }[] =
        [];
      deps.forceExit = (signal) =>
        forced.push({
          signal,
          elapsed,
          listeners:
            (signals.listeners.get("SIGINT")?.size ?? 0) +
            (signals.listeners.get("SIGTERM")?.size ?? 0),
        });
      const { stderr } = await expectCliExit(exit, ["scan", "."], deps, {
        stderr: true,
      });
      expect(forced).toEqual([{ signal: last, elapsed: delay, listeners: 0 }]);
      expect(writes).toEqual(["\u001B[?25h"]);
      expect(stderr).toContain("\u001B[?25h");
    },
  );
});
