import { describe, expect, test } from "bun:test";
import {
  DeduplicationReviewError,
  OutputDirectoryNotEmptyError,
  OutputInsideProtectedRootError,
  ScanCostLimitExceededError,
  ScanInterruptedError,
  abortReason,
  errorMessage,
} from "../src/errors.js";

describe("error messages", () => {
  test("keeps the caller's cancellation reason and supplies an AbortError if missing", () => {
    const reason = new Error("Canceled by the caller");
    expect(abortReason(AbortSignal.abort(reason))).toBe(reason);
    expect(abortReason(AbortSignal.abort(0))).toBe(0);
    const fallback = abortReason(AbortSignal.abort(null));
    expect(fallback).toBeInstanceOf(DOMException);
    expect(fallback).toMatchObject({
      name: "AbortError",
      message: "The operation was aborted.",
    });
  });

  test("only recommends archiving where it is supported", () => {
    const scan = new OutputDirectoryNotEmptyError("/reports");
    expect(scan.message).toContain(
      "Scan output directory is not empty: /reports",
    );
    expect(scan.message).toContain("--archive-existing");
    for (const operation of ["policy", "component"] as const) {
      const error = new OutputDirectoryNotEmptyError("/reports", operation);
      expect(error.message.toLowerCase()).toContain(
        `${operation} output directory is not empty: /reports`,
      );
      expect(error.message).toContain("new or empty directory");
      expect(error.message).not.toContain("--archive-existing");
    }
  });

  test("identifies both overlapping paths and how to relocate scan state", () => {
    const error = new OutputInsideProtectedRootError(
      "/data",
      "/data/repo",
      "state",
    );
    expect(error.message).toContain("cannot contain");
    expect(error.message).toMatch(/Resolved path:\s+\/data\n/);
    expect(error.message).toContain("Protected root: /data/repo");
    expect(error.message).toContain("CODEX_SECURITY_STATE_DIR");
    expect(error.message).toContain("stateDirectory");
  });

  test("identifies a failed review without claiming the findings changed", () => {
    const error = new DeduplicationReviewError({
      stage: "screening",
      model: "synthetic",
      category: "transport",
      attempts: 1,
      reason: "Disconnected",
    });
    expect(error.message).toContain("Findings are unchanged");
    expect(error.message).toContain("Disconnected");
  });

  test("preserves public error names, causes, and recovery details", () => {
    const cause = new Error("synthetic cause");
    const output = new OutputInsideProtectedRootError("/scan", "/repository");
    expect(output).toMatchObject({
      name: "OutputInsideProtectedRootError",
      outputDirectory: "/scan",
      protectedRoot: "/repository",
      pathKind: "output",
    });
    expect(output.message).toContain("/scan");
    expect(output.message).toContain("Scan output directory must be outside");
    expect(output.message).not.toContain("CODEX_SECURITY_STATE_DIR");
    expect(
      new OutputInsideProtectedRootError("/runtime", "/repository", "runtime")
        .pathKind,
    ).toBe("runtime");
    expect(
      new ScanInterruptedError("stopped", "/scan", { cause }),
    ).toMatchObject({
      name: "ScanInterruptedError",
      message: "stopped",
      scanDir: "/scan",
      cause,
    });
    const cost = {
      model: "synthetic",
      inputTokens: 1,
      cachedInputTokens: 0,
      cacheWriteInputTokens: 0,
      outputTokens: 1,
      estimatedUsd: 2,
    };
    const limit = new ScanCostLimitExceededError(1, cost, "/scan");
    expect(limit).toBeInstanceOf(ScanInterruptedError);
    expect(limit).toMatchObject({
      name: "ScanCostLimitExceededError",
      maxCostUsd: 1,
      cost,
      scanDir: "/scan",
    });
    expect(limit.message).not.toContain("partial");
    expect(limit.message).toContain("$1.00");
    expect(limit.message).toContain("short-context budget baseline $2.00");
    expect(limit.message).toContain(
      "legacy estimate, context unknown); scan output directory: /scan",
    );
    const partial = new ScanCostLimitExceededError(1, cost, "/scan", false);
    expect(partial.cost).toBe(cost);
    expect(partial.message).toContain("partial, total unknown");
    expect(partial.message).toContain("scan output directory: /scan");
  });

  test("keeps diagnostic text verbatim from an Error or thrown string", () => {
    const message =
      "  token=SYNTHETIC_TOKEN\nAuthorization: Bearer sk-proj-SYNTHETIC_KEY_123 · 雪  ";
    expect(errorMessage(new Error(message))).toBe(message);
    expect(errorMessage(message)).toBe(message);
    expect(errorMessage(null)).toBe("null");
  });
});
