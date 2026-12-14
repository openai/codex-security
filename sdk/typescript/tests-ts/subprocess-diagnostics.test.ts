import { describe, expect, test } from "bun:test";
import { spawnDiagnostics } from "./support/subprocess-diagnostics.js";

describe("subprocess diagnostics", () => {
  test("includes status, signal, error, stderr and stdout", () => {
    const message = spawnDiagnostics("helper", {
      status: null,
      signal: "SIGKILL",
      error: new Error("spawn ENOMEM"),
      stdout: "partial output",
      stderr: "boom",
    });
    expect(message).toContain("status: null");
    expect(message).toContain("signal: 'SIGKILL'");
    expect(message).toContain("spawn ENOMEM");
    expect(message).toContain("stderr: 'boom'");
    expect(message).toContain("stdout: 'partial output'");
  });

  test("marks missing fields and clips oversized output", () => {
    const message = spawnDiagnostics("helper", {
      status: 9,
      signal: null,
      stderr: "x".repeat(10_000),
    });
    expect(message).toContain("status: 9");
    expect(message).toContain("error: <none>");
    expect(message).toContain("stdout: <none>");
    expect(message).toContain("chars total");
    expect(message.length).toBeLessThan(6_000);
  });
});
