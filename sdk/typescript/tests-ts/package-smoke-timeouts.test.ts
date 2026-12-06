import { expect, test } from "bun:test";
import { packageSmokeTimeouts } from "../scripts/package-smoke-timeouts.mjs";

test("slow Windows installs have their own ten-minute budget", () => {
  expect(packageSmokeTimeouts("win32")).toMatchObject({
    installTimeoutMs: 600_000,
    commandTimeoutMs: 180_000,
  });
  expect(packageSmokeTimeouts("linux").commandTimeoutMs).toBe(120_000);
});

test("the package check can finish installation, verification and a delayed Deep Scan retry", () => {
  const {
    installTimeoutMs,
    commandTimeoutMs,
    deepScanTimeoutMs,
    processTimeoutMs,
  } = packageSmokeTimeouts();
  // The deliberate retry waits a minute with up to 30% jitter.
  expect(deepScanTimeoutMs).toBeGreaterThanOrEqual(commandTimeoutMs + 78_000);
  expect(processTimeoutMs).toBeGreaterThan(
    installTimeoutMs + commandTimeoutMs + deepScanTimeoutMs,
  );
});
