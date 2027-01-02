import { expect, test } from "bun:test";
import { packageSmokeTimeouts } from "../scripts/package-smoke-timeouts.mjs";

test.each([
  ["darwin", 120_000, 120_000],
  ["linux", 120_000, 120_000],
  ["win32", 180_000, 600_000],
] as const)(
  "allows installation, ordinary checks, a jittered Deep Scan retry and cleanup on %s",
  (platform, command, install) => {
    const timeouts = packageSmokeTimeouts(platform);
    expect(timeouts.commandTimeoutMs).toBe(command);
    expect(timeouts.installTimeoutMs).toBe(install);
    // The first retry takes up to 78 seconds (60 seconds plus 30% jitter).
    expect(timeouts.deepScanTimeoutMs).toBeGreaterThanOrEqual(command + 78_000);
    expect(timeouts.processTimeoutMs).toBeGreaterThan(
      install + command + timeouts.deepScanTimeoutMs,
    );
  },
);

test("the installed smoke uses its host's install budget", () => {
  expect(packageSmokeTimeouts().installTimeoutMs).toBe(
    process.platform === "win32" ? 600_000 : 120_000,
  );
});
