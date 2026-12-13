import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { test } from "bun:test";

const fixture = fileURLToPath(
  new URL(
    "../../../plugins/codex-security/mcp-app/tests/source-scopes-fixture.ts",
    import.meta.url,
  ),
);

// Source-scope scenarios exercise many native Git commands on Windows.
test("source-scope capture, finding previews, and upgrades", () => {
  execFileSync(
    "node",
    [
      "--experimental-strip-types",
      "--test-reporter=spec",
      "--test-reporter-destination=stderr",
      fixture,
    ],
    { stdio: "pipe" },
  );
}, 180_000);
