import { test } from "bun:test";
import { runMcpTests } from "./support/mcp-tests.js";

// Source-scope scenarios exercise many native Git commands on Windows.
test(
  "source-scope capture, finding previews, and upgrades",
  () => runMcpTests("source-scopes-fixture.ts", 180_000),
  180_000,
);
