import { workbenchPath, installedPlugin } from "./support/commands.ts";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";
import { readJson, writeJson } from "./support/json.ts";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { rm } from "node:fs/promises";
import path from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { applicationRoot, buildServer } from "./build-server.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

const exec = promisify(execFile);
const pluginRoot = installedPlugin;

test("streamed SQLite rows survive garbage collection between reads", async () => {
  const source = new URL("../src/workbench/sqlite-rows.ts", import.meta.url);
  await exec(process.execPath, [
    "--experimental-strip-types",
    "--expose-gc",
    "--input-type=module",
    "--eval",
    `
      import assert from "node:assert/strict";
      import { DatabaseSync } from "node:sqlite";
      import { iterateRows } from ${JSON.stringify(source.href)};
      const database = new DatabaseSync(":memory:");
      const rows = iterateRows(database.prepare("SELECT ? AS n UNION ALL SELECT ?"), [1, 2]);
      assert.equal(rows.next().value.n, 1);
      global.gc();
      assert.equal(rows.next().value.n, 2);
      assert.equal(rows.next().done, true);
      database.close();
    `,
  ]);
});

await test("returns an accepted 50-finding Unicode page through the MCP subprocess", async (t) => {
  const root = await temporaryDirectory("codex-security-large-findings-");
  const client = new Client({
    name: "large-findings-fixture",
    version: "1.0.0",
  });
  try {
    const {
      state,
      request,
      targetPath: target,
      command,
    } = await createWorkbenchFixture(t);
    const { scan } = await command("start-prompt-only-scan", {
      ...request,
      mode: "standard",
    });
    const { scanId, scanDir, contract } = scan;
    const {
      findings: [template],
    } = await readJson(pluginRoot, "examples/completed-scan/findings.json");
    const findings = Array.from({ length: 50 }, (_, index) => ({
      ...template,
      identity: {
        ...template.identity,
        anchor: "synthetic-large-page-" + index,
      },
      locations: Array.from({ length: 8 }, (_, location) => ({
        // JSON-escaped POSIX path bytes keep the page above the original 4 MiB transport limit.
        path: [
          "é",
          ...Array(16).fill('"'.repeat(230)),
          "fixture-" + index + "-" + location + ".ts",
        ].join("/"),
        startLine: 1,
        endLine: 1,
        role: "sink",
      })),
    }));
    await writeJson(path.join(scanDir, "scan-manifest.json"), {
      scan: {
        target: { kind: contract.target.allowedKinds[0] },
        mode: "repository",
        scope: { includePaths: ["."], excludePaths: [] },
        reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
      },
    });
    await writeJson(path.join(scanDir, "findings.json"), { findings });
    await command("complete-scan", { scanId });
    const environment = {
      ...process.env,
      CODEX_SECURITY_PLUGIN_ROOT: installedPlugin,
      CODEX_SECURITY_STATE_DIR: state,
      CODEX_HOME: path.join(root, "home"),
    };
    for (const limit of [20, 50]) {
      const { stdout } = await exec(
        process.execPath,
        [
          workbenchPath,
          "list-findings",
          "--scan-id",
          scanId,
          "--limit",
          String(limit),
        ],
        { env: environment, maxBuffer: Infinity },
      );
      assert.equal(JSON.parse(stdout).findingsPage.findings.length, limit);
      assert.equal(
        Buffer.byteLength(stdout) > 4 * 1024 * 1024,
        limit === 50,
        String(Buffer.byteLength(stdout)),
      );
    }

    const bundle = path.join(root, "server.cjs");
    await buildServer(bundle, {
      define: {
        __dirname: JSON.stringify(applicationRoot),
        "import.meta.url": "__filename",
      },
    });
    const env = Object.fromEntries(
      Object.entries(environment).filter(
        (entry): entry is [string, string] => entry[1] !== undefined,
      ),
    );
    await client.connect(
      new StdioClientTransport({
        command: process.execPath,
        args: [bundle, "--stdio"],
        cwd: target,
        env,
      }),
    );
    for (const limit of [20, 50]) {
      const result = await client.callTool({
        name: "list_codex_security_findings",
        arguments: { scanId, limit },
      });
      assert.notEqual(result.isError, true, JSON.stringify(result));
      const { findingsPage: page } = result.structuredContent as {
        findingsPage: { findings: unknown[]; limit: number };
      };
      assert.equal(page.findings.length, limit);
      assert.equal(page.limit, limit);
    }
  } finally {
    await client.close();
    await rm(root, { recursive: true, force: true });
  }
});
