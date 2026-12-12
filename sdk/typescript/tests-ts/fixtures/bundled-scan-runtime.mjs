import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { mkdir, writeFile, readFile, lstat, symlink } from "node:fs/promises";
import { join } from "node:path";
import { CodexSecurity } from "../../src/api.ts";
import { importScan } from "../../src/import-scan.ts";
import {
  resolvePluginPython,
  resolveScanPython,
  runWorkbench,
} from "../../src/runtime.ts";

const [root, pluginRoot, sourcePath] = process.argv.slice(2);
const home = join(root, "home"),
  bin = join(root, "bin"),
  repository = join(root, "repository");
for (const path of [home, bin, repository]) await mkdir(path);
await symlink("/usr/bin/git", join(bin, "git"));
const environment = {
  HOME: home,
  XDG_CACHE_HOME: home,
  CODEX_HOME: home,
  CODEX_SECURITY_STATE_DIR: join(root, "state"),
  PATH: bin,
  CODEX_CLI_PATH: process.execPath,
};
const source = await readFile(sourcePath);
const importedDir = join(root, "imported");
const retained = join(importedDir, "artifacts/import/source.json");
const imported = await importScan(
  { format: "json", sourcePath, outputDir: importedDir },
  {
    environment,
    runWorkbench: async (options, args, input) => {
      if (args[0] === "prepare-scan-completion") {
        await writeFile(retained, "changed");
        await assert.rejects(
          runWorkbench(options, args, input),
          /retained import source has changed/,
        );
        await writeFile(retained, source);
      }
      return runWorkbench(options, args, input);
    },
  },
);
const { scan } = imported.manifest;
assert.equal(scan.status, "completed");
assert.equal(imported.findings.findings.length, 1);
assert.equal(
  scan.artifacts.find((row) => row.path === "artifacts/import/source.json")
    .sha256,
  hash("sha256", source),
);

await writeFile(
  join(repository, "python3"),
  '#!/bin/sh\nprintf bad > "$0.called"\n',
  { mode: 0o700 },
);
environment.PATH = repository + ":" + bin;
const options = { environment, protectedRoot: repository };
await assert.rejects(resolvePluginPython(options), /no usable interpreter/);
await assert.rejects(
  resolveScanPython({ ...options, configuredPath: "python3" }, pluginRoot),
);
await assert.rejects(
  resolveScanPython(
    { ...options, environment: { ...environment, PYTHON: "python3" } },
    pluginRoot,
  ),
);
await assert.rejects(
  resolveScanPython(options, repository),
  /no usable interpreter/,
);
const python = await resolveScanPython(options, pluginRoot);
await assert.rejects(
  runWorkbench({ python, pluginRoot, environment }, ["unsupported"]),
  /requires a trusted Python/,
);

const metadata = JSON.parse(
  await readFile(join(pluginRoot, ".codex-plugin/plugin.json"), "utf8"),
);
async function* fakeTurn(dir) {
  yield { type: "thread.started", thread_id: "test" };
  yield { type: "turn.started" };
  await writeFile(join(dir, "findings.json"), JSON.stringify({ findings: [] }));
  await writeFile(
    join(dir, "scan-manifest.json"),
    JSON.stringify({
      scan: {
        target: { kind: "directory_snapshot" },
        reviewState: { surfaces: [], explicitExclusions: [], deferred: [] },
      },
    }),
  );
  yield {
    type: "item.completed",
    item: { id: "1", type: "agent_message", text: "Scan complete." },
  };
  yield {
    type: "turn.completed",
    usage: { input_tokens: 10, cached_input_tokens: 0, output_tokens: 1 },
  };
}
let launched = false;
const outputDir = join(root, "scan");
const client = new CodexSecurity(
  {},
  {
    environment,
    prepareRuntime: async () => ({
      credentialsAvailable: true,
      environment,
      codexHome: home,
      plugin: {
        ...metadata,
        pluginRoot,
        installedRoot: pluginRoot,
        marketplaceRoot: pluginRoot,
        marketplaceName: "codex-security-sdk",
      },
    }),
    probeCodexSandbox: async () => {},
    createOperationTelemetry: () => null,
    createCodex: ({ env }) => {
      assert.equal(env.PYTHON, python);
      assert.equal(env.CODEX_SECURITY_PYTHON_COMMAND, python);
      launched = true;
      return {
        startThread: () => ({
          id: null,
          runStreamed: async () => ({ events: fakeTurn(outputDir) }),
        }),
      };
    },
  },
  { surface: "sdk" },
);
try {
  const result = await client.run(repository, { mode: "standard", outputDir });
  assert.ok(launched);
  assert.equal(result.manifest.scan.status, "completed");
} finally {
  await client.close();
}
await assert.rejects(lstat(join(repository, "python3.called")), {
  code: "ENOENT",
});
