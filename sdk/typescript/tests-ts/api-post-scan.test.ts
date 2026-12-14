import { hash } from "node:crypto";
import {
  chmod,
  cp,
  mkdir,
  readFile,
  rename,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import type { TurnOptions } from "@openai/codex-sdk";
import { afterEach, describe, expect, spyOn, test } from "bun:test";
import {
  OutputDirectoryError,
  ScanInterruptedError,
  type ScanOptions,
} from "../src/index.js";
import * as runtime from "../src/runtime.js";
import { writeThreatModel } from "../src/artifact-export.js";
import { copyCompletedScan, PLUGIN_ROOT } from "./plugin-root.js";
import { TestClient } from "./support/api-client.js";
import {
  codexFactory,
  completedEvents,
  completedTurn,
  failedPostScanEvents,
  preparedRuntime,
  scanRuntimeDependencies,
} from "./support/api-events.js";
import { PYTHON } from "./support/security-policy.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import {
  completedMessage,
  writeSessionEvents,
} from "./support/usage-rollout.js";

const { cleanup, temporaryDirectory } = createApiTestFixtures();
afterEach(cleanup);

const binaryArtifact = "artifacts/worker.bin";
const model = { summary: "Saved component boundaries." };

async function prepareArtifacts(root: string) {
  const scanDir = await copyCompletedScan(root);
  const bytes = Buffer.from([0, 255, 10, 1]);
  await mkdir(join(scanDir, "artifacts"), { recursive: true });
  await writeFile(join(scanDir, binaryArtifact), bytes);
  const manifestPath = join(scanDir, "scan-manifest.json");
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  manifest.scan.threatModel = model;
  manifest.scan.artifacts.push({
    path: binaryArtifact,
    sha256: hash("sha256", bytes),
    mediaType: "application/octet-stream",
  });
  await writeFile(manifestPath, JSON.stringify(manifest));
  await writeThreatModel(scanDir, {
    pluginRoot: PLUGIN_ROOT,
    pythonPath: PYTHON,
  });
}

async function* successfulFollowUp() {
  yield completedMessage("follow-up", "Follow-up complete.");
  yield completedTurn({ input_tokens: 1000, output_tokens: 100 });
}

async function runPostScan(
  root: string,
  mutate: (scanDir: string) => Promise<void>,
  {
    end = "failure",
    onMeasurement,
    pluginRoot = PLUGIN_ROOT,
  }: {
    end?: "success" | "failure" | "cancel" | "close";
    pluginRoot?: string;
    onMeasurement?: ScanOptions["onMeasurement"];
  } = {},
) {
  const repository = join(root, "repository");
  const codexHome = join(root, "codex-home");
  const scanDir = join(root, "scan");
  await mkdir(repository);
  await mkdir(codexHome);
  await mkdir(scanDir, { mode: 0o700 });
  const prepared = preparedRuntime(codexHome);
  prepared.plugin = {
    ...prepared.plugin,
    pluginRoot,
    installedRoot: pluginRoot,
  };
  const programs: TurnOptions["cyberAccessProgram"][] = [];
  let mutated = false;
  const controller = new AbortController();
  const config = pluginRoot === PLUGIN_ROOT ? {} : { pluginPath: pluginRoot };
  await using client: TestClient = new TestClient(config, {
    ...scanRuntimeDependencies(codexHome, scanDir),
    prepareRuntime: async () => prepared,
    resolvePluginPython: async () => PYTHON,
    prepareScanArtifactRestorer: runtime.prepareScanArtifactRestorer,
    createCodex: codexFactory(async (_input: string, options: TurnOptions) => {
      programs.push(options.cyberAccessProgram);
      if (programs.length === 1) {
        await prepareArtifacts(root);
        return { events: completedEvents() };
      }
      await mutate(scanDir);
      mutated = true;
      if (end === "cancel") controller.abort();
      // Closing waits for this turn to finish. The disposer awaits it below.
      if (end === "close") void client.close();
      return {
        events:
          end === "failure" ? failedPostScanEvents() : successfulFollowUp(),
      };
    }, "thread-1"),
  });
  const warnings: string[] = [];
  const result = await client.run(repository, {
    signal: controller.signal,
    onMeasurement,
    onWarning: (warning) => warnings.push(warning),
    postScanPrompt: "Draft confirmed fixes.",
    cyberAccessProgram: "daybreak_blue",
  });
  // A follow-up exception becomes a warning, including a failed fixture mutation.
  expect(mutated).toBe(true);
  if (end === "failure")
    expect(warnings).toContainEqual(
      expect.stringContaining(
        "Could not run post-scan instructions: Could not draft fixes.",
      ),
    );
  expect(programs).toEqual(["daybreak_blue", "daybreak_blue"]);
  return result;
}

describe("completed scan follow-up instructions", () => {
  test.each(["removed", "rewritten", "updated model", "unchanged"])(
    "refreshes the model path after a successful follow-up leaves the document %s",
    async (change) => {
      const root = await temporaryDirectory();
      const artifact = join(root, "scan", "threatmodel.md");
      using python = spyOn(runtime, "resolvePluginPython");
      const result = await runPostScan(
        root,
        async (scanDir) => {
          if (change === "removed") await rm(artifact);
          if (change === "rewritten")
            await writeFile(artifact, "# Unrelated replacement\n");
          if (change === "updated model") {
            const manifestPath = join(scanDir, "scan-manifest.json");
            const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
            manifest.scan.threatModel = {
              summary: "Updated component boundaries.",
            };
            await writeFile(manifestPath, JSON.stringify(manifest));
            await writeThreatModel(scanDir, { pluginRoot: PLUGIN_ROOT });
            expect(await readFile(artifact, "utf8")).toContain(
              "Updated component boundaries.",
            );
          }
          python.mockClear();
        },
        { end: "success" },
      );
      if (process.platform === "linux" || process.platform === "darwin")
        expect(python).not.toHaveBeenCalled();
      else expect(python).toHaveBeenCalled();
      expect(result.threatModelPath).toBe(
        change === "unchanged" ? artifact : null,
      );
      expect(result.threatModel).toEqual(model);
      expect(result.turnResult.finalResponse).toBe("scan complete");
      expect(result.turnResult.usage).toMatchObject({ input_tokens: 10 });
      expect(result.cost?.inputTokens).toBe(10);
    },
  );

  test.each(["failure", "cancel", "close"] as const)(
    "restores altered artifacts and preserves unchanged files after follow-up %s",
    async (end) => {
      const root = await temporaryDirectory();
      const files = [
        "scan-manifest.json",
        "report.md",
        "findings.json",
        "threatmodel.md",
        binaryArtifact,
      ];
      const originals = new Map<string, Buffer<ArrayBuffer>>();
      const coverage = join(root, "scan", "coverage.json");
      let tokenCoverage: string | undefined;
      let before!: { dev: number; ino: number; mtimeMs: number };
      const run = runPostScan(
        root,
        async (scanDir) => {
          before = await stat(coverage);
          for (const name of files)
            originals.set(name, await readFile(join(scanDir, name)));
          await writeFile(join(scanDir, "scan-manifest.json"), "{partial");
          await rm(join(scanDir, "report.md"));
          await rm(join(scanDir, "findings.json"));
          await writeFile(join(scanDir, "findings.json"), "{invalid");
          await writeFile(
            join(scanDir, "threatmodel.md"),
            "# Incorrect replacement\n",
          );
          if (end === "cancel")
            await writeSessionEvents(join(root, "codex-home"), "thread-1", [
              { type: "event_msg", payload: { type: "turn_aborted" } },
            ]);
          await rm(join(scanDir, "artifacts"), { recursive: true });
        },
        { end, onMeasurement: (value) => (tokenCoverage = value.coverage) },
      );
      const scanDir = join(root, "scan");
      if (end === "cancel")
        await expect(run).rejects.toBeInstanceOf(ScanInterruptedError);
      else if (end === "close") await expect(run).rejects.toThrow("closed");
      else {
        const result = await run;
        expect(result.scanDir).toBe(scanDir);
        expect(result.threatModelPath).toBe(join(scanDir, "threatmodel.md"));
      }
      expect(tokenCoverage).toBe("complete");
      for (const name of files)
        expect(await readFile(join(scanDir, name)), name).toEqual(
          originals.get(name)!,
        );
      expect(await stat(coverage)).toMatchObject({
        dev: before.dev,
        ino: before.ino,
        mtimeMs: before.mtimeMs,
      });
    },
  );

  test("uses the SDK-owned writer when a custom plugin leaves a damaged report", async () => {
    const root = await temporaryDirectory();
    const pluginRoot = join(root, "selected-plugin");
    await cp(PLUGIN_ROOT, pluginRoot, { recursive: true });
    await writeFile(
      join(pluginRoot, "scripts", "finalize_scan_contract.py"),
      "raise RuntimeError('selected plugin helper must not run')\n",
    );
    using python = spyOn(runtime, "resolvePluginPython");
    const report = join(root, "scan", "report.md");
    await runPostScan(
      root,
      async () => {
        python.mockClear();
        await writeFile(report, "# Incomplete draft\n");
        if (process.platform !== "win32") await chmod(report, 0);
      },
      { pluginRoot },
    );
    expect(await readFile(report, "utf8")).toBe("# Scan report\n");
    expect(python).toHaveBeenCalled();
    for (const [options] of python.mock.calls)
      expect(options).toMatchObject({
        configuredPath: PYTHON,
        protectedRoot: join(root, "repository"),
      });
  });

  test("reports an unsafe artifact parent even when the follow-up is canceled", async () => {
    const root = await temporaryDirectory();
    const outside = join(root, "outside");
    await mkdir(outside);
    const target = join(outside, "worker.bin");
    await writeFile(target, "untouched");
    await expect(
      runPostScan(
        root,
        async (scanDir) => {
          const parent = join(scanDir, "artifacts");
          await rename(parent, join(scanDir, "moved-artifacts"));
          await symlink(outside, parent, "junction");
        },
        { end: "cancel" },
      ),
    ).rejects.toBeInstanceOf(OutputDirectoryError);
    expect(await readFile(target, "utf8")).toBe("untouched");
  });

  test("rejects a scan root replaced after restoration setup", async () => {
    const root = await temporaryDirectory();
    const manifest = join(root, "scan", "scan-manifest.json");
    await expect(
      runPostScan(root, async (scanDir) => {
        await rename(scanDir, join(root, "moved-scan"));
        await mkdir(scanDir, { mode: 0o700 });
        await writeFile(manifest, "untouched");
      }),
    ).rejects.toBeInstanceOf(OutputDirectoryError);
    expect(await readFile(manifest, "utf8")).toBe("untouched");
  });
});

test.skipIf(process.platform !== "linux")(
  "after writer preflight, recovery skips Python when the saved bytes match",
  async () => {
    const root = await temporaryDirectory();
    const python = join(root, "python");
    await symlink(PYTHON, python);
    const restorer = await runtime.prepareScanArtifactRestorer(
      { python, pluginRoot: PLUGIN_ROOT, environment: {} },
      root,
    );
    await rm(python);
    const bytes = Buffer.alloc(128 * 1024 + 1, 0xff);
    await writeFile(join(root, "notes.bin"), bytes);
    await restorer.restore("notes.bin", bytes);

    bytes[bytes.length - 1] = 0;
    await expect(restorer.restore("notes.bin", bytes)).rejects.toBeInstanceOf(
      OutputDirectoryError,
    );
  },
);
