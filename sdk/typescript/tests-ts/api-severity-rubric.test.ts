import { hash } from "node:crypto";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, spyOn, test } from "bun:test";
import { runWorkbench } from "../src/runtime.js";
import { bundledSeverityRubric } from "../src/severity-rubric.js";
import { TestClient } from "./support/api-client.js";
import { codexFactory, preparedRuntime } from "./support/api-events.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { useTestPython } from "./support/python.js";

const pythonExecutable = useTestPython();

const { temporaryDirectory, cleanup } = createApiTestFixtures();
afterEach(cleanup);

test.each([
  ["standard", "bundled"],
  ["deep", "remote"],
  ["standard", "custom file"],
] as const)(
  "%s workflow keeps its %s rubric across an interrupted scan and retry",
  async (mode, source) => {
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const home = join(root, "codex-home");
    await Promise.all([mkdir(repository), mkdir(home)]);
    const environment = {
      PATH: process.env["PATH"],
      SystemRoot: process.env["SystemRoot"],
      TEMP: process.env["TEMP"],
      TMP: process.env["TMP"],
      CODEX_SECURITY_STATE_DIR: join(root, "state"),
      CODEX_SECURITY_ENABLE_REMOTE_SEVERITY_RUBRIC:
        source === "bundled" ? undefined : "1",
    };
    const python = pythonExecutable();
    if (!python) throw new Error("Python is required for this test.");
    const markdown = `Use this synthetic ${source} policy.`;
    const rubricPath = join(root, "policy.md");
    if (source === "custom file") await writeFile(rubricPath, markdown);
    const expected =
      source === "bundled"
        ? bundledSeverityRubric
        : {
            markdown,
            revision: source === "custom file" ? 1 : 7,
            sha256: hash("sha256", markdown),
          };
    const config = {
      name: "codex_security_default_severity_rubric",
      value: { markdown, revision: 7 },
    };
    using request = spyOn(globalThis, "fetch").mockResolvedValue(
      Response.json(config),
    );
    const prompts: string[] = [];
    const workflowId = "rubric-retry";
    for (const attempt of [1, 2]) {
      await using client = TestClient.withDependencies({
        environment,
        prepareRuntime: async () => preparedRuntime(home),
        prepareOutputDir: async () => mkdtemp(join(root, "scan-")),
        resolvePluginPython: async () => python,
        runWorkbench,
        createCodex: codexFactory(async (prompt: string) => {
          prompts.push(prompt);
          throw new Error("Synthetic transport disconnected");
        }),
      });
      await expect(
        client.run(repository, {
          workflowId,
          mode,
          ...(source === "custom file" ? { rubricPath } : {}),
        }),
      ).rejects.toThrow("Synthetic transport disconnected");
      expect(prompts).toHaveLength(attempt);
      expect(prompts.at(-1)).toContain(
        JSON.stringify({ severityRubric: expected }),
      );
      expect(request).toHaveBeenCalledTimes(source === "remote" ? 1 : 0);
      if (attempt === 1) {
        if (source === "custom file") await rm(rubricPath);
        request.mockResolvedValue(
          Response.json({
            ...config,
            value: { markdown: "A newer policy for new scans.", revision: 8 },
          }),
        );
        environment.CODEX_SECURITY_ENABLE_REMOTE_SEVERITY_RUBRIC = "1";
      }
    }
  },
  60_000,
);

test("preflight rejects malformed UTF-8 before snapshotting a severity rubric", async () => {
  const root = await temporaryDirectory();
  const repository = join(root, "repository");
  await mkdir(repository);
  const rubricPath = join(root, "severity.md");
  await using client = TestClient.withDependencies({
    environment: {
      CODEX_HOME: join(root, "home"),
      CODEX_SECURITY_STATE_DIR: join(root, "state"),
    },
  });
  await writeFile(rubricPath, Buffer.from("Café", "latin1"));
  await expect(client.preflight(repository, { rubricPath })).rejects.toThrow(
    "Severity rubric must be valid UTF-8",
  );
  await writeFile(rubricPath, "Caf\uFFFD");
  await expect(
    client.preflight(repository, { rubricPath }),
  ).resolves.toMatchObject({ mode: "standard" });
});
