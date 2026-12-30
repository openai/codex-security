import {
  chmod,
  mkdir,
  readFile,
  readdir,
  realpath,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { dirname, join, relative } from "node:path";
import { type ThreadEvent } from "@openai/codex-sdk";
import { describe, expect, mock, test } from "bun:test";
import {
  OutputDirectoryError,
  ScanInterruptedError,
  type ValidationOptions,
} from "../src/index.js";
import {
  readOperationTelemetry,
  summarizeOperationTelemetry,
  type OperationTelemetryEvent,
} from "../src/operation-telemetry.js";
import { runWorkbench } from "../src/runtime.js";
import { workbenchInProcess } from "./support/workbench-fixtures.js";

import { PLUGIN_ROOT } from "./plugin-root.js";
import { git } from "./git-fixture.js";
import { createValidationFixtures } from "./support/validation.js";

describe("CodexSecurity finding validation", () => {
  const { validationEvents, persistedValidationClient, temporaryDirectory } =
    createValidationFixtures();

  test.each([
    ["selected profile", "nested storage"],
    ["root configuration", "checkout root"],
    ["environment", "checkout parent"],
  ] as const)(
    "validation resolves %s SQLite state at the %s",
    async (setting, location) => {
      const root = await temporaryDirectory();
      const repository = join(root, "repository");
      const sqliteHome = {
        "nested storage": join(repository, ".native-state", "nested"),
        "checkout root": repository,
        "checkout parent": root,
      }[location];
      const database = join(sqliteHome, "state.sqlite");
      async function* events() {
        await mkdir(sqliteHome, { recursive: true, mode: 0o700 });
        await writeFile(database, "Opened by validation");
        yield* validationEvents();
      }
      const fixture = await persistedValidationClient(
        events,
        PLUGIN_ROOT,
        root,
        {
          CODEX_HOME: join(root, "ambient-home"),
          CODEX_SQLITE_HOME:
            setting === "environment"
              ? sqliteHome
              : join(root, "unused-environment-storage"),
        },
      );
      await using client = fixture.client;
      const configured = relative(fixture.codexHome, sqliteHome);
      if (setting === "root configuration")
        client.config.codexOverrides!["sqlite_home"] = configured;
      if (setting === "selected profile") {
        Object.assign(client.config.codexOverrides!, {
          sqlite_home: join(root, "unused-root-storage"),
          profile: "selected",
          profiles: { selected: { sqlite_home: configured } },
        });
      }

      const source = join(repository, "source.txt");
      await writeFile(source, "Original source");
      await writeFile(join(repository, ".gitignore"), ".native-state/\n");
      git(repository, "init", "-q");
      git(repository, "add", ".");
      git(repository, "commit", "-qm", "initial");
      const request = await fixture.workflowRequest();
      const first = await client.validate(request);
      expect(first.disposition).toBe("reportable");
      expect(fixture.captured.codex?.env?.["CODEX_HOME"]).toBe(
        fixture.codexHome,
      );
      if (setting === "environment")
        expect(fixture.captured.codex?.env?.["CODEX_SQLITE_HOME"]).toBe(
          sqliteHome,
        );
      else
        expect(fixture.captured.codex?.config).toHaveProperty(
          "sqlite_home",
          configured,
        );

      await writeFile(database, "Concurrent worker update");
      const second = await client.validate(request);
      if (location !== "nested storage") {
        expect(second.disposition).toBe("reportable");
        expect(second.outputDir).not.toBe(first.outputDir);
        return;
      }
      expect(second).toEqual(first);
      expect(fixture.model).toHaveBeenCalledTimes(1);
      fixture.model.mockImplementation(async function* () {
        await writeFile(source, "Changed during validation");
        yield* events();
      });
      await expect(
        client.validate({ ...request, finding: "Another candidate" }),
      ).rejects.toThrow("Repository changed during validation.");
    },
  );

  async function evidenceFixture(file = "proof.txt") {
    let modelCalls = 0;
    async function* events(): AsyncGenerator<ThreadEvent> {
      const path = join(fixture.captured.thread!.workingDirectory!, file);
      await mkdir(dirname(path), { recursive: true });
      await writeFile(path, `Evidence ${++modelCalls}`);
      yield* validationEvents();
    }
    const fixture = await persistedValidationClient(events);
    const request = await fixture.workflowRequest();
    fixture.workbench.mockImplementation(workbenchInProcess);
    return {
      ...fixture,
      request: { ...request, outputDir: fixture.options.outputDir },
      readProof: (output: string) => readFile(join(output, file), "utf8"),
    };
  }

  test.each([
    "deleted output",
    "changed Git metadata",
    "legacy unbound assessment",
  ])("regenerates and caches saved validation after %s", async (change) => {
    const fixture = await evidenceFixture(
      change === "changed Git metadata" ? ".git/HEAD" : "proof.txt",
    );
    fixture.enableTelemetry();
    await using client = fixture.client;
    if (change === "legacy unbound assessment") {
      fixture.workbench.mockImplementation(async (options, args, input) => {
        if (args[0] === "finding-workflow" && input !== undefined) {
          const payload = JSON.parse(input);
          if (payload.action === "save-review") {
            payload.result = payload.result.assessment;
            input = JSON.stringify(payload);
          }
        }
        return await runWorkbench(options, args, input);
      });
    }
    const request = { ...fixture.request, outputDir: undefined };
    const first = await client.validate(request);
    fixture.workbench.mockImplementation(workbenchInProcess);
    if (change === "deleted output")
      await rm(first.outputDir, { recursive: true });
    if (change === "changed Git metadata")
      await writeFile(
        join(first.outputDir, ".git", "HEAD"),
        "Changed metadata",
      );
    const second = await client.validate(request);
    expect(await fixture.readProof(second.outputDir)).toBe("Evidence 2");
    expect(await client.validate(request)).toEqual(second);
    expect(fixture.model).toHaveBeenCalledTimes(2);
    const { events } = await readOperationTelemetry(fixture.stateDirectory);
    expect(summarizeOperationTelemetry(events)).toMatchObject({
      operations: 1,
      attempts: 3,
      reusedAttempts: 1,
    });
  });

  test.each(["legacy", "missing digest"])(
    "protects %s evidence from the journal during regeneration",
    async (shape) => {
      const fixture = await persistedValidationClient();
      fixture.enableTelemetry();
      await using client = fixture.client;
      const request = await fixture.workflowRequest();
      const outputDir = join(fixture.stateDirectory, "telemetry");
      await mkdir(outputDir, { recursive: true, mode: 0o700 });
      await writeFile(join(outputDir, "proof.txt"), "Original evidence.");
      fixture.workbench.mockImplementation(async (options, args, input) => {
        if (
          args[0] === "finding-workflow" &&
          input &&
          JSON.parse(input).action === "get-review"
        ) {
          const assessment = {
            disposition: "reportable",
            report: "Earlier assessment",
            outputDir,
            threadId: null,
          };
          return { review: shape === "legacy" ? assessment : { assessment } };
        }
        return await runWorkbench(options, args, input);
      });
      const regenerated = await client.validate(request);
      expect(regenerated.outputDir).not.toBe(outputDir);
      expect(await readdir(outputDir)).toEqual(["proof.txt"]);
    },
  );

  test("reuses explicit validation output without overwriting changed evidence", async () => {
    const fixture = await evidenceFixture();
    fixture.enableTelemetry();
    await using client = fixture.client;
    const request = {
      ...fixture.request,
      outputDir: join(fixture.stateDirectory, "telemetry"),
    };
    const first = await client.validate(request);
    if (process.platform !== "win32") await chmod(first.outputDir, 0o777);
    expect(await client.validate(request)).toEqual(first);
    expect(await client.validate({ ...request, outputDir: undefined })).toEqual(
      first,
    );
    if (process.platform !== "win32")
      expect((await stat(first.outputDir)).mode & 0o777).toBe(0o777);
    expect(fixture.model).toHaveBeenCalledTimes(1);
    await writeFile(join(first.outputDir, "proof.txt"), "Changed evidence.\n");
    await expect(client.validate(request)).rejects.toBeInstanceOf(
      OutputDirectoryError,
    );
    expect(fixture.model).toHaveBeenCalledTimes(1);
    const regenerated = await client.validate({
      ...request,
      outputDir: undefined,
    });
    expect(await fixture.readProof(regenerated.outputDir)).toBe("Evidence 2");
    // A retry without review lookup must leave the original output alone.
    await writeFile(join(fixture.codexHome, "AGENTS.md"), "Review locally.");
    await client.validate({ ...request, outputDir: undefined });
    expect(await readdir(first.outputDir)).toEqual(["proof.txt"]);
    expect(await fixture.readProof(first.outputDir)).toBe(
      "Changed evidence.\n",
    );
  });

  test("regenerates validation at a different explicit destination only when it is empty", async () => {
    const fixture = await evidenceFixture();
    fixture.enableTelemetry();
    await using client = fixture.client;
    const first = await client.validate(fixture.request);
    const outputDir = join(fixture.root, "other-validation");
    const request = { ...fixture.request, outputDir };
    await mkdir(outputDir, { mode: 0o700 });
    const file = join(outputDir, "proof.txt");
    await writeFile(file, "Existing evidence");
    await expect(client.validate(request)).rejects.toBeInstanceOf(
      OutputDirectoryError,
    );
    expect(await fixture.readProof(outputDir)).toBe("Existing evidence");

    await rm(file);
    const second = await client.validate(request);
    expect(second.outputDir).toBe(await realpath(outputDir));
    expect(await fixture.readProof(outputDir)).toBe("Evidence 2");
    expect(await client.validate({ ...request, outputDir: undefined })).toEqual(
      second,
    );
    expect(fixture.model).toHaveBeenCalledTimes(2);
    expect(await fixture.readProof(first.outputDir)).toBe("Evidence 1");
    const { events } = await readOperationTelemetry(fixture.stateDirectory);
    // The rejected nonempty destination and its retry are the same review.
    expect(summarizeOperationTelemetry(events)).toMatchObject({
      attempts: 4,
      operations: 2,
      successfulOperations: 2,
      reusedAttempts: 1,
    });
  });

  test.each(["unavailable", "aborted"] as const)(
    "handles %s evidence fingerprints without caching an invalid result",
    async (mode) => {
      const controller = new AbortController();
      let saved = 0;
      const fixture = await persistedValidationClient();
      await using client = fixture.client;
      fixture.workbench.mockImplementation(async (options, args, input) => {
        if (args[0] === "finding-workflow" && input !== undefined) {
          const payload = JSON.parse(input);
          if (payload.action === "save-review") saved++;
          if (payload.action === "source" && payload.evidence === true) {
            if (mode === "unavailable") return { source: null };
            controller.abort();
          }
        }
        return await runWorkbench(options, args, input);
      });
      const request = {
        ...(await fixture.workflowRequest()),
        signal: controller.signal,
      };
      if (mode === "aborted") {
        await expect(client.validate(request)).rejects.toBeInstanceOf(
          ScanInterruptedError,
        );
        expect(fixture.model).toHaveBeenCalledTimes(1);
      } else {
        expect((await client.validate(request)).disposition).toBe("reportable");
        expect((await client.validate(request)).disposition).toBe("reportable");
        expect(fixture.model).toHaveBeenCalledTimes(2);
      }
      expect(saved).toBe(0);
    },
  );

  test("resumes validation after one model fails and reuses each model’s own assessment", async () => {
    let modelCalls = 0;
    async function* events() {
      modelCalls += 1;
      if (modelCalls === 2) throw new Error("Second assessment failed.");
      yield* validationEvents();
    }
    const original = await persistedValidationClient(events);
    original.enableTelemetry();
    await using originalClient = original.client;
    const finished: Readonly<OperationTelemetryEvent>[] = [];
    const request = {
      ...(await original.workflowRequest()),
      safetyIdentifier: "synthetic-validation-first",
      onTelemetry: (event: Readonly<OperationTelemetryEvent>) => {
        if (event.type === "attempt_finished") finished.push(event);
      },
    };
    const first = await originalClient.validate(request);
    originalClient.config.codexOverrides!["model"] = "other-model";
    await expect(originalClient.validate(request)).rejects.toThrow(
      "Second assessment failed.",
    );
    await originalClient.close();

    const resumed = await persistedValidationClient(
      events,
      PLUGIN_ROOT,
      original.root,
    );
    resumed.enableTelemetry();
    await using client = resumed.client;
    expect(await client.validate(request)).toEqual(first);
    expect(modelCalls).toBe(2);
    client.config.codexOverrides!["model"] = "other-model";
    const second = await client.validate(request);
    expect(await client.validate(request)).toEqual(second);
    expect(modelCalls).toBe(3);
    expect(finished.map((event) => event.reusedResult)).toEqual([
      false,
      false,
      true,
      false,
      true,
    ]);
    const { events: journal } = await readOperationTelemetry(
      original.stateDirectory,
    );
    expect(summarizeOperationTelemetry(journal)).toMatchObject({
      attempts: 5,
      operations: 2,
      successfulOperations: 2,
      reusedAttempts: 2,
    });
    expect(finished[2]!.operationId).toBe(finished[0]!.operationId);
    expect(finished[3]!.operationId).toBe(finished[1]!.operationId);
    expect(finished[4]!.operationId).toBe(finished[1]!.operationId);
    expect(new Set(finished.map((event) => event.usageScopeId)).size).toBe(5);
    const ids = new Map(finished.map((e) => [e.attemptId, e.operationId]));
    for (const event of journal)
      expect(ids.get(event.attemptId)).toBe(event.operationId);
  });

  test("reopens the distinct report for each per-call validation setting without another turn or charge", async () => {
    let report = "";
    const original = await persistedValidationClient(() =>
      validationEvents(JSON.stringify({ disposition: "reportable", report })),
    );
    await using originalClient = original.client;
    const request = await original.workflowRequest();
    original.workbench.mockImplementation(workbenchInProcess);
    const saved = [];
    for (const settings of [
      {},
      { model: "alternate" },
      { reasoningEffort: "low" },
      { cyberAccessProgram: "daybreak_blue" },
      { cyberAccessProgram: "daybreak_red" },
      { safetyIdentifier: "first" },
      { safetyIdentifier: "second" },
    ] as const) {
      const options: ValidationOptions = { ...request, ...settings };
      report = "Assessment for " + JSON.stringify(settings);
      const result = await originalClient.validate(options);
      expect(result.report).toBe(report);
      expect(original.captured.codex?.env?.["CODEX_SAFETY_IDENTIFIER"]).toBe(
        options.safetyIdentifier,
      );
      saved.push({ options, result });
    }
    expect(original.model).toHaveBeenCalledTimes(saved.length);
    await originalClient.close();

    const resumed = await persistedValidationClient(
      undefined,
      PLUGIN_ROOT,
      original.root,
    );
    resumed.workbench.mockImplementation(workbenchInProcess);
    await using client = resumed.client;
    const observe = mock();
    for (const { options, result } of saved.reverse()) {
      const replay = { ...options, onCost: observe, onMeasurement: observe };
      expect(await client.validate(replay)).toEqual(result);
    }
    expect(observe).not.toHaveBeenCalled();
    expect(resumed.model).not.toHaveBeenCalled();
  });
});
