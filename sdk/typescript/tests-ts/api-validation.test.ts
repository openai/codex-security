import { windowsCredentialDenials } from "./support/windows-acl.js";
import { preparePrivateLaunchRoot } from "../src/runtime.js";
import { requestMetadata } from "./support/request-metadata.js";
import { once } from "node:events";
import {
  cp,
  mkdir,
  readFile,
  readdir,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { Codex } from "@openai/codex-sdk";
import { describe, expect, mock, test } from "bun:test";
import { parse as parseToml } from "smol-toml";
import {
  OutputInsideProtectedRootError,
  ScanInterruptedError,
} from "../src/index.js";

import { PLUGIN_ROOT } from "./plugin-root.js";
import { TestClient } from "./support/api-client.js";
import { preparedRuntime } from "./support/api-events.js";
import { readKnowledgeBaseSnapshot } from "../src/knowledge-base.js";
import { readOperationTelemetry } from "../src/operation-telemetry.js";
import { VERSION } from "../src/version.js";
import { nodeCommand } from "./support/shell.js";
import { fail, throwing } from "./support/errors.js";
import { createValidationFixtures } from "./support/validation.js";

describe("CodexSecurity finding validation", () => {
  const {
    assessment,
    validationEvents,
    validationClient,
    temporaryDirectory,
    repositoryDirectories,
  } = createValidationFixtures();

  test.each(["before dispatch", "during validation"])(
    "honors provider cancellation %s",
    async (when) => {
      await using client = TestClient.withDependencies({});
      const controller = new AbortController();
      const validate = mock(async () => {
        controller.abort();
        throw new Error("interrupted");
      });
      if (when === "before dispatch") controller.abort();
      await expect(
        client.validate({
          repositoryPath: await temporaryDirectory(),
          finding: "Synthetic finding",
          signal: controller.signal,
          validationProvider: { name: "synthetic", version: "1", validate },
        }),
      ).rejects.toBeInstanceOf(ScanInterruptedError);
      expect(validate).toHaveBeenCalledTimes(
        when === "before dispatch" ? 0 : 1,
      );
    },
  );

  test.each([
    "plain",
    "knowledge",
    "protected",
    "snapshot",
    "workflow",
  ] as const)(
    "journals external validation without writing into its inputs (%s)",
    async (scenario) => {
      const { root, repository } = await repositoryDirectories();
      const knowledge = join(root, "knowledge");
      await mkdir(knowledge);
      await writeFile(
        join(knowledge, "policy.md"),
        "Synthetic project guidance.",
      );
      const protectedState =
        scenario === "protected" || scenario === "snapshot";
      const state = join(protectedState ? knowledge : root, "state");
      await using client = TestClient.withDependencies({
        environment: { CODEX_SECURITY_STATE_DIR: state },
        createOperationTelemetry: undefined,
      });
      const observed: string[] = [];
      const finding = { title: "Original" };
      let observedDuringValidation = 0;
      const validate = mock(async () => {
        await new Promise<void>((resolve) => setImmediate(resolve));
        observedDuringValidation = observed.length;
        throw new Error("provider unavailable");
      });
      const pending = client.validate({
        repositoryPath: repository,
        finding,
        knowledgeBasePaths: scenario === "plain" ? undefined : [knowledge],
        knowledgeBaseSnapshot:
          scenario === "snapshot"
            ? await readKnowledgeBaseSnapshot([knowledge])
            : undefined,
        workflowId: scenario === "workflow" ? "synthetic-workflow" : undefined,
        validationProvider: {
          name: "synthetic",
          version: "1",
          validate,
        },
        onTelemetry: (event) => observed.push(event.eventId),
      });
      finding.title = "Changed";
      const result = await pending;
      expect(result).toMatchObject({
        disposition: "deferred",
        unavailable: "provider unavailable",
        provenance: { provider: "synthetic", providerVersion: "1" },
      });
      if (scenario === "workflow") expect(observedDuringValidation).toBe(1);
      expect(validate).toHaveBeenCalledWith(
        { title: "Original" },
        expect.objectContaining({ repositoryPath: repository }),
      );
      expect(observed).toHaveLength(2);
      const { events } = await readOperationTelemetry(state);
      if (protectedState || scenario === "workflow") {
        expect(existsSync(state)).toBe(false);
        expect(events).toEqual([]);
      } else {
        expect(events.map((event) => event.eventId)).toEqual(observed);
        expect(events[1]).toMatchObject({
          outcome: "completed",
          validationDisposition: "deferred",
        });
      }
    },
  );

  test.skipIf(process.platform === "win32")(
    "external validation protects the physical repository across a parent traversal",
    async () => {
      const { root, repository } = await repositoryDirectories();
      const state = join(repository, "state");
      const alias = join(root, "other", "link");
      await mkdir(join(root, "other"));
      await mkdir(join(repository, "src"));
      await symlink(join(repository, "src"), alias);
      await using client = TestClient.withDependencies({
        environment: { CODEX_SECURITY_STATE_DIR: state },
        createOperationTelemetry: undefined,
      });
      const result = await client.validate({
        repositoryPath: `${alias}/..`,
        finding: "Synthetic finding",
        knowledgeBasePaths: [join(root, "other")],
        validationProvider: {
          name: "synthetic",
          version: "1",
          validate: throwing("provider unavailable"),
        },
      });
      expect(result.disposition).toBe("deferred");
      expect(existsSync(state)).toBe(false);
    },
  );

  test.each([false, true])(
    "validates oversized evidence through a temporary file (failure=%p)",
    async (fail) => {
      const finding = {
        evidence: "Synthetic evidence. ".repeat(100_000),
        tail: "Final evidence",
      };
      let path = "";
      const fixture = await validationClient(async function* () {
        const prompt = fixture.captured.prompt!;
        expect(prompt.length).toBeLessThan(1 << 20);
        path = JSON.parse(prompt.match(/^".*finding\.json"$/m)![0]);
        expect(JSON.parse(await readFile(path, "utf8"))).toEqual(finding);
        if (fail) throw new Error("Synthetic validation failure");
        yield* validationEvents();
        expect(JSON.parse(await readFile(path, "utf8"))).toEqual(finding);
      });
      await using client = fixture.client;
      const result = client.validate({ ...fixture.options, finding });
      if (fail)
        await expect(result).rejects.toThrow("Synthetic validation failure");
      else expect(await result).toMatchObject(assessment);
      await expect(stat(path)).rejects.toMatchObject({ code: "ENOENT" });
    },
  );

  test.each([
    { destination: "output", snapshot: true },
    { destination: "state", snapshot: false },
    { destination: "runtime", snapshot: false },
  ])(
    "keeps validation storage outside knowledge-base inputs: %p",
    async ({ destination, snapshot }) => {
      const { root, repository } = await repositoryDirectories();
      const knowledge = join(root, "documents");
      const document = join(knowledge, "policy.md");
      const storage = join(knowledge, "validation-storage");
      const codexHome =
        destination === "runtime" ? storage : join(root, "runtime");
      await mkdir(knowledge);
      await mkdir(codexHome, { mode: 0o700 });
      await writeFile(document, "Synthetic primary project guidance.");
      const knowledgeBaseSnapshot = snapshot
        ? await readKnowledgeBaseSnapshot([knowledge])
        : undefined;
      const prepareRuntime = mock(async () => preparedRuntime(codexHome));
      const createCodex = mock(throwing("validation must not start"));
      await using client = new TestClient(
        {},
        {
          environment: {
            CODEX_SECURITY_STATE_DIR:
              destination === "state" ? storage : join(root, "state"),
            OPENAI_API_KEY: "synthetic-validation-key",
          },
          createOperationTelemetry: undefined,
          prepareRuntime,
          createCodex,
        },
      );
      await expect(
        client.validate({
          repositoryPath: repository,
          finding: "Synthetic candidate.",
          outputDir: destination === "output" ? storage : join(root, "output"),
          knowledgeBasePaths: [knowledge],
          knowledgeBaseSnapshot,
        }),
      ).rejects.toBeInstanceOf(OutputInsideProtectedRootError);
      expect(prepareRuntime).toHaveBeenCalledTimes(
        destination === "runtime" ? 1 : 0,
      );
      expect(createCodex).not.toHaveBeenCalled();
      if (destination === "runtime") expect(await readdir(storage)).toEqual([]);
      else expect(existsSync(storage)).toBe(false);
      expect(await readFile(document, "utf8")).toBe(
        "Synthetic primary project guidance.",
      );
    },
  );

  test("prices each validation with its selected model and restores defaults", async () => {
    const fixture = await validationClient();
    await using client = fixture.client;
    client.config.codexOverrides!["model"] = "gpt-5.6-sol";
    fixture.enableTelemetry();
    for (const model of ["gpt-6-astra", "unpriced", undefined]) {
      const onTelemetry = mock();
      await client.validate({
        ...fixture.options,
        outputDir: undefined,
        model,
        reasoningEffort: model ? "low" : undefined,
        onTelemetry,
      });
      const selected = model ?? "gpt-5.6-sol";
      expect(fixture.captured.codex?.config).toMatchObject({
        model: selected,
        model_reasoning_effort: model ? "low" : "high",
      });
      expect(onTelemetry.mock.calls.at(-1)?.[0].measurement).toMatchObject({
        coverage: "complete",
        cost: model === "unpriced" ? null : { model: selected },
      });
    }
  });

  test("rejects blank validation overrides before launching Codex", async () => {
    const { client: security, options, captured } = await validationClient();
    await using client = security;
    for (const override of [{ model: "" }, { reasoningEffort: " " }]) {
      await expect(
        client.validate({ ...options, ...override }),
      ).rejects.toThrow("must be a nonempty string");
    }
    expect(captured.thread).toBeUndefined();
  });

  test("validates a literal path without a scan or implicit file reads", async () => {
    const {
      client: security,
      options,
      captured,
      workbench,
    } = await validationClient();
    await using client = security;
    const finding = join(options.repositoryPath, "finding.txt");
    await writeFile(
      finding,
      "Synthetic file contents must not enter the prompt.",
    );
    const result = await client.validate({
      ...options,
      finding,
      auth: "api-key",
      safetyIdentifier: "synthetic-validation-user",
    });
    expect(result).toEqual({
      ...assessment,
      outputDir: options.outputDir,
      threadId: "validation-thread",
    });
    expect(captured.turn?.outputSchema).toEqual({
      type: "object",
      properties: {
        disposition: {
          type: "string",
          enum: ["reportable", "suppressed", "not_applicable", "deferred"],
        },
        report: { type: "string", minLength: 1 },
      },
      required: ["disposition", "report"],
      additionalProperties: false,
    });
    expect(workbench).not.toHaveBeenCalled();
    expect(captured.prompt).toContain(
      await readFile(
        join(PLUGIN_ROOT, "references", "standalone-validation.md"),
        "utf8",
      ),
    );
    expect(captured.prompt).toContain(
      await readFile(
        join(PLUGIN_ROOT, "references", "static-finding-assessment.md"),
        "utf8",
      ),
    );
    expect(captured.prompt).not.toContain("$codex-security:");
    expect(captured.prompt).not.toContain("validation_artifacts");
    expect(captured.prompt!).toEndWith(JSON.stringify(finding));
    expect(captured.prompt).not.toContain("Synthetic file contents");
    expect(captured.thread).toMatchObject({
      threadSource: "security_validation",
      workingDirectory: options.outputDir,
      approvalPolicy: "never",
    });
    expect(captured.codex).toMatchObject({
      apiKey: "synthetic-validation-key",
      config: {
        model: "test-model",
        model_reasoning_effort: "high",
        features: { plugins: false },
        default_permissions: "codex_security_validation",
        web_search: "disabled",
        approval_policy: "never",
        analytics: { enabled: false },
      },
    });
    expect(requestMetadata(captured.codex?.configOverrides)).toMatchObject({
      codex_security_surface: "sdk",
      codex_security_command: "validate",
      codex_security_package_version: VERSION,
      codex_security_plugin_version: preparedRuntime("unused").plugin.version,
      codex_security_provider: "openai",
    });
    const credentialHome = captured.codex!.env!["CODEX_HOME"]!;
    const credentialDenies = {
      [await preparePrivateLaunchRoot([])]: { ".": "deny" },
      ...windowsCredentialDenials(),
      [credentialHome]: { ".": "deny" },
      [join(credentialHome, "deep-scan.toml")]: { ".": "deny" },
    };
    const config = parseToml(captured.codex!.configOverrides!.join("\n"));
    expect(config["permissions"]).toEqual({
      codex_security_scan: {
        filesystem: {
          ":root": "read",
          ":workspace_roots": "write",
          ...credentialDenies,
        },
      },
      codex_security_validation: {
        filesystem: {
          ...(process.platform === "win32"
            ? { [options.repositoryPath]: { ".": "read" } }
            : {}),
          ":root": "read",
          ":workspace_roots": "read",
          ...credentialDenies,
        },
        network: { enabled: false },
      },
    });
    expect(captured.codex?.env?.["OPENAI_API_KEY"]).toBeUndefined();
    expect(captured.codex?.env?.["CODEX_API_KEY"]).toBeUndefined();
    expect(captured.codex?.env?.["CODEX_SAFETY_IDENTIFIER"]).toBe(
      "synthetic-validation-user",
    );
    expect(captured.codex?.env?.["CODEX_SECURITY_REPOSITORY"]).toBe(
      options.repositoryPath,
    );
  });

  test("applies each validation's Cyber selection to session config and the turn", async () => {
    const { client, options, captured } = await validationClient();
    await using security = client;
    const finding = {
      title: "Possible SQL injection",
      location: { file: "src/query.ts", line: 42 },
    };
    await security.validate({
      ...options,
      finding,
      cyberAccessProgram: "daybreak_red",
    });
    expect(captured.prompt!).toEndWith(JSON.stringify(finding));
    expect(captured.turn?.cyberAccessProgram).toBe("daybreak_red");
    expect(captured.codex?.config).toHaveProperty(
      "features.api_key_cyber_access_programs",
      true,
    );
    await security.validate({ ...options, outputDir: undefined });
    expect(captured.turn?.cyberAccessProgram).toBeUndefined();
    expect(captured.codex?.config).not.toHaveProperty(
      "features.api_key_cyber_access_programs",
    );
  });

  test("checks recorded targets through the selected validation runtime before and after the model", async () => {
    const pluginRoot = join(await temporaryDirectory(), "selected-plugin");
    await cp(join(PLUGIN_ROOT, "references"), join(pluginRoot, "references"), {
      recursive: true,
    });
    const {
      client: security,
      options,
      workbench,
      captured,
      stateDirectory,
    } = await validationClient(undefined, pluginRoot);
    await using client = security;
    const reference = "Synthetic selected validation instructions.";
    await writeFile(
      join(pluginRoot, "references", "standalone-validation.md"),
      reference,
    );
    await client.validate({ ...options, scanId: "recorded-scan" });
    expect(workbench).toHaveBeenCalledTimes(2);
    for (const [runtime, args] of workbench.mock.calls) {
      expect(runtime).toMatchObject({
        pluginRoot,
        environment: { CODEX_SECURITY_STATE_DIR: stateDirectory },
      });
      expect(runtime.signal?.aborted).toBe(false);
      expect(args).toEqual([
        "get-scan",
        "--scan-id",
        "recorded-scan",
        "--check-target",
      ]);
    }
    expect(captured.prompt).toContain(reference);
  });

  test.each(["before", "after", "different repository"])(
    "rejects a recorded target mismatch %s validation",
    async (phase) => {
      const {
        client: security,
        options,
        workbench,
        captured,
      } = await validationClient();
      await using client = security;
      workbench.mockImplementation(async () => {
        if (
          phase === "before" ||
          (phase === "after" && captured.prompt !== undefined)
        ) {
          throw new Error("The recorded scan target changed.");
        }
        return {
          scan: {
            targetPath:
              phase === "different repository"
                ? join(options.repositoryPath, "other")
                : options.repositoryPath,
          },
        };
      });
      await expect(
        client.validate({ ...options, scanId: "recorded-scan" }),
      ).rejects.toThrow(/scan target/);
      expect(captured.prompt !== undefined).toBe(phase === "after");
    },
  );

  test("applies validation settings after resolving a named profile at the SDK process boundary", async () => {
    const { root, repository } = await repositoryDirectories();
    const codexHome = join(root, "codex-home");
    await mkdir(codexHome);
    const preload = join(root, "validation-process.mjs");
    await writeFile(
      preload,
      [
        `process.stdout.write(JSON.stringify({type:"item.completed",item:{id:"result",type:"agent_message",text:JSON.stringify({disposition:"deferred",report:JSON.stringify(process.argv.slice(2))})}})+"\\n");`,
        `process.stdout.write(JSON.stringify({type:"turn.completed",usage:{input_tokens:0,output_tokens:0}})+"\\n");`,
        "process.exit(0);",
      ].join("\n"),
    );
    const environment = {
      CODEX_SECURITY_STATE_DIR: join(root, "state"),
      OPENAI_API_KEY: "synthetic-validation-key",
    };
    await using client = new TestClient(
      {
        codexOverrides: {
          profile: "review",
          profiles: {
            review: {
              model: "profile-model",
              model_reasoning_effort: "high",
              web_search: "cached",
              // Validation always denies requests, regardless of the scan policy.
              approval_policy: "nevre",
              analytics: { enabled: false },
              otel: { exporter: "none" },
              responses_api_metadata: {
                "team.tag": "synthetic-validation",
                codex_security_integration: "github_action",
              },
            },
          },
        },
      },
      {
        environment,
        prepareRuntime: async () => ({
          ...preparedRuntime(codexHome),
          environment,
        }),
        createCodex: (options) =>
          new Codex({
            ...options,
            codexPathOverride: nodeCommand().command,
            env: {
              ...options.env,
              NODE_OPTIONS: `--import=${pathToFileURL(preload).href}`,
            },
          }),
      },
    );
    const request = {
      repositoryPath: repository,
      finding: "Candidate",
      model: "override",
      reasoningEffort: "low",
    };
    const pending = client.validate(request);
    request.model = "too-late";
    request.reasoningEffort = "medium";
    const result = await pending;
    const args = JSON.parse(result.report) as string[];
    const overrides = args.flatMap((arg, index) =>
      arg === "--config" ? [args[index + 1]!] : [],
    );
    const config = Object.assign(
      {},
      ...overrides.map((override) => parseToml(override)),
    );
    expect(config).toMatchObject({
      model: "override",
      model_reasoning_effort: "low",
      web_search: "disabled",
      approval_policy: "never",
      analytics: { enabled: false },
      otel: { exporter: "none" },
      default_permissions: "codex_security_validation",
      responses_api_metadata: {
        "team.tag": "synthetic-validation",
        codex_security_integration: "github_action",
        codex_security_command: "validate",
        codex_security_provider: "openai",
      },
    });
    expect(
      overrides.filter((value) => value.startsWith("responses_api_metadata")),
    ).toHaveLength(1);
    expect(config).not.toHaveProperty("profile");
    expect(config).not.toHaveProperty("profiles");
  });

  test("returns an inconclusive result and keeps default evidence after close", async () => {
    const {
      client: security,
      options,
      stateDirectory,
      captured,
    } = await validationClient(() =>
      validationEvents(
        JSON.stringify({ ...assessment, disposition: "deferred" }),
      ),
    );
    await using client = security;
    const result = await client.validate({ ...options, outputDir: undefined });
    expect(result.disposition).toBe("deferred");
    expect(
      result.outputDir.startsWith(join(stateDirectory, "validations")),
    ).toBe(true);
    expect(captured.thread?.workingDirectory).toBe(result.outputDir);
    const evidence = join(result.outputDir, "evidence.txt");
    await writeFile(evidence, "synthetic evidence");
    await client.close();
    expect(await readFile(evidence, "utf8")).toBe("synthetic evidence");
  });

  test("rejects invalid inputs, unsafe output, and cancellation before preparing credentials", async () => {
    const repositoryPath = await temporaryDirectory();
    const prepareRuntime = mock(async () => fail("runtime must not start"));
    await using client = TestClient.withDependencies({ prepareRuntime });
    const options = { repositoryPath, finding: "Candidate" };
    for (const finding of [" \n", null, []]) {
      await expect(
        client.validate({ ...options, finding: finding as string }),
      ).rejects.toThrow("nonempty text or a JSON object");
    }
    for (const workflowId of [undefined, "unsafe-validation-output"]) {
      await expect(
        client.validate({
          ...options,
          workflowId,
          outputDir: join(repositoryPath, "output"),
        }),
      ).rejects.toBeInstanceOf(OutputInsideProtectedRootError);
    }
    await expect(
      client.validate({ ...options, signal: AbortSignal.abort() }),
    ).rejects.toBeInstanceOf(ScanInterruptedError);
    expect(prepareRuntime).not.toHaveBeenCalled();
  });

  test.each([
    ["incomplete", JSON.stringify(assessment), false, "did not complete"],
    ["non-JSON", "not JSON", true, "invalid result"],
    [
      "empty report",
      '{"disposition":"reportable","report":" "}',
      true,
      "invalid result",
    ],
    [
      "model-authored provider provenance",
      JSON.stringify({
        ...assessment,
        provenance: { provider: "continuum", providerVersion: "1" },
      }),
      true,
      "invalid result",
    ],
    [
      "model-authored provider failure",
      JSON.stringify({ ...assessment, unavailable: "No AWS connection" }),
      true,
      "invalid result",
    ],
    [
      "unknown disposition",
      '{"disposition":"valid","report":"Evidence"}',
      true,
      "invalid result",
    ],
  ] as const)(
    "rejects %s responses",
    async (_label, response, complete, error) => {
      const { client: security, options } = await validationClient(() =>
        validationEvents(response, complete),
      );
      await using client = security;
      await expect(client.validate(options)).rejects.toThrow(error);
    },
  );

  test.each(["signal", "close"] as const)(
    "stops validation on %s and rejects concurrent operations",
    async (cancel) => {
      const started = Promise.withResolvers<void>();
      const controller = new AbortController();
      const { client: security, options } = await validationClient(
        async function* (signal) {
          started.resolve();
          if (!signal.aborted) await once(signal, "abort");
          signal.throwIfAborted();
        },
      );
      await using client = security;
      const pending = client
        .validate({ ...options, signal: controller.signal })
        .catch((error: unknown) => error);
      await started.promise;
      await expect(client.validate(options)).rejects.toThrow(
        "operation is already in progress",
      );
      if (cancel === "signal") controller.abort();
      else await client.close();
      const error = await pending;
      if (cancel === "signal") {
        expect(error).toBeInstanceOf(ScanInterruptedError);
        expect(error).toMatchObject({
          message: `Codex Security scan was interrupted; output directory: ${options.outputDir}.`,
          scanDir: options.outputDir,
        });
      } else
        expect((error as Error).message).toContain("CodexSecurity is closed");
    },
  );
});
