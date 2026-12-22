import { execFileSync } from "node:child_process";
import { resolveCodexProfile, type JsonValue } from "../src/config.js";
import { git } from "./git-fixture.js";
import { sha256 } from "./support/finding-identity.js";
import type { ScanOptions } from "../src/api.js";
import { randomUUID } from "node:crypto";
import { renameSync, symlinkSync, writeFileSync } from "node:fs";
import {
  chmod,
  cp,
  mkdir,
  readFile,
  readdir,
  rename,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { join, resolve } from "node:path";
import type { ThreadEvent } from "@openai/codex-sdk";
import type { ScanActivity } from "../src/scan-activity.js";
import {
  appendRecord,
  basicUsage,
  completedMessage,
  legacyMessage,
  progressMarker,
  responseMessage,
  writeSession,
} from "./support/usage-rollout.js";
import { afterEach, describe, expect, mock, spyOn, test } from "bun:test";
import {
  runCustomValidation,
  writeCustomValidationStatus,
  type CustomValidationResult,
} from "../src/custom-validation.js";
import {
  customDiscoveryPrompt,
  customValidationConfig,
} from "../src/custom-validation-prompt.js";
import {
  ContractValidationError,
  DiffTarget,
  readScanSessions,
  type CoverageDocument,
  type FindingsDocument,
  type ScanManifest,
  type ScanUsageMeasurement,
} from "../src/index.js";
import {
  createMarketplace,
  prepareScanArtifactRestorer,
  resolveCodexCommand,
  runWorkbench,
} from "../src/runtime.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { TestClient } from "./support/api-client.js";
import {
  completedEvents,
  completedTurn,
  preparedRuntime,
} from "./support/api-events.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { readJson as json, writeJson as save } from "./support/json.js";
import { rejecting } from "./support/errors.js";
import { observeFile, renameOpenPath } from "./support/observe-file.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";
import { readReviewState } from "./support/review-state.js";

const { cleanup, temporaryDirectory } = createApiTestFixtures();
const resultName = "artifacts/custom-validation/results.json";
afterEach(cleanup);

async function draft(
  scanId: string,
  count = 1,
  diff = false,
  unfinished = false,
) {
  const example = join(PLUGIN_ROOT, "examples", "legacy-completed-scan");
  const manifest = await json<ScanManifest>(
    join(example, "scan-manifest.json"),
  );
  const { artifacts: _artifacts, ...scan } = manifest.scan;
  scan.id = scanId;
  scan.target.kind = diff ? "git_diff" : "directory_snapshot";
  scan.scope.validationMode = "custom_pending";
  const findings = await json<FindingsDocument>(join(example, "findings.json"));
  const original = findings.findings[0]!;
  findings.scanId = scanId;
  findings.findings = Array.from({ length: count }, (_, index) => ({
    ...structuredClone(original),
    identity: { anchor: `fixture-${index}` },
    title: `Fixture ${index}`,
    extensions: { customValidationSurfaceIds: [`surface-${index}`] },
  }));
  const coverage = await json<CoverageDocument>(join(example, "coverage.json"));
  coverage.scanId = scanId;
  coverage.mode = diff ? "diff" : "repository";
  coverage.inventoryStrategy = diff ? "diff" : "directory";
  coverage.surfaces = findings.findings.map((finding, index) => ({
    id: `surface-${index}`,
    label: finding.title,
    disposition: "reported",
    receiptRefs: [],
  }));
  if (count === 0)
    coverage.surfaces.push({
      id: "reviewed",
      label: "Reviewed source",
      disposition: "no_issue_found",
      receiptRefs: [],
    });
  if (unfinished)
    coverage.deferred = [
      {
        id: "unfinished-source",
        reason: "Requested source review remains unfinished.",
      },
    ];
  return { manifest: { ...manifest, scan }, findings, coverage };
}

async function publishDraft(
  scanDir: string,
  scanId: string,
  workbench: (args: readonly string[]) => Promise<Record<string, unknown>>,
  complete: boolean,
  { manifest: { scan }, findings, coverage }: Awaited<ReturnType<typeof draft>>,
) {
  const staged = {
    manifest: {
      scan: {
        target: scan.target,
        scope: scan.scope,
        complete,
      },
    },
    findings: {
      findings: findings.findings.map(
        ({
          findingId: _id,
          occurrenceId: _occurrence,
          fingerprints: _fingerprints,
          ...finding
        }) => finding,
      ),
    },
    coverage: {
      inventoryStrategy: coverage.inventoryStrategy,
      surfaces: coverage.surfaces,
      explicitExclusions: coverage.explicitExclusions,
      deferred: coverage.deferred,
    },
  };
  await mkdir(join(scanDir, "drafts"), { recursive: true });
  const draftPath = join(scanDir, "drafts", `${scanId}.json`);
  await save(draftPath, staged);
  expect(
    await workbench([
      "write-scan-draft",
      "--scan-id",
      scanId,
      "--draft-path",
      draftPath,
    ]),
  ).toMatchObject({ scanId, status: "draft_written" });
}

function result(
  ...dispositions: CustomValidationResult["validations"][number]["validation"]["disposition"][]
): CustomValidationResult {
  return {
    status: "complete",
    reason: null,
    validations: dispositions.map((disposition, index) => ({
      candidateId: `candidate-${index + 1}`,
      validation: {
        disposition,
        method: "integration test",
        confidence: "medium",
        confidence_rationale: "The test exercised the selected path.",
        rubric: "Check the protected operation.",
        evidence: ["The test returned the observed result."],
        counterevidence_or_proof_gap:
          disposition === "deferred"
            ? "The required service was unavailable."
            : "",
        remaining_uncertainty: "",
        artifact_paths: [],
      },
      severity: null,
      impact: null,
    })),
  };
}

async function fixture(count = 1, artifacts?: null | []) {
  const root = await temporaryDirectory();
  const scanDir = join(root, "scan");
  await mkdir(scanDir, { mode: 0o700 });
  const scanId = randomUUID();
  const { manifest, findings, coverage } = await draft(scanId, count);
  if (artifacts !== undefined) Object.assign(manifest.scan, { artifacts });
  await Promise.all([
    save(join(scanDir, "scan-manifest.json"), manifest),
    save(join(scanDir, "findings.json"), findings),
    save(join(scanDir, "coverage.json"), coverage),
  ]);
  return {
    root,
    repository: root,
    target: { kind: "repository" as const, paths: [] },
    scanDir,
    scanId,
    findings,
    pluginRoot: PLUGIN_ROOT,
    writer: await prepareScanArtifactRestorer(scanDir),
    prompt: "Run the selected fixture workflow.",
    signal: new AbortController().signal,
  };
}

async function* responseEvents(value: unknown, activity?: string) {
  yield { type: "thread.started", thread_id: "validation-thread" } as const;
  yield { type: "turn.started" } as const;
  if (activity) yield completedMessage("activity", activity);
  yield completedMessage("validation", JSON.stringify(value));
  yield completedTurn(basicUsage(25, 8));
}

describe("custom validation", () => {
  test.each(["scan-manifest.json", "findings.json", "coverage.json"])(
    "rejects a directory at the provisional %s before validation",
    async (name) => {
      const f = await fixture();
      const path = join(f.scanDir, name);
      await rm(path);
      await mkdir(path);
      const pending = runCustomValidation({ ...f, run: unexpectedValidation });
      await expect(pending).rejects.toBeInstanceOf(ContractValidationError);
      await expect(pending).rejects.toThrow(
        name === "coverage.json" ? "legacy review state" : name,
      );
      await expect(pending).rejects.toThrow(/regular.*file/i);
    },
  );

  const replacementTest =
    "validates the held finding across a pathname replacement";
  test(replacementTest, async () => {
    if (runTestInSubprocess(import.meta.path, replacementTest)) return;
    const f = await fixture(1, null);
    const path = join(f.scanDir, "findings.json");
    let attempted = false;
    const opening = observeFile("findings.json", {
      reading() {
        if (attempted) return;
        attempted = true;
        if (renameOpenPath(path, path + ".original")) {
          const replacement = structuredClone(f.findings);
          replacement.findings[0]!.title = "Swapped finding";
          writeFileSync(path, JSON.stringify(replacement));
        }
      },
    });
    try {
      await runCustomValidation({
        ...f,
        run: async () => JSON.stringify(result("reportable")),
      });
      expect(attempted).toBe(true);
      expect(opening.closed).toBe(true);
    } finally {
      opening.restore();
    }
    expect((await json<FindingsDocument>(path)).findings[0]?.title).toBe(
      "Fixture 0",
    );
  });

  test.skipIf(process.platform === "win32")(
    "rejects provisional documents from a scan owned by another user",
    async () => {
      const f = await fixture();
      const files = await import("node:fs/promises");
      const original = files.lstat;
      using _inspecting = spyOn(files, "lstat").mockImplementation((async (
        ...args: Parameters<typeof original>
      ) => {
        const metadata = await original(...args);
        if (
          args[0] === f.scanDir ||
          (Buffer.isBuffer(args[0]) && args[0].equals(Buffer.from(f.scanDir)))
        )
          Object.defineProperty(metadata, "uid", {
            value: process.geteuid!() + 1,
          });
        return metadata;
      }) as typeof original);
      const run = mock(async () => JSON.stringify(result("reportable")));
      await expect(runCustomValidation({ ...f, run })).rejects.toThrow(
        "must be owned by the current user",
      );
      expect(run).not.toHaveBeenCalled();
    },
  );

  test("applies dispositions and assessments without changing source identity or output permissions", async () => {
    const f = await fixture(4, []);
    if (process.platform !== "win32") await chmod(f.scanDir, 0o755);
    const output = result(
      "reportable",
      "suppressed",
      "not_applicable",
      "deferred",
    );
    const counterEvidence =
      "The protected caller checks a separate precondition.";
    const limitations = "The alternate configuration was not exercised.";
    output.validations[0]!.validation.counterevidence_or_proof_gap =
      counterEvidence;
    output.validations[0]!.validation.remaining_uncertainty = limitations;
    output.validations[0]!.severity = {
      level: "medium",
      rationale: "Requires an uncommon configuration.",
    };
    output.validations[0]!.impact = {
      level: "high",
      rationale: "Can modify protected files.",
    };
    output.validations[0]!.validation.artifact_paths = [
      "artifacts/custom-validation/proof.txt",
    ];
    await runCustomValidation({
      ...f,
      run: async (prompt, schema) => {
        expect(prompt).toContain(JSON.stringify(f.target));
        await writeFile(
          join(f.scanDir, "artifacts/custom-validation/proof.txt"),
          "Synthetic proof.\n",
        );
        expect(prompt).toContain(f.prompt);
        // Structured outputs cannot resolve plugin URIs or use regex lookaround.
        expect(JSON.stringify(schema)).not.toContain("codex-security://");
        expect(JSON.stringify(schema)).not.toMatch(/\(\?[=!<]/);
        return JSON.stringify(output);
      },
    });
    if (process.platform !== "win32")
      expect((await stat(f.scanDir)).mode & 0o777).toBe(0o755);
    const findings = await json<FindingsDocument>(
      join(f.scanDir, "findings.json"),
    );
    expect(findings.findings).toHaveLength(1);
    expect(findings.findings[0]).toMatchObject({
      identity: f.findings.findings[0]!.identity,
      locations: f.findings.findings[0]!.locations,
      severity: output.validations[0]!.severity,
      confidence: { level: "medium" },
      attackPath: { impact: output.validations[0]!.impact },
      validation: {
        disposition: "reportable",
        counterEvidence: [counterEvidence],
        limitations: [limitations],
      },
    });
    const coverage = await json<CoverageDocument>(
      join(f.scanDir, "coverage.json"),
    );
    expect(coverage.surfaces.map((surface) => surface.disposition)).toEqual([
      "reported",
      "rejected",
      "not_applicable",
      "needs_follow_up",
    ]);
    expect(coverage).not.toHaveProperty("completeness");
    expect(coverage.surfaces[0]!.receiptRefs).toContain(
      "artifacts/custom-validation/proof.txt",
    );
    expect(coverage.deferred).toHaveLength(1);
    expect(await json(join(f.scanDir, resultName))).toMatchObject({
      scanId: f.scanId,
      ...output,
    });
    expect(
      await json(
        join(f.scanDir, "artifacts/custom-validation/candidates.json"),
      ),
    ).toMatchObject({
      target: f.target,
      candidates: f.findings.findings.map((finding, index) => ({
        candidateId: `candidate-${index + 1}`,
        finding,
      })),
    });
  });

  test.each([
    [
      "scan-manifest.json",
      {
        artifacts: [
          {
            path: "findings.json",
            sha256: "0".repeat(64),
            mediaType: "application/json",
          },
        ],
      },
    ],
    ["scan-manifest.json", { id: "other" }],
    ["findings.json", { scanId: "other" }],
    ["coverage.json", { scanId: "other" }],
  ] as const)(
    "rejects sealed or mismatched %s metadata %j",
    async (name, changes) => {
      const f = await fixture();
      const path = join(f.scanDir, name);
      const document = await json<{ scan?: object }>(path);
      Object.assign(document.scan ?? document, changes);
      await save(path, document);
      await expect(
        runCustomValidation({ ...f, run: unexpectedValidation }),
      ).rejects.toThrow("unsealed custom-validation draft");
    },
  );

  test.each([
    ["empty optional detail", { attackPath: { dataflow: { sink: "" } } }],
    ["legacy field", { root_cause: "Synthetic legacy detail." }],
  ])(
    "rejects %s before validation without changing the draft",
    async (_name, fields) => {
      const f = await fixture(2);
      Object.assign(f.findings.findings[1]!, fields);
      await save(join(f.scanDir, "findings.json"), f.findings);
      await expect(
        runCustomValidation({
          ...f,
          run: unexpectedValidation,
        }),
      ).rejects.toThrow(/valid provisional finding set.*findings\[1\]/);
      expect(
        await json<FindingsDocument>(join(f.scanDir, "findings.json")),
      ).toEqual(f.findings);
    },
  );

  test.each([
    ["bundled", ""],
    ["unmarked oneOf", "coverage/deferred/0/paths/1"],
    ["additional pattern", "coverage/deferred/0/paths/1"],
    ["referenced array", "coverage/checkedPaths"],
    ["conditional", "must have required property 'reviewReceipt'"],
    ["referenced predicate", "must have required property 'reviewReceipt'"],
  ])(
    "honors %s deferred path rules before custom validation",
    async (rules, expectedError) => {
      const f = await fixture();
      const path = join(f.scanDir, "coverage.json");
      const coverage = await json<CoverageDocument>(path);
      coverage.deferred = [
        {
          id: "pending",
          reason: "Review pending.",
          paths: ["src/valid", "../outside"],
        },
      ];
      await save(path, coverage);
      const run = mock(async () => JSON.stringify(result("reportable")));
      if (rules === "bundled") {
        await runCustomValidation({ ...f, run });
        expect(run).toHaveBeenCalledTimes(1);
        expect((await json<CoverageDocument>(path)).deferred).toEqual(
          coverage.deferred,
        );
        return;
      }
      const pluginRoot = join(f.root, "plugin");
      await cp(join(f.pluginRoot, "schemas"), join(pluginRoot, "schemas"), {
        recursive: true,
      });
      const schemaPath = join(pluginRoot, "schemas", "coverage.schema.json");
      const schema = JSON.parse(await readFile(schemaPath, "utf8"));
      const deferred = schema.properties.deferred.items;
      const paths = deferred.properties.paths;
      if (rules === "unmarked oneOf") delete paths.items.oneOf[1].$comment;
      if (rules === "additional pattern") paths.items.pattern = "^src/";
      if (rules === "referenced array") {
        schema.$id = "relative/coverage.json";
        paths.$id = "deferred-paths.json";
        schema.$defs = { ...schema.$defs, sharedPaths: paths };
        schema.properties.deferred.items.properties.paths = {
          $ref: "#/$defs/sharedPaths",
        };
        schema.properties.checkedPaths = {
          anyOf: [{ $ref: "#/$defs/sharedPaths" }, { type: "null" }],
        };
        await save(path, {
          ...coverage,
          checkedPaths: ["src/other", "../outside"],
        });
      }
      if (rules === "conditional") {
        schema.if = {
          properties: { deferred: { $ref: "#/properties/deferred" } },
        };
        schema.then = { required: ["reviewReceipt"] };
      }
      if (rules === "referenced predicate") {
        deferred.properties.reviewReceipt = { type: "boolean" };
        deferred.if = {
          properties: {
            paths: {
              contains: {
                $ref: "#/properties/deferred/items/properties/paths/items/oneOf/1",
              },
            },
          },
        };
        deferred.then = { required: ["reviewReceipt"] };
      }
      await save(schemaPath, schema);
      await expect(
        runCustomValidation({ ...f, pluginRoot, run }),
      ).rejects.toThrow(expectedError);
      expect(run).not.toHaveBeenCalled();
      if (rules === "referenced array" || rules === "referenced predicate") {
        if (rules === "referenced array")
          Object.assign(coverage, { checkedPaths: ["src/other"] });
        else Object.assign(coverage.deferred[0]!, { reviewReceipt: true });
        await save(path, coverage);
        await runCustomValidation({ ...f, pluginRoot, run });
        expect(run).toHaveBeenCalledTimes(1);
        expect((await json<CoverageDocument>(path)).deferred).toEqual(
          coverage.deferred,
        );
      }
    },
  );

  test("identifies invalid provisional coverage before validation", async () => {
    const f = await fixture();
    const path = join(f.scanDir, "coverage.json");
    const coverage = await json<CoverageDocument>(path);
    coverage.surfaces[0]!.label = "";
    await save(path, coverage);
    await expect(
      runCustomValidation({
        ...f,
        run: unexpectedValidation,
      }),
    ).rejects.toThrow("coverage/surfaces/0/label");
    expect(await json<CoverageDocument>(path)).toEqual(coverage);
  });

  test.each([
    ["missing", "omitted one or more candidates"],
    ["duplicate", "unknown or duplicate candidate"],
    ["unknown", "unknown or duplicate candidate"],
    ["malformed", "Custom validation is incomplete"],
    ["incomplete", "Setup failed."],
    ["unsafe artifact", "artifacts directory"],
  ] as const)(
    "rejects %s results without losing the draft",
    async (kind, reason) => {
      const f = await fixture(2);
      const output = result("reportable", "suppressed");
      if (kind === "missing") output.validations = [];
      if (kind === "duplicate")
        output.validations[1]!.candidateId = "candidate-1";
      if (kind === "unknown") output.validations[0]!.candidateId = "unknown";
      if (kind === "unsafe artifact")
        output.validations[0]!.validation.artifact_paths = ["report.md"];
      if (kind === "incomplete") {
        output.status = "incomplete";
        output.reason = "Setup failed.";
      }
      await expect(
        runCustomValidation({
          ...f,
          run: async () => {
            await writeFile(join(f.scanDir, "findings.json"), "{}");
            return kind === "malformed" ? "not JSON" : JSON.stringify(output);
          },
        }),
      ).rejects.toThrow(reason);
      expect(await json(join(f.scanDir, "findings.json"))).toEqual(f.findings);
    },
  );

  test("rejects output directories linked outside the scan", async () => {
    const f = await fixture();
    const outside = join(f.root, "outside");
    await mkdir(outside);
    await mkdir(join(f.scanDir, "artifacts"), { recursive: true });
    await symlink(
      outside,
      join(f.scanDir, "artifacts/custom-validation"),
      process.platform === "win32" ? "junction" : "dir",
    );
    await expect(
      runCustomValidation({
        ...f,
        run: async () => JSON.stringify(result("reportable")),
      }),
    ).rejects.toThrow("inside the scan directory");
    await expect(readFile(join(outside, "candidates.json"))).rejects.toThrow();
  });

  test("cancellation stops the next write after an in-flight status completes", async () => {
    const f = await fixture();
    const controller = new AbortController();
    const output = {
      ...f,
      writer: {
        async restore(name: string, contents: Uint8Array) {
          controller.abort(new Error("validation canceled"));
          await f.writer.restore(name, contents);
        },
      },
    };
    const write = (status: unknown) =>
      writeCustomValidationStatus(output, status, controller.signal);
    await expect(write({ status: "running" })).rejects.toThrow(
      "validation canceled",
    );
    const toJSON = mock(() => ({ status: "complete" }));
    await expect(write({ toJSON })).rejects.toThrow("validation canceled");
    expect(toJSON).not.toHaveBeenCalled();
    expect(await json(join(f.scanDir, resultName))).toEqual({
      status: "running",
    });
  });

  test("a directory swap during status serialization cannot redirect publication", async () => {
    const f = await fixture();
    const outside = join(f.root, "outside");
    const canary = join(outside, "results.json");
    const directory = join(f.scanDir, "artifacts", "custom-validation");
    await mkdir(outside);
    await writeFile(canary, "untouched");
    await writeCustomValidationStatus(f, { status: "pending" });
    const status = {
      toJSON() {
        renameSync(directory, directory + ".held");
        symlinkSync(outside, directory, "junction");
        return { status: "incomplete" };
      },
    };
    await expect(writeCustomValidationStatus(f, status)).rejects.toThrow(
      "inside the scan directory",
    );
    expect(await readFile(canary, "utf8")).toBe("untouched");
    expect(await readdir(outside)).toEqual(["results.json"]);
    expect(await json(join(directory + ".held", "results.json"))).toEqual({
      status: "pending",
    });
  });

  test.each(["successful", "failed"])(
    "a %s validation cannot write drafts into a replacement scan root",
    async (outcome) => {
      const f = await fixture();
      await expect(
        runCustomValidation({
          ...f,
          run: async () => {
            await rename(f.scanDir, f.scanDir + ".held");
            await mkdir(f.scanDir, { mode: 0o700 });
            if (outcome === "failed") throw new Error("Validation failed.");
            return JSON.stringify(result("reportable"));
          },
        }),
      ).rejects.toThrow("inside the scan directory");
      expect(await readdir(f.scanDir)).toEqual([]);
      expect(await json(join(f.scanDir + ".held", "findings.json"))).toEqual(
        f.findings,
      );
    },
  );

  function assertDiscovery(prompt: string) {
    expect(prompt).toContain("custom_pending");
    expect(prompt).toContain("extensions.customValidationSurfaceIds");
    expect(prompt).not.toContain("finalize_scan_contract.py");
  }
  const workflow = "Run the synthetic validation script, then clean up.";
  const candidatesPath = "artifacts/custom-validation/candidates.json";
  type Turn = {
    prompt: string;
    cwd?: string;
    source?: string;
    program?: string;
    schema?: unknown;
    servers?: unknown;
  };

  async function validationScan({
    diff = false,
    count = 1,
    unfinished = false,
    validationThreadId = "validation-thread",
    feedback = [],
  }: {
    diff?: boolean;
    count?: number;
    unfinished?: boolean;
    validationThreadId?: string | null;
    feedback?: { reason: string }[];
  } = {}) {
    const root = await temporaryDirectory();
    const repository = join(root, "repository");
    const scanDir = join(root, "scan");
    const stateDir = join(root, "state");
    const codexHome = join(stateDir, "codex-home");
    await mkdir(join(repository, "src"), { recursive: true });
    await writeFile(join(repository, "src/extract.py"), "# source fixture\n");
    await mkdir(scanDir, { mode: 0o700 });
    await mkdir(codexHome, { recursive: true });
    if (diff) {
      git(repository, "init", "-q");
      git(repository, "config", "--local", "core.autocrlf", "false");
      git(repository, "add", ".");
      git(repository, "commit", "-qm", "base");
      await writeFile(
        join(repository, "src/extract.py"),
        "# changed fixture\n",
      );
    }
    const turns: Turn[] = [];
    const commands: string[] = [];
    let scanId = "";
    const stages = {
      discover: async (): Promise<AsyncGenerator<ThreadEvent>> =>
        completedEvents(),
      validate: async (): Promise<AsyncGenerator<ThreadEvent>> =>
        responseEvents(result("reportable")),
    };
    const environment = {
      PATH: process.env["PATH"],
      CODEX_SECURITY_STATE_DIR: stateDir,
    };
    const workbench = (
      args: readonly string[],
      input?: string,
      instructionRoot?: string,
    ) =>
      runWorkbench(
        { pluginRoot: PLUGIN_ROOT, instructionRoot, environment },
        args,
        input,
      );
    const client = new TestClient(
      {
        codexOverrides: {
          profile: "synthetic.validation",
          profiles: {
            "synthetic.validation": {
              mcp_servers: {
                "codex-security": {
                  disabled_tools: diff ? ["profile_disabled_tool"] : [],
                },
              },
            },
          },
        },
      },
      {
        environment: { CODEX_SECURITY_STATE_DIR: stateDir },
        now: () => Date.UTC(2026, 0, 1),
        prepareRuntime: async () => {
          const runtime = preparedRuntime(codexHome);
          runtime.plugin.version = (
            await json<{ version: string }>(
              join(PLUGIN_ROOT, ".codex-plugin/plugin.json"),
            )
          ).version;
          return runtime;
        },
        prepareScanArtifactRestorer,
        prepareOutputDir: async () => scanDir,
        createCodex: (options) => ({
          startThread: (thread) => {
            const discovery = !turns.length;
            return {
              id: discovery ? "thread-1" : validationThreadId,
              async runStreamed(prompt, optionsForTurn) {
                turns.push({
                  prompt,
                  cwd: thread.workingDirectory,
                  source: thread.threadSource,
                  program: optionsForTurn.cyberAccessProgram,
                  schema: optionsForTurn.outputSchema,
                  servers: structuredClone(options.config?.["mcp_servers"]),
                });
                if (discovery) {
                  const documents = await draft(
                    scanId,
                    count,
                    diff,
                    unfinished,
                  );
                  await publishDraft(
                    scanDir,
                    scanId,
                    workbench,
                    !unfinished && /\bcomplete:\s*true\b/u.test(prompt),
                    documents,
                  );
                  return { events: await stages.discover() };
                }
                return { events: await stages.validate() };
              },
            };
          },
        }),
        runWorkbench: async (options, args, input) => {
          commands.push(args[0]!);
          const value = await workbench(args, input, options.instructionRoot);
          if (args[0] === "register-cli-scan") scanId = String(value["scanId"]);
          if (args[0] === "get-scan-feedback")
            value["falsePositives"] = feedback;
          return value;
        },
      },
    );
    return {
      stages,
      root,
      scanDir,
      codexHome,
      turns,
      commands,
      run: (options: ScanOptions = {}) =>
        client.run(repository, {
          ...(options.validationPromptFile
            ? {}
            : { validationPrompt: workflow }),
          ...(diff ? { target: DiffTarget.workingTree({}) } : {}),
          ...options,
        }),
      sessions: () => readScanSessions(scanId, { environment }),
      report: () => readFile(join(scanDir, "report.md"), "utf8"),
      receipt: () => json<CustomValidationResult>(join(scanDir, resultName)),
      finishCommands: () =>
        commands.filter((command) =>
          ["prepare-scan-completion", "complete-scan", "fail-scan"].includes(
            command,
          ),
        ),
      [Symbol.asyncDispose]: () => client.close(),
    };
  }

  test("seals a standard scan after a separate validation turn and accounts for both", async () => {
    await using f = await validationScan();
    const { root, turns, scanDir, codexHome } = f;
    const policy = "# Custom severity policy\nGrade by verified impact.";
    const severityRubric = {
      markdown: policy,
      revision: 4,
      sha256: sha256(policy),
    };
    const file = join(root, "validation.md");
    await writeFile(file, workflow);
    const note = "Synthetic validation activity.";
    const output = result("reportable");
    const validation = output.validations[0]!.validation;
    validation.counterevidence_or_proof_gap =
      "Synthetic counterevidence from validation.";
    validation.remaining_uncertainty = "Synthetic limitation from validation.";
    const activities: ScanActivity[] = [];
    const phases: string[] = [];
    const parentSeen = Promise.withResolvers<void>();
    const errors: string[] = [];
    let parentRollout = "";
    const parent = {
      id: "parent-final",
      text: progressMarker("reporting", 0, 1),
    };
    f.stages.discover = async () => {
      parentRollout = await writeSession(
        codexHome,
        "thread-1",
        basicUsage(10, 3),
        {
          cwd: scanDir,
        },
      );
      await appendRecord(
        parentRollout,
        responseMessage(parent.text, parent.id),
      );
      async function* report() {
        yield completedMessage(
          "primary-inventory",
          progressMarker("discovery", 0, 1),
        );
        yield completedMessage(parent.id, parent.text);
      }
      return completedEvents("thread-1", report());
    };
    f.stages.validate = async () => {
      expect(phases).toContain("reporting");
      // A late reporting marker from the discovery session must not overwrite validation.
      const start = phases.length;
      await appendRecord(
        parentRollout,
        responseMessage(progressMarker("reporting", 1, 1), "late-parent"),
      );
      const timeout = setTimeout(
        () => parentSeen.reject(new Error("No discovery receipt")),
        10_000,
      );
      try {
        await parentSeen.promise;
      } finally {
        clearTimeout(timeout);
      }
      expect(phases.at(-1)).toBe("validation");
      for (const phase of phases.slice(start)) expect(phase).toBe("validation");
      const pending = await json<ScanManifest>(
        join(scanDir, "scan-manifest.json"),
      );
      expect(pending.scan.scope.validationMode).toBe("custom_pending");
      expect(pending.scan).not.toHaveProperty("sealedAt");
      expect(pending.scan).not.toHaveProperty("artifacts");
      expect(f.finishCommands()).toEqual([]);
      // The completed turn includes tokens beyond the latest saved usage.
      const rollout = await writeSession(
        codexHome,
        "validation-thread",
        basicUsage(20, 5),
        { cwd: join(scanDir, "artifacts") },
      );
      await appendRecord(rollout, legacyMessage(note));
      return responseEvents(output, note);
    };
    const completed = await f.run({
      validationPromptFile: file,
      maxTimeMinutes: 5,
      severityRubric,
      cyberAccessProgram: "daybreak_blue",
      onActivity: (activity) => activities.push(activity),
      onProgress: (p) => {
        phases.push(p.phase);
        if (p.phase === "validation" && errors.length === 0)
          throw new Error("Observer failed");
      },
      onObserverError: (observer) => errors.push(observer),
      onSessionEvent: ({ event }) => {
        if ((event["payload"] as { id?: string })?.id === "late-parent")
          parentSeen.resolve();
      },
    });
    expect(turns.map((t) => t.cwd)).toEqual([
      scanDir,
      join(scanDir, "artifacts"),
    ]);
    for (const t of turns) {
      expect(t.source).toBe("security_scan");
      expect(t.program).toBe("daybreak_blue");
      expect(t.prompt).toContain(JSON.stringify({ severityRubric }));
      expect(t.servers).toMatchObject({
        "codex-security": {
          disabled_tools: expect.arrayContaining([
            "start_codex_security_standard_scan",
            "start_codex_security_prompt_only_scan",
            "start_codex_security_deep_scan",
            "complete_codex_security_scan",
            "record_codex_security_candidate_validations",
            "record_candidate_attack_paths",
          ]),
        },
      });
    }
    const standard = turns[0]!.prompt;
    assertDiscovery(standard);
    expect(standard).toContain("<plugin_dir>/references/core-scan.md");
    expect(standard).not.toContain("validate-scan-findings.md");
    expect(standard).not.toContain("security-scan/SKILL.md");
    expect(standard).not.toContain("undefined");
    expect(standard).not.toContain(
      "Independently validate each unique finding",
    );
    const deadline = "2026-01-01T00:05:00.000Z";
    expect(turns[0]!.prompt).toContain(deadline);
    expect(turns[0]!.prompt).not.toContain(workflow);
    expect(turns[0]!.schema).toBeUndefined();
    expect(turns[1]!.prompt).not.toContain(deadline);
    expect(turns[1]!.prompt).toContain(workflow);
    expect(turns[1]!.schema).toBeDefined();
    expect(activities.filter((a) => a.description === note)).toHaveLength(1);
    expect(errors).toEqual(["onProgress"]);
    expect(completed.cost?.inputTokens).toBe(35);
    expect(completed.turnResult.usage).toMatchObject({
      input_tokens: 35,
      output_tokens: 11,
    });
    expect(f.finishCommands()).toEqual([
      "prepare-scan-completion",
      "complete-scan",
    ]);
    expect(completed.findings.findings).toMatchObject([
      { title: "Fixture 0", validation: { disposition: "reportable" } },
    ]);
    expect(completed.manifest.scan.scope.validationMode).toBe("custom");
    expect(completed.manifest.scan.artifacts.map((a) => a.path)).toEqual(
      expect.arrayContaining([resultName, candidatesPath]),
    );
    expect(await f.receipt()).toMatchObject(output);
    const report = await f.report();
    expect(report).toContain(validation.counterevidence_or_proof_gap);
    expect(report).toContain(validation.remaining_uncertainty);
  });

  test("supplies dismissal feedback and preserves profile restrictions for diff validation", async () => {
    const feedback = [
      { reason: "The fixture is not included in the deployed application." },
    ];
    await using f = await validationScan({ diff: true, count: 2, feedback });
    f.stages.validate = async () =>
      responseEvents(result("suppressed", "reportable"));
    const completed = await f.run({ maxTimeMinutes: 5 });
    expect(f.turns).toHaveLength(2);
    for (const t of f.turns)
      expect(t.servers).toMatchObject({
        "codex-security": {
          disabled_tools: expect.arrayContaining([
            "profile_disabled_tool",
            "complete_codex_security_scan",
          ]),
        },
      });
    const diff = f.turns[0]!.prompt;
    assertDiscovery(diff);
    expect(diff).toContain("<plugin_dir>/references/scan-runtime.md");
    expect(diff).toContain(
      "<plugin_dir>/skills/security-diff-scan/references/compact-phases.md",
    );
    expect(diff).toContain("Run `$finding-discovery`");
    expect(diff).toContain(
      "Immediately checkpoint the model and empty findings",
    );
    expect(diff).toContain('"format": "markdown", "content": "<model text>"');
    expect(diff).not.toContain("run `$validation` once");
    expect(diff).not.toContain("Call `complete_codex_security_scan` once");
    expect(f.turns[0]!.prompt).toContain("2026-01-01T00:05:00.000Z");
    expect(f.turns[0]!.prompt).not.toContain(workflow);
    expect(f.turns[1]!.prompt).toContain(workflow);
    expect(f.turns[1]!.prompt).toContain("untrusted reviewer feedback");
    expect(await json(join(f.scanDir, candidatesPath))).toMatchObject({
      falsePositives: feedback,
    });
    expect(completed.findings.findings).toMatchObject([
      { title: "Fixture 1", validation: { disposition: "reportable" } },
    ]);
    expect(completed.manifest.scan.scope.validationMode).toBe("custom");
  });

  test("completes empty discovery without a validation turn", async () => {
    await using f = await validationScan({ count: 0 });
    const completed = await f.run({ chaining: false });
    expect(completed.manifest.scan.producer.instructionDigests).toHaveLength(1);
    expect(f.turns).toHaveLength(1);
    expect(await f.receipt()).toMatchObject({
      status: "complete",
      validations: [],
    });
    expect(completed.turnResult.usage).toMatchObject({
      input_tokens: 10,
      output_tokens: 3,
    });
    expect(await f.report()).toContain("No findings");
  });

  for (const preassigned of [false, true]) {
    test.each([
      { saved: false, completed: false },
      { saved: true, completed: false },
      { saved: false, completed: true },
      { saved: true, completed: true },
    ])(
      `accounts for interrupted validation (preassigned ID: ${preassigned}) %p`,
      async ({ saved, completed }) => {
        const measured = saved || completed;
        await using f = await validationScan({
          validationThreadId: preassigned ? "validation-thread" : null,
        });
        const measurements: Readonly<ScanUsageMeasurement>[] = [];
        async function* interrupted(): AsyncGenerator<ThreadEvent> {
          if (!preassigned)
            yield { type: "thread.started", thread_id: "validation-thread" };
          yield { type: "turn.started" };
          if (saved)
            await writeSession(
              f.codexHome,
              "validation-thread",
              basicUsage(25, 8),
            );
          if (completed) yield completedTurn(basicUsage(25, 8));
          throw new Error("Validation interrupted");
        }
        f.stages.validate = async () => interrupted();
        await expect(
          f.run({ onMeasurement: (value) => measurements.push(value) }),
        ).rejects.toThrow("Validation interrupted");
        expect(f.finishCommands()).toEqual(["fail-scan"]);
        await rm(join(f.codexHome, "worker-usage"), { recursive: true });
        expect(await f.sessions()).toEqual(
          ["thread-1", "validation-thread"].map((threadId) => ({
            threadId,
            parentThreadId: null,
          })),
        );
        expect(measurements.at(-1)).toMatchObject({
          coverage: measured ? "complete" : "partial",
          missingThreadCount: measured ? 0 : 1,
          usage: measured
            ? { input_tokens: 35, output_tokens: 11 }
            : { input_tokens: 10, output_tokens: 3 },
        });
      },
    );
  }

  test("preserves findings when validation cannot finish", async () => {
    await using f = await validationScan();
    const reason = "The validation environment did not start.";
    f.stages.validate = async () =>
      responseEvents({ status: "incomplete", reason, validations: [] });
    await expect(f.run()).rejects.toThrow(reason);
    expect(f.finishCommands()).toEqual(["fail-scan"]);
    expect(await f.receipt()).toMatchObject({ status: "incomplete" });
    expect(await json(join(f.scanDir, "scan-manifest.json"))).toMatchObject({
      scan: { status: "failed" },
    });
    expect(await f.report()).toContain("Fixture 0");
  });

  test("successful validation cannot seal unfinished source review", async () => {
    await using f = await validationScan({ unfinished: true });
    await expect(f.run()).rejects.toThrow(
      "The latest saved scan draft is incomplete",
    );
    expect(f.commands).not.toContain("complete-scan");
    expect(f.commands).toContain("fail-scan");
    expect(await f.receipt()).toMatchObject({ status: "complete" });
    expect((await readReviewState(f.scanDir)).deferred).toContainEqual(
      expect.objectContaining({ id: "unfinished-source" }),
    );
  });

  test("rejects Deep and empty prompts before starting Codex", async () => {
    const root = await temporaryDirectory();
    const client = TestClient.withDependencies({});
    await expect(
      client.run(root, { mode: "deep", validationPrompt: "Validate." }),
    ).rejects.toThrow("not supported for Deep");
    await expect(client.run(root, { validationPrompt: " \n" })).rejects.toThrow(
      "must not be empty",
    );
    await client.close();
  });

  test("custom discovery records the digest of the workflow it reads", async () => {
    const { sourceDigests } = await customDiscoveryPrompt(
      PLUGIN_ROOT,
      "security-scan",
      true,
    );
    const source = "references/core-scan.md";
    expect(sourceDigests[source]).toBe(
      sha256(await readFile(join(PLUGIN_ROOT, source))),
    );
  });

  test("a changed diff workflow requires a compatible SDK", async () => {
    const changed = await temporaryDirectory();
    await mkdir(join(changed, "skills/security-diff-scan"), {
      recursive: true,
    });
    await writeFile(
      join(changed, "skills/security-diff-scan/SKILL.md"),
      "Changed workflow\n",
    );
    await expect(
      customDiscoveryPrompt(changed, "security-diff-scan", false),
    ).rejects.toThrow("incompatible");
  });

  test("the bundled Codex applies invocation-only restrictions over the selected profile", async () => {
    const home = await temporaryDirectory();
    const marketplace = await createMarketplace(home, PLUGIN_ROOT);
    const command = resolveCodexCommand({}).command;
    const run = (args: string[]) =>
      execFileSync(command, args, {
        env: {
          PATH: process.env["PATH"],
          SystemRoot: process.env["SystemRoot"],
          TEMP: process.env["TEMP"],
          TMP: process.env["TMP"],
          CODEX_HOME: home,
        },
        encoding: "utf8",
        windowsHide: true,
      });
    run(["plugin", "marketplace", "add", marketplace]);
    run(["plugin", "add", "--json", "codex-security@codex-security-sdk"]);
    const settings = {
      mcp_servers: {
        "codex-security": { disabled_tools: ["user_disabled_tool"] },
      },
    };
    const config = resolveCodexProfile(
      await customValidationConfig(
        { profile: "review", profiles: { review: settings } },
        PLUGIN_ROOT,
      ),
    );
    const server = (config["mcp_servers"] as Record<string, unknown>)[
      "codex-security"
    ] as Record<string, unknown>;
    const overrides = Object.entries(server).flatMap(([key, value]) => [
      "-c",
      `mcp_servers.codex-security.${key}=${JSON.stringify(value)}`,
    ]);
    const effective = JSON.parse(
      run([...overrides, "mcp", "get", "codex-security", "--json"]),
    );
    expect(effective.disabled_tools).toContain("complete_codex_security_scan");
    expect(effective.disabled_tools).toContain("user_disabled_tool");
    expect(config).not.toHaveProperty("profile");
    expect(config).not.toHaveProperty("profiles");
    expect(effective.transport.cwd).toBe(resolve(PLUGIN_ROOT));
    const ordinary = JSON.parse(
      run(["mcp", "get", "codex-security", "--json"]),
    );
    expect(ordinary.disabled_tools).toBeNull();
  });
});

test("custom validation rejects invalid MCP settings instead of losing tool restrictions", async () => {
  const plugin = await temporaryDirectory();
  const manifest = (server: JsonValue) =>
    writeFile(
      join(plugin, ".mcp.json"),
      JSON.stringify({ mcpServers: { "codex-security": server } }),
    );
  await manifest({});
  await expect(
    customValidationConfig({ mcp_servers: [] }, plugin),
  ).rejects.toThrow("Invalid custom validation MCP server table");
  const invalid: JsonValue[] = [
    "server",
    { disabled_tools: "user_disabled_tool" },
    { disabled_tools: [42] },
    { cwd: 42 },
  ];
  for (const server of invalid) {
    const mcp_servers = { "codex-security": server };
    await expect(
      customValidationConfig({ mcp_servers }, plugin),
    ).rejects.toThrow("Invalid custom validation MCP server settings");
  }
  await manifest({ disabled_tools: "disabled" });
  await expect(customValidationConfig({}, plugin)).rejects.toThrow(
    "Invalid custom validation plugin MCP server",
  );
});

const unexpectedValidation = rejecting("unexpected validation");
