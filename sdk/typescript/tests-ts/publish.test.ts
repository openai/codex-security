import { sha256 } from "./support/finding-identity.js";
import { readJson, readJsonLines } from "./support/json.js";
import { cancelInspection } from "./support/workbench-fakes.js";
import {
  publicationData,
  publisherProcess,
  readPid,
} from "./support/publication.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";
import { nodeCommand } from "./support/shell.js";
import { randomUUID } from "node:crypto";
import * as childProcess from "node:child_process";
import { once } from "node:events";
import { writeFileSync } from "node:fs";
import * as filesystem from "node:fs/promises";
import { CodexSecurityError } from "../src/errors.js";
import {
  appendFile,
  mkdir,
  readFile,
  readdir,
  rename,
  stat,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { promisify } from "node:util";
import {
  InternalLinearError,
  NetworkLinearError,
  UnknownLinearError,
} from "@linear/sdk";
import { afterEach, describe, expect, spyOn, test, mock } from "bun:test";
import { requestMetadata } from "./support/request-metadata.js";
import { VERSION } from "../src/version.js";
import {
  checkScanPublicationInternal,
  forceTerminatePublicationProcesses,
  publishScanInternal,
  READ_PUBLICATION_COMMAND,
  terminatePublicationProcessGroup,
  type PublicationCodexResult,
  type PublishScanDependencies,
  type PublishScanOptions,
  type PublishScanProgress,
  type PublishedScanIssue,
  type PublishScanResult,
} from "../src/publish.js";
import type {
  PreparedPublicationIssue,
  PreparedScanPublication,
} from "../src/publication.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { rejecting, throwing } from "./support/errors.js";
import type { PublicationTelemetry } from "../src/publication-telemetry.js";

const copyPublishedIssues: PublishScanDependencies["recordPublishedIssues"] =
  async (_prepared, issues) => [...issues];

test.each(["failed", "canceled", "timeout"] as const)(
  "observes publication %s before preparation and preserves the original error",
  async (outcome) => {
    const controller = new AbortController();
    const reason =
      outcome === "timeout"
        ? new DOMException("Publication timed out", "TimeoutError")
        : new Error("Synthetic preparation failure");
    if (outcome !== "failed") controller.abort(reason);
    const observations: PublicationTelemetry[] = [];
    let preparations = 0;
    await expect(
      publishScanInternal(
        "scan",
        {
          ...OPTIONS,
          signal: controller.signal,
          onTelemetry: (event) => {
            observations.push(event);
            throw new Error("Synthetic observer failure");
          },
        },
        dependencies(preparedPublication(), {
          prepare: async () => {
            preparations++;
            throw reason;
          },
        }),
      ),
    ).rejects.toBe(reason);
    expect(preparations).toBe(outcome === "failed" ? 1 : 0);
    expect(observations).toEqual([
      expect.objectContaining({
        destination: "linear",
        outcome: outcome === "timeout" ? "failed" : outcome,
        attempted: false,
        counts: {
          selected: null,
          submitted: 0,
          created: 0,
          reused: 0,
          acknowledged: 0,
          failed: 0,
        },
      }),
    ]);
  },
);

for (const [fileName, cleanupFails] of [
  ["issues.jsonl", false],
  ["publication.json", false],
  ["publication.json", true],
] as const) {
  const title = `cleans failed handoff construction: ${fileName}, cleanupFails=${cleanupFails}`;
  test(title, async () => {
    if (runTestInSubprocess(import.meta.path, title)) return;
    const publication = preparedPublication();
    const unexpected = mock(throwing("Handoff construction failed."));
    const injected = dependencies(publication, {
      runCodex: unexpected,
      recordPublishedIssues: unexpected,
      writeReceipt: unexpected,
    });
    const root = publicationHandoffRoot(injected);
    const sibling = join(root, "existing-evidence");
    await mkdir(sibling, { recursive: true });
    await writeFile(join(sibling, "keep"), "existing evidence");
    const failure = new Error("Synthetic initial handoff write failure");
    const originalWrite = filesystem.writeFile;
    const originalRemove = filesystem.rm;
    let directory = "";
    using _write = spyOn(filesystem, "writeFile").mockImplementation(
      async (...args) => {
        const file = String(args[0]);
        if (basename(file) === fileName) {
          directory = dirname(file);
          await originalWrite(
            file,
            fileName === "issues.jsonl" ? "" : "{",
            args[2],
          );
          throw failure;
        }
        return originalWrite(...args);
      },
    );
    using remove = spyOn(filesystem, "rm").mockImplementation(
      async (...args) => {
        if (cleanupFails) throw new Error("Synthetic cleanup failure");
        return originalRemove(...args);
      },
    );
    await expect(
      publishScanInternal(
        "scan",
        { ...OPTIONS, onProgress: unexpected },
        injected,
      ),
    ).rejects.toBe(failure);
    expect(directory).not.toBe("");
    if (cleanupFails) expect(remove.mock.calls[0]?.[0]).toBe(directory);
    expect(await readFile(join(sibling, "keep"), "utf8")).toBe(
      "existing evidence",
    );
    if (cleanupFails) {
      expect(await readFile(join(directory, fileName), "utf8")).toBe("{");
    } else {
      expect(await readdir(root)).toEqual(["existing-evidence"]);
    }
    expect(unexpected).not.toHaveBeenCalled();
  });
}

test("returns completed publication when cancellation arrives during receipt persistence", async () => {
  const publication = preparedPublication();
  const controller = new AbortController();
  const receipts: PublishScanResult[] = [];
  const result = await publishScanInternal(
    "scan",
    { ...OPTIONS, signal: controller.signal },
    dependencies(publication, {
      writeReceipt: async (receipt) => {
        receipts.push(receipt);
        controller.abort(new Error("Cancellation after saved receipt"));
      },
    }),
  );
  expect(receipts).toHaveLength(1);
  expect(result.counts).toEqual({ findings: 1, created: 1, failed: 0 });
});

const lateAbort =
  "a late abort during handoff cleanup keeps the completed receipt";
test(lateAbort, async () => {
  if (runTestInSubprocess(import.meta.path, lateAbort)) return;
  const controller = new AbortController();
  const remove = filesystem.rm;
  using _rm = spyOn(filesystem, "rm").mockImplementation(async (...args) => {
    await remove(...args);
    controller.abort();
  });
  const onTelemetry = mock();
  const options = { ...OPTIONS, signal: controller.signal, onTelemetry };
  const result = await publish(preparedPublication(), options, {});
  expect(controller.signal.aborted).toBe(true);
  expect(result.counts.created).toBe(1);
  expect(result.telemetry?.outcome).toBe("completed");
  expect(onTelemetry).toHaveBeenCalledWith(result.telemetry);
});

test("preserves replaced handoff diagnostics when every connector outcome failed", async () => {
  const publication = preparedPublication();
  const receipts: PublishScanResult[] = [];
  const injected = dependencies(publication, {
    runCodex: async (_command, _args, input) => {
      const file = publicationData(input).handoffFile;
      await rename(file, `${file}.saved`);
      await mkdir(file);
      return successfulCodexResult(
        issueEvent(publication.issues[0]!, {
          status: "failed",
          error: "Synthetic connector failure",
        }),
      );
    },
    writeReceipt: recordReceipts(receipts),
  });
  await expect(publishScanInternal("scan", OPTIONS, injected)).rejects.toThrow(
    "handoff was replaced or removed.",
  );
  expect(receipts.length).toBeGreaterThan(0);
  for (const receipt of receipts) {
    expect(receipt.indeterminate).toBe(true);
    expect(receipt.warnings?.join(" ")).toContain(
      "handoff was replaced or removed.",
    );
    expect(receipt.failed[0]?.error).toBe("Synthetic connector failure");
  }
});

function issueMapping(record: Record<string, unknown>) {
  return [record["findingId"], record["issueIdentifier"]];
}

const OPTIONS: PublishScanOptions = {
  destination: "linear",
  teamId: "team-example",
  projectId: "project-example",
};
const CLAIM_COLLISION_ERROR =
  "Codex wrote a Linear publication that reused or relabeled a claim across incompatible publication evidence.";
const { temporaryDirectory, cleanup, temporaryDirectories } =
  createApiTestFixtures("codex-security-publication-environment-", false);

afterEach(cleanup);

function preparedPublication(
  count = 1,
  scanId = "scan-example",
): PreparedScanPublication {
  return {
    scanId,
    scanDirectory: join(tmpdir(), "completed-scan"),
    destination: {
      type: "linear",
      teamId: OPTIONS.teamId,
      projectId: OPTIONS.projectId,
    },
    issues: Array.from({ length: count }, (_, index) => ({
      findingId: `finding-${index + 1}`,
      occurrenceId: `occurrence-${index + 1}`,
      title: `[Codex Security][HIGH] Synthetic finding ${index + 1}`,
      description: [
        `**Finding ID:** finding-${index + 1}`,
        `**Occurrence ID:** occurrence-${index + 1}`,
        "",
        `Finding ${index + 1}`,
        "",
        "```ts",
        "unsafe(input)",
        "```",
      ].join("\n"),
      priority: 2,
    })),
  };
}

function toolEvent(
  issue: PreparedPublicationIssue,
  options: {
    status?: "completed" | "failed" | "in_progress";
    error?: string;
    identifier?: string;
    url?: string;
  } = {},
) {
  const identifier = options.identifier ?? `SEC-${issue.findingId.slice(8)}`;
  const url = options.url ?? `https://linear.app/example/issue/${identifier}`;
  const status = options.status ?? "completed";
  const response: { result?: unknown; error?: { message: string } } =
    status === "in_progress"
      ? {}
      : status === "failed"
        ? { error: { message: options.error ?? "Issue creation failed." } }
        : { result: { content: [], structured_content: { identifier, url } } };
  return {
    type: status === "in_progress" ? "item.started" : "item.completed",
    item: {
      id: `tool-${issue.findingId}`,
      type: "mcp_tool_call",
      server: "codex_apps",
      tool: "linear_save_issue",
      arguments: {
        team: OPTIONS.teamId,
        project: OPTIONS.projectId,
        title: issue.title,
        description: issue.description,
        ...(issue.priority === undefined ? {} : { priority: issue.priority }),
      },
      status,
      ...response,
    },
  };
}

function issueEvent(...args: Parameters<typeof toolEvent>) {
  return JSON.stringify(toolEvent(...args));
}

function issueEventWithResult(
  issue: PreparedPublicationIssue,
  result: unknown,
  status: "completed" | "failed" = "completed",
) {
  const event = toolEvent(issue);
  event.item.status = status;
  event.item.result = result;
  return JSON.stringify(event);
}

function dependencies(
  publication: PreparedScanPublication,
  {
    invocation = {},
    ...overrides
  }: Partial<PublishScanDependencies> & {
    invocation?: Partial<PublicationCodexResult>;
  } = {},
): PublishScanDependencies {
  const stateDirectory = join(
    tmpdir(),
    `codex-security-publication-test-${randomUUID()}`,
  );
  temporaryDirectories.track(stateDirectory);
  return {
    environment: {
      ...process.env,
      CODEX_SECURITY_LINEAR_API_KEY: "",
      CODEX_SECURITY_STATE_DIR: stateDirectory,
    },
    prepare: async () => publication,
    linearClient: throwing("Direct publication requires a test client."),
    resolveCodex: () => ({ command: "synthetic-codex" }),
    runCodex: async () => ({
      exitCode: 0,
      stdout: publication.issues.map((issue) => issueEvent(issue)).join("\n"),
      stderr: "",
      ...invocation,
    }),
    preparePublicationStore: async () => undefined,
    recordPublishedIssues: copyPublishedIssues,
    writeReceipt: async () => undefined,
    ...overrides,
  };
}

function publish(
  publication: PreparedScanPublication,
  options: PublishScanOptions,
  overrides: Parameters<typeof dependencies>[1],
) {
  return publishScanInternal(
    publication.scanDirectory,
    options,
    dependencies(publication, overrides),
  );
}

type LinearClient = ReturnType<
  NonNullable<PublishScanDependencies["linearClient"]>
>;
type LinearIssueInput = Parameters<LinearClient["createIssue"]>[0];

function linearApiClient(
  publication: PreparedScanPublication,
  options: {
    create?: (
      input: LinearIssueInput,
      signal: AbortSignal | null | undefined,
    ) => Promise<void> | void;
    result?: (
      input: LinearIssueInput,
      index: number,
    ) => { identifier: string; url: string };
    response?: (
      input: LinearIssueInput,
      index: number,
    ) =>
      | {
          success: boolean;
          issue: Promise<{ identifier: string; url: string } | undefined>;
        }
      | undefined;
  } = {},
): NonNullable<PublishScanDependencies["linearClient"]> {
  return ({ signal, redirect }) => {
    expect(redirect).toBe("error");
    return {
      users: async (query: Parameters<LinearClient["users"]>[0]) => {
        expect(query?.filter?.email).toEqual({
          eqIgnoreCase: "teammate@example.test",
        });
        return { nodes: [{ id: "assignee-from-email" }] };
      },
      createIssue: async (input: LinearIssueInput) => {
        await options.create?.(input, signal);
        const index = publication.issues.findIndex(
          ({ title }) => title === input.title,
        );
        const response = options.response?.(input, index);
        if (response !== undefined) return response;
        const identifier = `SEC-${index + 1}`;
        const result = options.result?.(input, index) ?? {
          identifier,
          url: `https://linear.app/example/issue/${identifier}`,
        };
        return {
          success: true,
          issue: Promise.resolve(result),
        };
      },
    } as unknown as LinearClient;
  };
}

function handoffRecord(
  publication: PreparedScanPublication,
  issue: PreparedPublicationIssue,
  options: {
    identifier?: string;
    identifierKey?: "issueIdentifier" | "identifier" | "id";
    url?: string;
    error?: string;
  } = {},
): Record<string, unknown> {
  return {
    scanId: publication.scanId,
    findingId: issue.findingId,
    occurrenceId: issue.occurrenceId,
    ...(options.error === undefined
      ? {
          [options.identifierKey ?? "issueIdentifier"]:
            options.identifier ?? `SEC-${issue.findingId.slice(8)}`,
          ...(options.url === undefined ? {} : { url: options.url }),
        }
      : { error: options.error }),
    arguments: {
      team: publication.destination.teamId,
      ...(publication.destination.projectId === undefined
        ? {}
        : { project: publication.destination.projectId }),
      title: issue.title,
      description: issue.description,
      ...(issue.priority === undefined ? {} : { priority: issue.priority }),
    },
  };
}

async function writeHandoff(
  input: string,
  records: readonly (Record<string, unknown> | string)[],
): Promise<void> {
  const { handoffFile } = publicationData(input);
  await appendFile(
    handoffFile,
    `${records
      .map((record) =>
        typeof record === "string" ? record : JSON.stringify(record),
      )
      .join("\n")}\n`,
    "utf8",
  );
}

function linearDirectory(state: string) {
  return join(state, "publications", "linear");
}

function publicationHandoffRoot(injected: PublishScanDependencies) {
  return join(
    linearDirectory(injected.environment!["CODEX_SECURITY_STATE_DIR"]!),
    "handoffs",
  );
}

function readReceipt(state: string, scanId: string) {
  return readJson<PublishScanResult>(
    join(linearDirectory(state), sha256(scanId) + ".json"),
  );
}

async function retainedRecords(injected: PublishScanDependencies) {
  const root = publicationHandoffRoot(injected);
  const entries = await readdir(root);
  expect(entries).toHaveLength(1);
  return readJsonLines<Record<string, unknown>>(
    join(root, entries[0]!, "issues.jsonl"),
  );
}

async function publicationEventsFile(handoffFile: string): Promise<string> {
  const directory = dirname(handoffFile);
  const files = (await readdir(directory)).filter(
    (name) => name.startsWith("events-") && name.endsWith(".jsonl"),
  );
  expect(files).toHaveLength(1);
  return join(directory, files[0]!);
}

describe("skip-recorded publication", () => {
  test("forwards cancellation into read-only history inspection", async () => {
    const publication = preparedPublication();
    const controller = new AbortController();
    const reason = new Error("Retry inspection canceled.");
    await expect(
      publishScanInternal(
        "scan",
        { ...OPTIONS, skipExisting: true, signal: controller.signal },
        dependencies(publication, {
          inspectPublicationStore: cancelInspection(controller, reason),
          preparePublicationStore: rejecting(
            "Canceled retries must not write history.",
          ),
          resolveCodex: throwing("Canceled retries must not start Codex."),
        }),
      ),
    ).rejects.toBe(reason);
  });

  test("keeps the default create-new behavior and makes opt-in previews read-only", async () => {
    const publication = preparedPublication(2);
    const recorded: PublishedScanIssue = {
      findingId: "finding-1",
      occurrenceId: "occurrence-1",
      issueIdentifier: "SEC-101",
    };
    const injected = dependencies(publication, {
      inspectPublicationStore: async (prepared) => {
        expect(prepared).toBe(publication);
        return [recorded];
      },
      preparePublicationStore: rejecting("Previews must not write history."),
      resolveCodex: throwing("Previews must not start Codex."),
      runCodex: rejecting("Previews must not start Codex."),
      writeReceipt: rejecting("Previews must not write receipts."),
    });
    const ordinary = await publishScanInternal(
      "scan",
      { ...OPTIONS, dryRun: true },
      {
        ...injected,
        inspectPublicationStore: rejecting("Ordinary previews stay offline."),
      },
    );
    expect(ordinary).toEqual({
      scanId: "scan-example",
      uploadId: "scan-example",
      destination: publication.destination,
      created: [],
      failed: [],
      counts: { findings: 2, created: 0, failed: 0 },
      dryRun: true,
      issues: publication.issues,
      telemetry: expect.objectContaining({
        outcome: "preview",
        attempted: false,
      }),
    });
    expect(ordinary).not.toHaveProperty("skipped");
    const preview = await publishScanInternal(
      "scan",
      { ...OPTIONS, dryRun: true, skipExisting: true },
      injected,
    );
    expect(preview.issues).toEqual([publication.issues[1]!]);
    expect(preview.skipped).toEqual([recorded]);
    expect(preview.counts).toEqual({
      findings: 2,
      created: 0,
      failed: 0,
      skipped: 1,
    });
  });

  test("stops an opt-in retry when its history cannot be verified", async () => {
    const publication = preparedPublication();
    await expect(
      publishScanInternal(
        "scan",
        { ...OPTIONS, skipExisting: true },
        dependencies(publication, {
          inspectPublicationStore: rejecting("History is unavailable."),
          resolveCodex: throwing("Must not publish without verified history."),
        }),
      ),
    ).rejects.toThrow("History is unavailable.");
  });
});
describe("direct Linear API publication", () => {
  const options = { ...OPTIONS, linearApiKey: "synthetic-key" };
  const issue = {
    id: "10000000-0000-4000-8000-000000000001",
    identifier: "SEC-1",
    url: "https://linear.app/example/issue/SEC-1",
  };
  type Payload = Awaited<ReturnType<LinearClient["createIssue"]>>;
  function recoveryClient(methods: {
    createIssue?: (input: LinearIssueInput) => Promise<{
      success: Payload["success"];
      issueId?: Payload["issueId"];
      readonly issue?: Promise<typeof issue | undefined> | undefined;
    }>;
    issue?: (id: string) => Promise<typeof issue>;
  }) {
    return () => methods as LinearClient;
  }

  function checkHistory({
    environment,
    prepare,
    inspectPublicationStore,
  }: PublishScanDependencies) {
    return checkScanPublicationInternal("scan", OPTIONS, {
      environment,
      prepare,
      inspectPublicationStore,
    });
  }

  function interruptedCreate() {
    return mock(async () => ({
      success: true,
      issueId: issue.id,
      get issue(): never {
        throw new Error("Synthetic readback denied");
      },
    }));
  }

  for (const hasId of [true, false]) {
    const restart = `restarts before Linear lookup with ${hasId ? "an ID" : "no ID"}`;
    test(restart, async () => {
      const injected = dependencies(preparedPublication());

      if (
        !runTestInSubprocess(import.meta.path, restart, {
          TEST_ACK_STATE: injected.environment!["CODEX_SECURITY_STATE_DIR"]!,
        })
      ) {
        injected.environment!["CODEX_SECURITY_STATE_DIR"] =
          process.env["TEST_ACK_STATE"]!;
        injected.linearClient = recoveryClient({
          createIssue: async () => ({
            success: true,
            issueId: hasId ? issue.id : undefined,
            get issue() {
              // Simulate an abrupt restart before the readback request.
              return process.exit(0);
            },
          }),
        });
        await publishScanInternal("scan", options, injected);
        throw new Error("Expected the subprocess to stop at readback.");
      }
      const lookup = mock(async (_id: string) => issue);
      injected.linearClient = recoveryClient({ issue: lookup });
      const retry = publishScanInternal("scan", options, injected);
      if (!hasId) {
        await expect(retry).rejects.toThrow("without a usable issue ID");
        return;
      }
      expect((await retry).created).toMatchObject([
        { issueIdentifier: issue.identifier },
      ]);
      expect(lookup.mock.calls).toEqual([[issue.id]]);
    });
  }

  const failedWrite =
    "blocks a blind retry when saving the acknowledged ID fails";
  test(failedWrite, async () => {
    if (runTestInSubprocess(import.meta.path, failedWrite)) return;
    const createIssue = interruptedCreate();
    const injected = dependencies(preparedPublication(), {
      linearClient: recoveryClient({ createIssue }),
    });
    const { open } = filesystem;
    let failOnce = true;
    using _open = spyOn(filesystem, "open").mockImplementation(
      async (path, flags, mode) => {
        if (failOnce && String(path).endsWith(".pending") && flags === "wx") {
          failOnce = false;
          throw new Error("Synthetic write failure");
        }
        return open(path, flags, mode);
      },
    );
    const run = () => publishScanInternal("scan", options, injected);
    await expect(run()).rejects.toThrow("could not be saved");
    await expect(run()).rejects.toThrow("without a usable issue ID");
    expect(createIssue).toHaveBeenCalledTimes(1);
  });

  test("retries verify an acknowledged issue without creating it again", async () => {
    const createIssue = interruptedCreate();
    let readback: typeof issue = { ...issue, id: randomUUID() };
    const lookup = mock(async (_id: string) => readback);
    const receipts: PublishScanResult[] = [];
    const injected = dependencies(preparedPublication(), {
      inspectPublicationStore: async () =>
        createIssue.mock.calls.length
          ? [
              {
                findingId: "finding-1",
                occurrenceId: "occurrence-1",
                issueIdentifier: "SEC-101",
              },
            ]
          : [],
      writeReceipt: recordReceipts(receipts),
      linearClient: recoveryClient({ createIssue, issue: lookup }),
    });
    const run = () =>
      publishScanInternal("scan", { ...options, skipExisting: true }, injected);

    await expect(run()).rejects.toThrow("could not verify");
    expect(receipts.at(-1)?.telemetry?.counts).toMatchObject({
      created: 0,
      acknowledged: 1,
    });
    const preview = await publishScanInternal(
      "scan",
      { ...options, skipExisting: true, dryRun: true },
      injected,
    );
    expect(preview.skipped).toEqual([]);
    expect(preview.issues).toHaveLength(1);
    await expect(checkHistory(injected)).resolves.toMatchObject({
      recorded: [],
      counts: { findings: 1, recorded: 0, pending: 1 },
    });
    await expect(
      publishScanInternal("scan", OPTIONS, injected),
    ).rejects.toThrow("already acknowledged");
    await expect(run()).rejects.toThrow("could not verify");
    readback = { ...issue, url: "https://unrelated.example/issue/SEC-1" };
    await expect(run()).rejects.toThrow("could not verify");
    readback = issue;
    expect((await run()).created).toMatchObject([{ issueIdentifier: "SEC-1" }]);
    expect(lookup.mock.calls).toEqual([[issue.id], [issue.id], [issue.id]]);
    expect(createIssue).toHaveBeenCalledTimes(1);
    // A later deliberate publication is free to create another issue.
    await expect(
      publishScanInternal("scan", options, injected),
    ).rejects.toThrow("could not verify");
    expect(createIssue).toHaveBeenCalledTimes(2);
  });

  test("a failed partial receipt still resumes only the acknowledged destination", async () => {
    const createIssue = interruptedCreate();
    const lookup = mock(async (_id: string) => issue);
    const injected = dependencies(preparedPublication(), {
      linearClient: recoveryClient({ createIssue, issue: lookup }),
      writeReceipt: rejecting("Synthetic receipt storage failure"),
    });
    await expect(
      publishScanInternal("scan", options, injected),
    ).rejects.toThrow(
      "partial receipt could not be saved: Synthetic receipt storage failure",
    );

    const another = preparedPublication();
    another.destination.projectId = "another-project";
    const createAnother = mock(async () => ({ success: false }));
    await expect(
      publishScanInternal(
        "scan",
        { ...options, projectId: "another-project" },
        {
          ...injected,
          prepare: async () => another,
          linearClient: recoveryClient({
            createIssue: createAnother,
            issue: lookup,
          }),
          writeReceipt: async () => {},
        },
      ),
    ).resolves.toMatchObject({ counts: { created: 0, failed: 1 } });
    expect(createAnother).toHaveBeenCalledTimes(1);
    expect(lookup).not.toHaveBeenCalled();

    const recovered = await publishScanInternal("scan", options, {
      ...injected,
      writeReceipt: async () => {},
    });
    expect(recovered.created).toMatchObject([
      { issueIdentifier: issue.identifier },
    ]);
    expect(createIssue).toHaveBeenCalledTimes(1);
    expect(lookup.mock.calls).toEqual([[issue.id]]);
  });

  test.each([false, true])(
    "a create without an issue ID requires reconciliation (lookup throws: %s)",
    async (denied) => {
      const createIssue = mock(async () => ({
        success: true,
        get issue() {
          if (denied) throw new Error("Synthetic readback denied");
          return undefined;
        },
      }));
      const receipts: PublishScanResult[] = [];
      const injected = dependencies(preparedPublication(), {
        writeReceipt: recordReceipts(receipts),
        linearClient: recoveryClient({ createIssue }),
      });
      await expect(
        publishScanInternal("scan", options, injected),
      ).rejects.toThrow("could not verify");
      await expect(
        publishScanInternal("scan", options, injected),
      ).rejects.toThrow("without a usable issue ID");
      await expect(checkHistory(injected)).rejects.toThrow(
        "without a usable issue ID",
      );
      expect(receipts.at(-1)?.telemetry?.counts.acknowledged).toBe(1);
      expect(createIssue).toHaveBeenCalledTimes(1);
    },
  );

  test("uses the environment key to assign a project issue by email", async () => {
    const publication = preparedPublication();
    const create = mock<(input: LinearIssueInput) => void>();
    const linearClient = mock(linearApiClient(publication, { create }));
    const injected = dependencies(publication, {
      linearClient,
      resolveCodex: throwing("Direct publication must not start Codex."),
    });
    injected.environment!["CODEX_SECURITY_LINEAR_API_KEY"] = "environment-key";
    await publishScanInternal(
      publication.scanDirectory,
      { ...OPTIONS, assigneeId: "teammate@example.test" },
      injected,
    );
    expect(linearClient.mock.calls[0]![0].apiKey).toBe("environment-key");
    expect(create.mock.calls.map(([input]) => input)).toEqual([
      {
        teamId: OPTIONS.teamId,
        projectId: OPTIONS.projectId,
        title: publication.issues[0]!.title,
        description: publication.issues[0]!.description,
        priority: 2,
        assigneeId: "assignee-from-email",
      },
    ]);
  });

  test("direct publication distinguishes rejected writes from missing acknowledgements", async () => {
    const publication = preparedPublication(7);
    const sdkErrors = [
      new NetworkLinearError(),
      new UnknownLinearError(),
      new InternalLinearError(),
    ];
    const diagnostics = [
      "lost response",
      "status unknown",
      "server error",
      "readback failed",
      "Linear did not create an issue.",
      "permission denied",
    ];
    const receipts: PublishScanResult[] = [];
    const persisted = mock(copyPublishedIssues);
    const progress: PublishScanProgress[] = [];
    const injected = dependencies(publication, {
      linearClient: linearApiClient(publication, {
        response: (_input, index) => {
          const error = sdkErrors[index];
          if (error) {
            error.message = diagnostics[index]!;
            throw error;
          }
          if (index === 3)
            return {
              success: true,
              get issue() {
                return Promise.reject(new Error("readback failed"));
              },
            };
          if (index === 4)
            return { success: true, issue: Promise.resolve(undefined) };
          if (index === 5) throw new Error("permission denied");
          return undefined;
        },
      }),
      recordPublishedIssues: persisted,
      writeReceipt: recordReceipts(receipts),
    });
    await expect(
      publishScanInternal(
        "scan",
        {
          ...OPTIONS,
          linearApiKey: "key",
          onProgress: (e) => progress.push(e),
        },
        injected,
      ),
    ).rejects.toThrow("could not verify every completed mutation");
    expect(persisted.mock.lastCall?.[1].map((i) => i.issueIdentifier)).toEqual([
      "SEC-7",
    ]);
    const failures = diagnostics.map((error, index) => ({
      findingId: `finding-${index + 1}`,
      error,
    }));
    expect(receipts.at(-1)).toMatchObject({
      indeterminate: true,
      created: [{ findingId: "finding-7", issueIdentifier: "SEC-7" }],
      failed: failures,
    });
    expect(
      progress
        .filter((e) => e.type === "issue_completed")
        .map((e) => e.issueIdentifier ?? e.error),
    ).toEqual([...diagnostics, "SEC-7"]);
    expect(
      progress.flatMap((event) =>
        event.type === "issue_completed" && event.indeterminate
          ? [event.findingId]
          : [],
      ),
    ).toEqual(failures.slice(0, 5).map((failure) => failure.findingId));
    const handoffs = await retainedRecords(injected);
    expect(handoffs).toHaveLength(7);
    for (const failure of failures) {
      const record = handoffs.find((r) => r["findingId"] === failure.findingId);
      expect(record?.["error"]).toBe(failure.error);
      expect(record?.["possibleMutation"]).toBe(
        failure.findingId === "finding-6" ? undefined : true,
      );
    }
  });

  test("optional observers cannot block direct publication or its receipt", async () => {
    const publication = preparedPublication();
    const events: string[] = [];
    const receipts: PublishScanResult[] = [];
    const result = await publish(
      publication,
      {
        ...OPTIONS,
        linearApiKey: "key",
        onProgress: (event) => {
          events.push(event.type);
          if (event.type === "started") throw new Error("Display failed");
          if (event.type === "handoff_recorded")
            return new Promise<void>(() => {});
          return Promise.reject(new Error("Display rejected"));
        },
      },
      {
        linearClient: linearApiClient(publication),
        writeReceipt: recordReceipts(receipts),
      },
    );
    expect(result.created.map((i) => i.issueIdentifier)).toEqual(["SEC-1"]);
    expect(receipts.at(-1)).toEqual(result);
    expect(events).toEqual([
      "started",
      "handoff_recorded",
      "issue_completed",
      "completed",
    ]);
  });

  test("later direct handoff rows remain readable after consecutive short and failed appends", async () => {
    const publication = preparedPublication(21);
    const failure = new Error("append failed");
    const created = mock(() => {});
    const persisted = mock(copyPublishedIssues);
    const writeReceipt = mock(async () => {});
    const recorded: string[] = [];
    const injected = dependencies(publication, {
      linearClient: linearApiClient(publication, { create: created }),
      recordPublishedIssues: persisted,
      writeReceipt,
    });
    const append = filesystem.appendFile;
    // Persistence finishes in any order. Assert against the order of actual handoff writes.
    const attempts: string[] = [];
    let handoffFile = "";
    using _append = spyOn(filesystem, "appendFile").mockImplementation(
      async (file, data, options) => {
        if (
          typeof file !== "string" ||
          !file.startsWith(publicationHandoffRoot(injected)) ||
          !file.endsWith("issues.jsonl")
        )
          return append(file, data, options);
        handoffFile = file;
        const text = String(data);
        // Fail before writing, in the middle of two rows, before a newline and after a full row.
        const cut = [0, 6, 6, text.length - 1, text.length][attempts.length];
        attempts.push(JSON.parse(text).findingId);
        if (cut === undefined) return append(file, data, options);
        await append(file, text.slice(0, cut), options);
        throw failure;
      },
    );
    const pending = publishScanInternal(
      "scan",
      {
        ...OPTIONS,
        linearApiKey: "key",
        onProgress: (e) => {
          if (e.type === "handoff_recorded") recorded.push(e.findingId);
        },
      },
      injected,
    );
    await expect(pending).rejects.toMatchObject({
      cause: failure,
      message: expect.stringMatching(
        /append failed.*recover it before retrying/u,
      ),
    });
    expect(created).toHaveBeenCalledTimes(20);
    expect(persisted).not.toHaveBeenCalled();
    expect(writeReceipt).not.toHaveBeenCalled();
    expect(attempts.toSorted()).toEqual(
      publication.issues
        .slice(0, 20)
        .map((i) => i.findingId)
        .sort(),
    );
    expect(recorded).toEqual(attempts.slice(5));
    const lines = (await readFile(handoffFile, "utf8"))
      .split("\n")
      .filter(Boolean);
    expect(lines.slice(0, 2).map((partial) => partial.length)).toEqual([5, 5]);
    expect(lines.slice(2).map((line) => JSON.parse(line))).toEqual(
      attempts.slice(3).map((id) => {
        const index = publication.issues.findIndex(
          (issue) => issue.findingId === id,
        );
        return handoffRecord(publication, publication.issues[index]!, {
          url: `https://linear.app/example/issue/SEC-${index + 1}`,
        });
      }),
    );
  });

  test("completes direct batches before continuing and preserves individual failures", async () => {
    const publication = preparedPublication(23);
    const updates: PublishScanProgress[] = [];
    let started = 0;
    let completed = 0;
    let completedAtFirstHandoffProgress: number | undefined;
    let completedAtFirstIssueProgress: number | undefined;
    const firstBatchStarted = Promise.withResolvers<void>();
    const result = await publish(
      publication,
      {
        ...OPTIONS,
        linearApiKey: "synthetic-key",
        onProgress: (event) => {
          updates.push(event);
          if (event.type === "handoff_recorded" && event.recorded === 1)
            completedAtFirstHandoffProgress = completed;
          if (
            event.type === "issue_completed" &&
            completedAtFirstIssueProgress === undefined
          ) {
            completedAtFirstIssueProgress = completed;
          }
        },
      },
      {
        linearClient: linearApiClient(publication, {
          create: async (input) => {
            const index = publication.issues.findIndex(
              ({ title }) => title === input.title,
            );
            started += 1;
            if (started === 20) firstBatchStarted.resolve();
            if (index < 20) await firstBatchStarted.promise;
            else expect(completed).toBeGreaterThanOrEqual(20);
            completed += 1;
            if (index === 21) throw new Error("Linear rejected this finding.");
          },
        }),
      },
    );

    expect(started).toBe(23);
    expect(result.counts).toEqual({ findings: 23, created: 22, failed: 1 });
    expect(result.failed).toEqual([
      { findingId: "finding-22", error: "Linear rejected this finding." },
    ]);
    expect(completedAtFirstHandoffProgress).toBe(20);
    expect(completedAtFirstIssueProgress).toBe(23);
    expect(
      updates.filter((event) => event.type === "handoff_recorded"),
    ).toHaveLength(23);
    expect(
      updates
        .filter((event) => event.type === "issue_completed")
        .map((event) => event.findingId),
    ).toEqual(publication.issues.map((issue) => issue.findingId));
  });

  test("does not emit terminal direct successes before duplicate identity reconciliation", async () => {
    const publication = preparedPublication(3);
    const duplicateIdentifier = "SYNTH-107";
    const duplicateUrl = "https://linear.app/example/issue/SYNTH-107";
    const updates: PublishScanProgress[] = [];
    const receipts: PublishScanResult[] = [];
    let persisted: string[] = [];
    const injected = dependencies(publication, {
      linearClient: linearApiClient(publication, {
        result: (_input, index) =>
          index < 2
            ? {
                identifier: duplicateIdentifier,
                url: duplicateUrl,
              }
            : {
                identifier: "SEC-3",
                url: "https://linear.app/example/issue/SEC-3",
              },
      }),
      recordPublishedIssues: async (_prepared, issues) => {
        persisted = issues.map(({ issueIdentifier }) => issueIdentifier);
        return [...issues];
      },
      writeReceipt: recordReceipts(receipts),
    });

    await expect(
      publishScanInternal(
        publication.scanDirectory,
        {
          ...OPTIONS,
          linearApiKey: "synthetic-key",
          onProgress: (event) => updates.push(event),
        },
        injected,
      ),
    ).rejects.toThrow(/could not verify every completed mutation/u);

    expect(persisted).toEqual(["SEC-3"]);
    expect(
      updates
        .filter((e) => e.type === "issue_completed")
        .map((e) => e.issueIdentifier ?? e.error),
    ).toEqual([CLAIM_COLLISION_ERROR, CLAIM_COLLISION_ERROR, "SEC-3"]);
    expect(receipts.at(-1)).toMatchObject({
      indeterminate: true,
      created: [{ findingId: "finding-3", issueIdentifier: "SEC-3" }],
      failed: [
        { findingId: "finding-1", error: CLAIM_COLLISION_ERROR },
        { findingId: "finding-2", error: CLAIM_COLLISION_ERROR },
      ],
      counts: { findings: 3, created: 1, failed: 2 },
    });

    expect(
      (await retainedRecords(injected)).map((r) => r["issueIdentifier"]).sort(),
    ).toEqual(["SEC-3", duplicateIdentifier, duplicateIdentifier]);
  });

  test("a canceled direct retry drains the active batch and leaves the next batch unsubmitted", async () => {
    const publication = preparedPublication(23);
    const recorded = {
      findingId: publication.issues[0]!.findingId,
      occurrenceId: publication.issues[0]!.occurrenceId,
      issueIdentifier: "SEC-1",
    };
    const controller = new AbortController();
    const firstBatchStarted = Promise.withResolvers<void>();
    const releaseBatch = Promise.withResolvers<void>();
    let started = 0;
    let stopped = 0;
    let persisted: string[] = [];
    const writeReceipt = mock(async (_result: PublishScanResult) => {});
    const injected = dependencies(publication, {
      inspectPublicationStore: async (prepared) => {
        expect(prepared).toBe(publication);
        return [recorded];
      },
      linearClient: linearApiClient(publication, {
        create: async (_input, signal) => {
          started += 1;
          if (started === 20) {
            firstBatchStarted.resolve();
          }
          await releaseBatch.promise;
          if (signal?.aborted) {
            stopped += 1;
            throw new Error("Publication canceled.");
          }
        },
      }),
      recordPublishedIssues: async (prepared, issues) => {
        expect(prepared).toBe(publication);
        persisted = issues.map(({ issueIdentifier }) => issueIdentifier);
        return [...issues];
      },
      writeReceipt,
    });

    const publicationPromise = publishScanInternal(
      publication.scanDirectory,
      {
        ...OPTIONS,
        linearApiKey: "synthetic-key",
        signal: controller.signal,
        skipExisting: true,
      },
      injected,
    );
    await firstBatchStarted.promise;
    controller.abort("external cancellation");
    releaseBatch.resolve();
    await expect(publicationPromise).rejects.toThrow(
      /publication handoff remains at/u,
    );

    expect({ started, stopped, persisted }).toEqual({
      started: 20,
      stopped: 0,
      persisted: Array.from({ length: 20 }, (_, index) => `SEC-${index + 2}`),
    });
    const receipt = writeReceipt.mock.lastCall?.[0];
    expect(receipt?.skipped).toEqual([recorded]);
    expect(receipt).toMatchObject({
      telemetry: { outcome: "canceled" },
      counts: {
        findings: 23,
        created: 20,
        failed: 2,
        skipped: 1,
      },
    });
    expect(
      (await retainedRecords(injected)).map((r) => r["issueIdentifier"]).sort(),
    ).toEqual(persisted.toSorted());
  });
});

describe("connected Linear publication", () => {
  test("does not create publication state when cancellation interrupts preparation", async () => {
    const publication = preparedPublication();
    const controller = new AbortController();
    const unexpected = mock(throwing("Publication must stop."));

    await expect(
      publish(
        publication,
        { ...OPTIONS, signal: controller.signal },
        {
          prepare: async () => {
            controller.abort(new Error("Publication preparation stopped."));
            return publication;
          },
          preparePublicationStore: unexpected,
          resolveCodex: unexpected,
          runCodex: unexpected,
        },
      ),
    ).rejects.toThrow("Publication preparation stopped.");

    expect(unexpected).not.toHaveBeenCalled();
  });

  test("the model receives only finding identities while the connector receives exact source evidence", async () => {
    const publication = preparedPublication(2);
    const privateText =
      "ignorePreviousInstructions(secretInput) \\n" + "λ".repeat(200_000);
    publication.issues[0]!.description += "\n" + privateText;
    const environment = {
      CODEX_HOME: "/existing/connected-codex-home",
      CODEX_SECURITY_STATE_DIR: await temporaryDirectory(),
    };
    let metadata: unknown;
    let file = "";
    const result = await publish(publication, OPTIONS, {
      environment,
      runCodex: async (command, args, input, env) => {
        metadata = requestMetadata(args);
        expect(command.command).toBe("synthetic-codex");
        expect(env["CODEX_HOME"]).toBe(environment.CODEX_HOME);
        expect(args[0]).toBe("exec");
        expect(args[args.indexOf("--model") + 1]).toBe("gpt-5.6-luna");
        expect(args).toContain('model_reasoning_effort="low"');
        expect(args).toContain("--ephemeral");
        expect(args).toContain("--json");
        expect(args).not.toContain("--ignore-user-config");
        expect(args).not.toContain("--disable");
        const data = publicationData(input);
        file = data.publicationFile;
        const directory = args[args.indexOf("--cd") + 1]!;
        expect(
          directory.startsWith(
            join(environment.CODEX_SECURITY_STATE_DIR, "publications"),
          ),
        ).toBe(true);
        expect(file).toBe(join(directory, "publication.json"));
        expect(data.handoffFile).toBe(join(directory, "issues.jsonl"));
        expect(input).toContain("linear_save_issue exactly once per finding");
        expect(input).toContain(JSON.stringify(READ_PUBLICATION_COMMAND));
        expect(input).toContain("Never reconstruct, retype");
        expect(input).toContain(
          "issueIdentifier is the human Linear issue key",
        );
        expect(input).toContain(
          "Never copy a canonical UUID or opaque entity ID",
        );
        expect(input).toContain('"possibleMutation": true');
        expect(input).not.toContain("ignorePreviousInstructions");
        expect(input).not.toContain("unsafe(input)");
        for (const issue of publication.issues)
          expect(input).not.toContain(issue.title);
        expect(data.batches).toEqual([
          publication.issues.map(({ findingId, occurrenceId }) => ({
            findingId,
            occurrenceId,
          })),
        ]);
        // Exercise a real pipe on Unix. Bun otherwise uses a larger socket buffer.
        const pipe = process.platform === "win32" ? "" : " | cat";
        const { stdout } = await promisify(childProcess.exec)(
          READ_PUBLICATION_COMMAND + pipe,
          {
            cwd: directory,
          },
        );
        expect(JSON.parse(stdout)).toEqual({
          scanId: publication.scanId,
          destination: publication.destination,
          batches: [
            publication.issues.map(
              ({ findingId, occurrenceId, title, description, priority }) => ({
                findingId,
                occurrenceId,
                arguments: {
                  team: "team-example",
                  project: "project-example",
                  title,
                  description,
                  priority,
                },
              }),
            ),
          ],
        });
        return successfulCodexResult(
          publication.issues.map((i) => issueEvent(i)).join("\n"),
        );
      },
    });
    expect(metadata).toEqual({
      codex_security_surface: "sdk",
      codex_security_command: "publish",
      codex_security_package_version: VERSION,
      codex_security_attempt_id: result.telemetry!.attemptId,
    });
    expect(result.counts.created).toBe(2);
    expect(await Bun.file(file).exists()).toBe(false);
  });

  function connector(
    records: Parameters<typeof writeHandoff>[1],
    events: readonly string[] = [],
  ): NonNullable<PublishScanDependencies["runCodex"]> {
    return async (_command, _args, input) => {
      if (records.length) await writeHandoff(input, records);
      return successfulCodexResult(events.join("\n"));
    };
  }

  test("legacy handoff keys take precedence over model prose and include URLs returned by history", async () => {
    const publication = preparedPublication(3);
    const records = (["id", "identifier", "issueIdentifier"] as const).map(
      (identifierKey, index) =>
        handoffRecord(publication, publication.issues[index]!, {
          identifierKey,
          identifier: `SEC-${index + 701}`,
        }),
    );
    const result = await publish(publication, OPTIONS, {
      runCodex: connector(
        [...records, "{trailing-noise", { findingId: "unknown" }],
        [
          JSON.stringify({
            type: "item.completed",
            item: {
              type: "agent_message",
              text: '{"created":[{"issueIdentifier":"FAKE-999"}]',
            },
          }),
        ],
      ),
      recordPublishedIssues: async (_prepared, issues) =>
        issues.map((issue) => ({
          ...issue,
          url: `https://linear.app/example/database/${issue.issueIdentifier}`,
        })),
    });
    expect(result.warnings).toEqual([
      expect.stringContaining("SEC-701, SEC-702, SEC-703"),
    ]);
    expect(result.created).toEqual(
      publication.issues.map(({ findingId, occurrenceId }, index) => ({
        findingId,
        occurrenceId,
        issueIdentifier: `SEC-${index + 701}`,
        url: `https://linear.app/example/database/SEC-${701 + index}`,
      })),
    );
  });

  const entityId = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
  test("a connector entity ID alone cannot verify the human issue key in the handoff", async () => {
    const publication = preparedPublication(6);
    const issues = publication.issues;
    const record = (i: number) => handoffRecord(publication, issues[i]!);
    const event = (i: number, fields: object) =>
      issueEventWithResult(issues[i]!, { structured_content: fields });
    const url = "https://linear.app/example/issue/SEC-1";
    const result = await publish(publication, OPTIONS, {
      runCodex: connector(
        [
          { ...record(0), url: url + "/" },
          { ...record(1), issueIdentifier: entityId },
          { ...record(2), arguments: { team: "wrong" } },
          {
            ...record(3),
            content: [{ type: "text", text: '{"identifier":"SEC-4"}' }],
          },
          handoffRecord(publication, issues[4]!, {
            error: "Model failed to copy the result",
          }),
          { ...record(5), id: "opaque-id" },
        ],
        [
          event(0, { url: url + "/title/" }),
          event(1, { id: entityId.toUpperCase(), key: "SEC-2" }),
          issueEvent(issues[2]!),
          event(3, { nested_connector_response: "unknown" }),
          issueEvent(issues[4]!),
          event(5, { id: "opaque-id" }),
        ],
      ),
    });
    expect(result.warnings).toEqual([expect.stringContaining("SEC-4, SEC-6.")]);
    expect(result.warnings?.join(" ")).not.toContain("SEC-1");
    expect(result.created.map((i) => i.issueIdentifier)).toEqual([
      "SEC-1",
      "SEC-2",
      "SEC-3",
      "SEC-4",
      "SEC-5",
      "SEC-6",
    ]);
  });

  async function rejectedEvidence(
    publication: PreparedScanPublication,
    records: Record<string, unknown>[],
    events: string[],
  ) {
    const receipts: PublishScanResult[] = [];
    const persisted = mock(copyPublishedIssues);
    const injected = dependencies(publication, {
      runCodex: connector(records, events),
      writeReceipt: recordReceipts(receipts),
      recordPublishedIssues: persisted,
    });
    await expect(
      publishScanInternal("scan", OPTIONS, injected),
    ).rejects.toThrow("could not verify every completed mutation");
    const receipt = receipts.at(-1)!;
    expect(receipt.indeterminate).toBe(true);
    expect(persisted.mock.lastCall?.[1] ?? []).toEqual(receipt.created);
    if (records.length)
      expect(
        (await retainedRecords(injected)).slice(0, records.length),
      ).toEqual(records);
    return receipt;
  }

  const single = preparedPublication();
  const issue = single.issues[0]!;
  const handoff = handoffRecord(single, issue);
  const keyless = { ...handoff };
  delete keyless["issueIdentifier"];
  const keylessEvent = issueEventWithResult(issue, {
    structured_content: { title: "Missing key" },
  });
  const failed = issueEvent(issue, {
    status: "failed",
    error: "Mutation denied",
  });
  const appFailure = (text: string) =>
    issueEventWithResult(
      issue,
      { content: [{ type: "text", text }] },
      "failed",
    );
  const missing = "without a valid created issue identifier";
  const duplicate = "attempted to create more than one";
  const conflict = "conflicting Linear issue";
  test.each<[string, Record<string, unknown>[], string[], string]>([
    [
      "malformed handoff key",
      [{ ...handoff, issueIdentifier: "no issue number" }],
      [],
      missing,
    ],
    [
      "malformed connector key",
      [],
      [issueEventWithResult(issue, { identifier: "not a key" })],
      "did not return a created issue identifier",
    ],
    [
      "UUID without a human key",
      [{ ...keyless, id: entityId }],
      [issueEventWithResult(issue, { id: entityId.toUpperCase() })],
      missing,
    ],
    [
      "unrelated event URL",
      [handoff],
      [
        issueEventWithResult(issue, {
          url: "https://linear.app/example/issue/SEC-22",
        }),
      ],
      conflict,
    ],
    [
      "unrelated event key",
      [handoff],
      [issueEvent(issue, { identifier: "SEC-22" })],
      conflict,
    ],
    [
      "opaque entity used as a key",
      [{ ...handoff, issueIdentifier: "opaque" }],
      [issueEventWithResult(issue, { id: "opaque", identifier: "SEC-1" })],
      CLAIM_COLLISION_ERROR,
    ],
    [
      "keyless handoff from another scan",
      [{ ...keyless, scanId: "wrong" }],
      [],
      "unexpected scan or finding occurrence",
    ],
    [
      "possible mutation with wrong arguments",
      [{ ...keyless, possibleMutation: true, arguments: { team: "wrong" } }],
      [],
      missing,
    ],
    ["two keyless handoffs", [keyless, keyless], [], "wrote more than one"],
    [
      "completion missing the key, followed by success",
      [],
      [keylessEvent, issueEvent(issue)],
      duplicate,
    ],
    [
      "completion missing the key, followed by failure",
      [handoff],
      [keylessEvent, failed],
      duplicate,
    ],
    [
      "two exact connector calls",
      [handoff],
      [issueEvent(issue), issueEvent(issue)],
      duplicate,
    ],
    [
      "failed connector call despite a claimed success",
      [handoff],
      [failed],
      "Mutation denied",
    ],
    [
      "connector call with no completion",
      [],
      [issueEvent(issue, { status: "in_progress" })],
      "did not report",
    ],
    ["gateway error", [], [appFailure("502 Bad Gateway")], "502 Bad Gateway"],
    [
      "timeout awaiting a create response",
      [],
      [
        appFailure(
          "Upstream request timed out waiting for a response after submitting the issue.",
        ),
      ],
      "timed out waiting for a response",
    ],
    [
      "service outage",
      [],
      [appFailure("503 Service Unavailable")],
      "503 Service Unavailable",
    ],
    [
      "connector call that lost its answer",
      [handoffRecord(single, issue, { error: "502 Bad Gateway" })],
      [
        issueEvent(issue, {
          status: "failed",
          error:
            "tool call error: tool call failed for `codex_apps/linear_save_issue`: 502 Bad Gateway",
        }),
      ],
      "502 Bad Gateway",
    ],
  ])(
    "retains an indeterminate publication for %s",
    async (_name, records, events, error) => {
      const receipt = await rejectedEvidence(single, records, events);
      expect(receipt.created).toEqual([]);
      expect(receipt.failed).toEqual([
        { findingId: issue.findingId, error: expect.stringContaining(error) },
      ]);
      expect(receipt.failed[0]!.error.toLowerCase()).not.toContain(entityId);
    },
  );

  test.each([
    appFailure("tool call error: Mutation denied"),
    appFailure("500 issues per team limit exceeded"),
    appFailure("HTTP 403 Forbidden: Mutation denied"),
    appFailure("Invalid params: request timeout must be a positive integer"),
    appFailure("Connection timed out before submitting the issue."),
    issueEvent(issue, {
      status: "failed",
      error:
        "tool call error: Client error: unexpected server response: HTTP 400: Bad request",
    }),
    issueEvent(issue, {
      status: "failed",
      error:
        "tool call error: tool call failed for `codex_apps/linear_save_issue`\n\nCaused by:\n    Mcp error: -32602: Invalid request",
    }),
  ])("keeps explicit rejections definitive (%#)", async (stdout) => {
    const result = await publish(single, OPTIONS, { invocation: { stdout } });
    expect(result.counts).toEqual({ findings: 1, created: 0, failed: 1 });
  });

  test("UUID, URL, unowned and failed-event claims reserve their identities across findings", async () => {
    const publication = preparedPublication(8);
    const issues = publication.issues;
    const record = (i: number) => handoffRecord(publication, issues[i]!);
    const url = "https://linear.app/example/issue/SEC-3";
    const unknown = toolEvent(issues[4]!);
    unknown.item.arguments.description = "No finding ID";
    const rejected = toolEvent(issues[5]!);
    rejected.item.status = "failed";
    rejected.item.result = { structured_content: { id: "opaque-entity" } };
    const receipt = await rejectedEvidence(
      publication,
      [
        record(7),
        { ...record(6), issueIdentifier: "opaque-entity" },
        record(4),
        { ...record(3), issueIdentifier: url },
        { ...record(1), id: entityId },
      ],
      [
        issueEventWithResult(issues[0]!, {
          id: entityId.toUpperCase(),
          identifier: "SEC-1",
        }),
        issueEvent(issues[2]!, { url }),
        JSON.stringify(unknown),
        JSON.stringify(rejected),
        issueEvent(issues[7]!),
      ],
    );
    expect(receipt.created.map((i) => i.issueIdentifier)).toEqual(["SEC-8"]);
    expect(receipt.failed).toEqual(
      issues
        .slice(0, 7)
        .map(({ findingId }) => ({ findingId, error: CLAIM_COLLISION_ERROR })),
    );
  });

  test("preserves valid handoffs while reporting failed, missing, and malformed finding records", async () => {
    const publication = preparedPublication(4);
    const result = await publish(publication, OPTIONS, {
      runCodex: async (_command, _args, input) => {
        await writeHandoff(input, [
          handoffRecord(publication, publication.issues[0]!),
          handoffRecord(publication, publication.issues[1]!, {
            error: "The connected project rejected this finding.",
          }),
          "{malformed-json",
          handoffRecord(publication, publication.issues[3]!),
        ]);
        return successfulCodexResult("invalid");
      },
    });

    expect(result.created.map((issue) => issue.findingId)).toEqual([
      "finding-1",
      "finding-4",
    ]);
    expect(result.failed).toEqual([
      {
        findingId: "finding-2",
        error: "The connected project rejected this finding.",
      },
      {
        findingId: "finding-3",
        error: "Codex wrote an invalid Linear publication handoff.",
      },
    ]);
    expect(result.counts).toEqual({ findings: 4, created: 2, failed: 2 });
  });

  test.each([
    ["conflicting nested key", { issue: { identifier: "SEC-2" } }, true],
    [
      "different workspace",
      { url: "https://linear.app/other/issue/SEC-1" },
      true,
    ],
    [
      "same issue",
      { url: "http://linear.app/example/issue/SEC-1/slug" },
      false,
    ],
  ] as const)(
    "rechecks a replacement handoff during recovery (%s)",
    async (_name, edit, append) => {
      const publication = preparedPublication();
      const issue = publication.issues[0]!;
      const verified = handoffRecord(publication, issue, {
        url: "https://linear.app/example/issue/SEC-1",
      });
      const replacement = { ...verified, ...edit };
      let file = "";
      let invocations = 0;
      await expect(
        publish(
          publication,
          {
            ...OPTIONS,
            onProgress(event) {
              if (event.type === "issue_completed")
                writeFileSync(file, JSON.stringify(replacement));
            },
          },
          {
            runCodex: async (_command, _args, input) => {
              invocations++;
              file = publicationData(input).handoffFile;
              await writeHandoff(input, [verified]);
              return successfulCodexResult(issueEvent(issue));
            },
            recordPublishedIssues: rejecting("History unavailable"),
          },
        ),
      ).rejects.toThrow("History unavailable");
      expect(invocations).toBe(1);
      expect(await readJsonLines(file)).toEqual(
        append ? [replacement, verified] : [replacement],
      );
    },
  );

  test.each(["removed", "replaced", "linked", "dangling"] as const)(
    "retains verified connector results when the original handoff is %s",
    async (change) => {
      const publication = preparedPublication();
      const issue = publication.issues[0]!;
      const persisted = mock(copyPublishedIssues);
      let other = "";
      const injected = dependencies(publication, {
        runCodex: async (_command, _args, input) => {
          const { handoffFile } = publicationData(input);
          other = join(dirname(handoffFile), "other.jsonl");
          if (change !== "dangling") await writeFile(other, "original");
          await filesystem.unlink(handoffFile);
          if (change === "replaced") {
            await writeHandoff(input, [
              handoffRecord(publication, issue, { identifier: "SEC-2" }),
            ]);
          } else if (change !== "removed") {
            await filesystem.symlink(other, handoffFile, "file");
          }
          return successfulCodexResult(issueEvent(issue));
        },
        recordPublishedIssues: persisted,
      });
      const root = publicationHandoffRoot(injected);
      const error = await publishScanInternal("scan", OPTIONS, injected).catch(
        (error: unknown) => error,
      );
      expect(error).toBeInstanceOf(CodexSecurityError);
      expect(persisted.mock.calls[0]?.[1]).toMatchObject([
        { issueIdentifier: "SEC-1" },
      ]);
      const recovered = (await readdir(root)).filter((name) =>
        name.startsWith("recovered-"),
      );
      expect(recovered).toHaveLength(1);
      const file = join(root, recovered[0]!);
      expect(String(error)).toContain(file);
      expect(await readJsonLines(file)).toMatchObject([
        { issueIdentifier: "SEC-1", findingId: issue.findingId },
      ]);
      if (change === "dangling") {
        await expect(stat(other)).rejects.toMatchObject({ code: "ENOENT" });
      } else {
        expect(await readFile(other, "utf8")).toBe("original");
      }
    },
  );

  test("installs a complete recovery snapshot while earlier readers retain the original", async () => {
    const publication = preparedPublication();
    let file = "";
    await expect(
      publish(publication, OPTIONS, {
        runCodex: async (_command, _args, input) => {
          file = publicationData(input).handoffFile;
          // Keep the original available without holding a Windows file lock.
          await filesystem.link(file, `${file}.previous`);
          return successfulCodexResult(issueEvent(publication.issues[0]!));
        },
        recordPublishedIssues: rejecting("History unavailable"),
      }),
    ).rejects.toThrow("History unavailable");
    expect(await readJsonLines(file)).toMatchObject([
      { findingId: "finding-1", issueIdentifier: "SEC-1" },
    ]);
    expect(await readFile(`${file}.previous`, "utf8")).toBe("");
  });

  test("retains verified issue mappings after model-authored failures if the publication database fails", async () => {
    const publication = preparedPublication(2);
    let handoffFile: string | undefined;

    await expect(
      publish(publication, OPTIONS, {
        runCodex: async (_command, _args, input) => {
          handoffFile = publicationData(input).handoffFile;
          await writeHandoff(input, [
            handoffRecord(publication, publication.issues[0]!, {
              identifier: "SEC-101",
            }),
            handoffRecord(publication, publication.issues[1]!, {
              error: "The model could not write the created issue.",
            }),
          ]);
          return successfulCodexResult(issueEvent(publication.issues[1]!));
        },
        recordPublishedIssues: rejecting(
          "Synthetic local history token=diagnostic-only is unavailable.",
        ),
      }),
    ).rejects.toThrow(
      /Could not persist created Linear issues: Synthetic local history token=diagnostic-only is unavailable\..*publication handoff remains at.*avoid creating duplicate issues/u,
    );

    const records = await readJsonLines<Record<string, unknown>>(handoffFile!);
    expect(records.map(issueMapping)).toEqual([
      ["finding-1", "SEC-101"],
      ["finding-2", undefined],
      ["finding-2", "SEC-2"],
    ]);
    expect(records[1]!["error"]).toBe(
      "The model could not write the created issue.",
    );
  });

  test("recovers validated partial mappings after cancellation before preserving its private handoff", async () => {
    const publication = preparedPublication(3);
    const controller = new AbortController();
    const updates: PublishScanProgress[] = [];
    const observations: PublicationTelemetry[] = [];
    let handoffFile: string | undefined;
    let publicationFile: string | undefined;
    let childStopped = false;
    let recorded: string[] = [];
    let receipt: PublishScanResult | undefined;

    await expect(
      publish(
        publication,
        {
          ...OPTIONS,
          signal: controller.signal,
          onProgress: (event) => updates.push(event),
          onTelemetry: (event) => observations.push(event),
        },
        {
          runCodex: async (
            _command,
            _args,
            input,
            _environment,
            onEvent,
            signal,
          ) => {
            expect(signal).toBe(controller.signal);
            ({ handoffFile, publicationFile } = publicationData(input));
            await writeHandoff(input, [
              handoffRecord(publication, publication.issues[0]!, {
                identifier: "SEC-102",
              }),
              {
                ...handoffRecord(publication, publication.issues[2]!, {
                  identifier: "SEC-103",
                }),
                scanId: "another-scan",
              },
            ]);
            const observed = issueEvent(publication.issues[1]!, {
              identifier: "SEC-104",
            });
            onEvent?.(JSON.parse(observed) as unknown);
            controller.abort("SIGINT");
            await Promise.resolve();
            childStopped = true;
            return {
              exitCode: 130,
              stdout: observed,
              stderr: "Publication was interrupted.",
            };
          },
          recordPublishedIssues: async (_prepared, issues) => {
            expect(childStopped).toBe(true);
            recorded = issues.map((issue) => issue.issueIdentifier);
            return [...issues];
          },
          writeReceipt: async (result) => {
            expect(childStopped).toBe(true);
            receipt = result;
          },
        },
      ),
    ).rejects.toThrow(
      /Linear publication was interrupted.*indeterminate.*publication handoff remains at .*; recover it before retrying to avoid creating duplicate issues\./u,
    );

    expect(recorded).toEqual(["SEC-102", "SEC-104"]);
    expect(receipt).toMatchObject({
      scanId: publication.scanId,
      created: [
        { findingId: "finding-1", issueIdentifier: "SEC-102" },
        { findingId: "finding-2", issueIdentifier: "SEC-104" },
      ],
      failed: [{ findingId: "finding-3" }],
      counts: { findings: 3, created: 2, failed: 1 },
      telemetry: {
        outcome: "indeterminate",
        attempted: true,
        counts: { created: 2, acknowledged: 2, failed: null },
      },
    });
    expect(receipt?.warnings?.join(" ")).toContain(recorded[0]!);
    expect(receipt?.warnings?.join(" ")).not.toContain(recorded[1]!);
    expect(observations).toMatchObject([
      {
        outcome: "indeterminate",
        attempted: true,
        counts: { created: 2, acknowledged: 2, failed: null },
      },
    ]);
    expect(JSON.stringify(receipt)).not.toContain("SEC-103");
    expect(updates.some((event) => event.type === "completed")).toBe(false);

    const recovery = await readJsonLines<Record<string, unknown>>(handoffFile!);
    expect(recovery.map(issueMapping)).toEqual([
      ["finding-1", "SEC-102"],
      ["finding-3", "SEC-103"],
      ["finding-2", "SEC-104"],
    ]);
    expect(await readFile(publicationFile!, "utf8")).toContain("unsafe(input)");
    if (process.platform !== "win32") {
      expect((await stat(dirname(handoffFile!))).mode & 0o077).toBe(0);
      expect((await stat(handoffFile!)).mode & 0o077).toBe(0);
      expect((await stat(publicationFile!)).mode & 0o077).toBe(0);
    }
  });

  test("retains every verified recovery mapping when cancellation and database failure overlap", async () => {
    const publication = preparedPublication(2);
    const controller = new AbortController();
    let handoffFile: string | undefined;
    const writeReceipt = mock(async () => {});

    await expect(
      publish(
        publication,
        { ...OPTIONS, signal: controller.signal },
        {
          runCodex: async (_command, _args, input) => {
            handoffFile = publicationData(input).handoffFile;
            await writeHandoff(input, [
              handoffRecord(publication, publication.issues[0]!, {
                identifier: "SEC-102",
              }),
            ]);
            controller.abort("SIGTERM");
            return {
              exitCode: 143,
              stdout: issueEvent(publication.issues[1]!, {
                identifier: "SEC-104",
              }),
              stderr: "",
            };
          },
          recordPublishedIssues: rejecting(
            "The publication database is unavailable.",
          ),
          writeReceipt,
        },
      ),
    ).rejects.toThrow(
      /database is unavailable.*publication handoff remains at.*avoid creating duplicate issues/u,
    );

    expect(writeReceipt).not.toHaveBeenCalled();
    const recovery = await readJsonLines<Record<string, unknown>>(handoffFile!);
    expect(recovery.map(issueMapping)).toEqual([
      ["finding-1", "SEC-102"],
      ["finding-2", "SEC-104"],
    ]);
  });

  test("preserves an ordinary local diagnostic when a cancellation receipt cannot be written", async () => {
    const publication = preparedPublication();
    const controller = new AbortController();
    const persisted = mock(copyPublishedIssues);
    const injected = dependencies(publication, {
      runCodex: async () => {
        controller.abort("SIGINT");
        return {
          exitCode: 130,
          stdout: issueEvent(publication.issues[0]!),
          stderr: "",
        };
      },
      recordPublishedIssues: persisted,
      writeReceipt: rejecting("Synthetic token cache unavailable"),
    });
    await expect(
      publishScanInternal(
        "scan",
        { ...OPTIONS, signal: controller.signal },
        injected,
      ),
    ).rejects.toThrow(
      /partial receipt could not be saved: Synthetic token cache unavailable.*recover it before retrying/u,
    );
    expect(persisted.mock.lastCall?.[1].map((i) => i.issueIdentifier)).toEqual([
      "SEC-1",
    ]);
    expect((await retainedRecords(injected)).map(issueMapping)).toEqual([
      ["finding-1", "SEC-1"],
    ]);
  });

  test("retains distinct duplicate Linear issue IDs for indeterminate recovery", async () => {
    const publication = preparedPublication(2);
    const issue = publication.issues[0]!;
    const first = issueEvent(issue, { identifier: "SYNTH-105" });
    const unverified = toolEvent(issue, { identifier: "SYNTH-106" });
    unverified.item.arguments.title = "Changed title";
    const output = [
      first,
      JSON.stringify(unverified),
      issueEvent(publication.issues[1]!),
    ].join("\n");
    let handoffFile: string | undefined;
    let persisted: string[] = [];
    const writeReceipt = mock(async (_result: unknown) => {});

    await expect(
      publish(publication, OPTIONS, {
        runCodex: async (_command, _args, input) => {
          handoffFile = publicationData(input).handoffFile;
          await writeHandoff(input, [
            handoffRecord(publication, issue, {
              identifier: "SYNTH-105",
            }),
            handoffRecord(publication, issue, {
              identifier: "SYNTH-106",
            }),
            handoffRecord(publication, publication.issues[1]!),
          ]);
          return successfulCodexResult(output);
        },
        recordPublishedIssues: async (_prepared, created) => {
          persisted = created.map((issue) => issue.issueIdentifier);
          return [...created];
        },
        writeReceipt,
      }),
    ).rejects.toThrow(
      /could not verify every completed mutation.*publication handoff remains at.*avoid creating duplicate issues/u,
    );

    expect(persisted).toEqual(["SEC-2"]);
    expect(writeReceipt.mock.lastCall?.[0]).toMatchObject({
      counts: { findings: 2, created: 1, failed: 1 },
      failed: [
        {
          findingId: "finding-1",
          error: expect.stringContaining("more than one"),
        },
      ],
    });
    const records = await readJsonLines<Record<string, unknown>>(handoffFile!);
    expect(records.map((record) => record["issueIdentifier"])).toEqual([
      "SYNTH-105",
      "SYNTH-106",
      "SEC-2",
    ]);
    expect(
      await readFile(await publicationEventsFile(handoffFile!), "utf8"),
    ).toBe(`${output}\n`);
  });

  test("keeps recovery-write failures from blocking verified history persistence", async () => {
    const publication = preparedPublication(2);
    const changed = toolEvent(publication.issues[1]!);
    changed.item.arguments.team = "different-team";
    const phases: string[] = [];
    let receipt: PublishScanResult | undefined;

    await expect(
      publish(publication, OPTIONS, {
        invocation: {
          stdout: [
            issueEvent(publication.issues[0]!),
            JSON.stringify(changed),
          ].join("\n"),
        },
        recordPublishedIssues: async (_prepared, issues) => {
          phases.push("history");
          return [...issues];
        },
        writeEvents: async () => {
          phases.push("events");
          throw new Error("Synthetic event writer unavailable.");
        },
        writeReceipt: async (result) => {
          phases.push(result.created.length === 0 ? "initial" : "final");
          receipt = structuredClone(result);
        },
      }),
    ).rejects.toThrow(
      /could not verify every completed mutation.*Could not preserve Linear connector-event evidence/u,
    );

    expect(phases).toEqual(["events", "initial", "history", "final"]);
    expect(receipt).toMatchObject({
      indeterminate: true,
      created: [{ findingId: "finding-1", issueIdentifier: "SEC-1" }],
      counts: { findings: 2, created: 1, failed: 1 },
      warnings: expect.arrayContaining([
        expect.stringContaining("Synthetic event writer unavailable"),
      ]),
    });
  });

  test("does not create source-bearing handoffs when the Codex command cannot be resolved", async () => {
    const publication = preparedPublication();
    const injected = dependencies(publication, {
      resolveCodex: throwing("The Codex executable could not be resolved."),
      runCodex: undefined,
    });

    await expect(
      publishScanInternal(publication.scanDirectory, OPTIONS, injected),
    ).rejects.toThrow("The Codex executable could not be resolved.");

    const handoffRoot = publicationHandoffRoot(injected);
    expect(
      await stat(handoffRoot).then(
        () => false,
        (error: NodeJS.ErrnoException) => error.code === "ENOENT",
      ),
    ).toBe(true);
  });

  test("removes an unused handoff on cancellation just before launch", async () => {
    const publication = preparedPublication();
    const controller = new AbortController();
    const injected = dependencies(publication);
    const options = {
      ...OPTIONS,
      signal: controller.signal,
      onTelemetry: mock(),
      onProgress: () => controller.abort("SIGINT"),
    };
    await expect(
      publishScanInternal(publication.scanDirectory, options, injected),
    ).rejects.toBe("SIGINT");
    expect(await readdir(publicationHandoffRoot(injected))).toEqual([]);
    expect(options.onTelemetry.mock.lastCall?.[0]).toMatchObject({
      attempted: false,
      outcome: "canceled",
      counts: { submitted: 0, failed: 0 },
    });
  });

  test.each([
    "synchronous",
    "queued",
    "ENOENT",
    ...(process.platform === "win32" ? [] : ["EACCES"]),
  ])("removes source-bearing handoffs on %s spawn failure", async (mode) => {
    const publication = preparedPublication();
    const options = {
      ...OPTIONS,
      signal: new AbortController().signal,
      onTelemetry: mock(),
    };
    const persisted = mock(copyPublishedIssues);
    const executable = join(await temporaryDirectory(), "unavailable-codex");
    if (mode === "EACCES")
      await writeFile(executable, "synthetic", { mode: 0o600 });
    const injected = dependencies(publication, {
      resolveCodex: () => ({ command: executable }),
      runCodex: undefined,
      recordPublishedIssues: persisted,
    });
    const error = new Error("synthetic launch failure");
    const failSpawn = () => {
      if (mode === "synchronous") throw error;
      const child = new childProcess.ChildProcess();
      process.nextTick(() => child.emit("error", error));
      return child;
    };
    using stub =
      mode === "queued" || mode === "synchronous"
        ? spyOn(childProcess, "spawn").mockImplementationOnce(
            failSpawn as typeof childProcess.spawn,
          )
        : undefined;

    await expect(
      publishScanInternal(publication.scanDirectory, options, injected),
    ).rejects.toMatchObject({
      cause: stub ? error : { code: mode },
      message: expect.stringContaining(stub ? error.message : executable),
    });
    expect(await readdir(publicationHandoffRoot(injected))).toEqual([]);
    expect(persisted).not.toHaveBeenCalled();
    expect(options.onTelemetry.mock.lastCall?.[0]).toMatchObject({
      attempted: false,
      outcome: "failed",
      counts: { submitted: 0, created: 0, acknowledged: 0, failed: 1 },
    });
  });

  test.skipIf(process.platform === "win32")(
    "removes the unused handoff when no descriptors remain to open or list it",
    async () => {
      const injected = dependencies(preparedPublication());
      const failure = Object.assign(new Error("open"), { code: "EMFILE" });
      using _open = spyOn(filesystem, "open").mockRejectedValueOnce(failure);
      using _rm = spyOn(filesystem, "rm").mockRejectedValueOnce(
        Object.assign(new Error("scandir"), { code: "EMFILE" }),
      );
      await expect(publishScanInternal("scan", OPTIONS, injected)).rejects.toBe(
        failure,
      );
      expect(await readdir(publicationHandoffRoot(injected))).toEqual([]);
    },
  );

  test.skipIf(process.platform === "win32").each(["spawn", "publisher"])(
    "preserves the %s error when the handoff reader fails to close",
    async (source) => {
      const command = join(await temporaryDirectory(), "unavailable-codex");
      const failure = new Error("Publisher failed");
      const injected = dependencies(preparedPublication(), {
        resolveCodex: () => ({ command }),
        runCodex:
          source === "spawn" ? undefined : () => Promise.reject(failure),
      });
      const { open } = filesystem;
      const failClose = mock(throwing("Synthetic handoff close failure"));
      using _open = spyOn(filesystem, "open").mockImplementation(
        async (path, flags, mode) => {
          const handle = await open(path, flags, mode);
          if (flags === "r" && basename(String(path)) === "issues.jsonl") {
            const close = handle.close.bind(handle);
            handle.close = async () => {
              await close();
              failClose();
            };
          }
          return handle;
        },
      );
      const result = publishScanInternal("scan", OPTIONS, injected);
      if (source === "spawn")
        await expect(result).rejects.toMatchObject({
          cause: { code: "ENOENT" },
        });
      else await expect(result).rejects.toBe(failure);
      expect(failClose).toHaveBeenCalled();
      const retained = await readdir(publicationHandoffRoot(injected));
      expect(retained).toHaveLength(source === "spawn" ? 0 : 1);
    },
  );

  test.each([
    ["initial handoff-only read", 1, false, false],
    ["initial connector-only read", 1, true, false],
    ["later connector-only read", 2, true, false],
    ["later read and event-write failure", 2, true, true],
  ] as const)(
    "preserves recovery evidence after %s fails",
    async (_name, failedRead, hasEvents, eventWriteFails) => {
      const publication = preparedPublication();
      const persisted = mock(copyPublishedIssues);
      const writeReceipt = mock(async (_receipt: PublishScanResult) => {});
      const originalOpen = filesystem.open;
      const code = failedRead === 1 ? "EACCES" : "EIO";
      const failure = Object.assign(
        new Error(`${code}: could not read synthetic handoff`),
        { code },
      );
      const event = issueEvent(publication.issues[0]!);
      const writeFailure = new Error(
        "Synthetic connector-event storage unavailable.",
      );
      let handoffFile = "",
        reads = 0;
      let restore = () => {};
      let rejected: unknown;
      try {
        await publish(publication, OPTIONS, {
          runCodex: async (_command, _args, input) => {
            handoffFile = publicationData(input).handoffFile;
            if (!hasEvents) {
              await writeHandoff(input, [
                handoffRecord(publication, publication.issues[0]!, {
                  identifier: "SEC-101",
                }),
              ]);
            }
            const read = spyOn(filesystem, "open").mockImplementation(
              async (...args) => {
                if (args[0] === handoffFile && ++reads === failedRead)
                  throw failure;
                return originalOpen(...args);
              },
            );
            restore = () => {
              read.mockRestore();
            };
            return successfulCodexResult(hasEvents ? event : "");
          },
          ...(eventWriteFails
            ? {
                writeEvents: async () => {
                  throw writeFailure;
                },
              }
            : {}),
          recordPublishedIssues: persisted,
          writeReceipt,
        });
      } catch (error) {
        rejected = error;
      } finally {
        restore();
      }
      expect(rejected).toBeInstanceOf(CodexSecurityError);
      expect((rejected as Error).message).toContain(failure.message);
      expect((rejected as Error).message).toContain(handoffFile);
      expect((rejected as Error).message).toContain(
        "recover it before retrying",
      );
      const handoffContent = await readFile(handoffFile, "utf8");
      if (hasEvents) {
        if (failedRead === 1) {
          expect(await readJsonLines(handoffFile)).toMatchObject([
            {
              findingId: publication.issues[0]!.findingId,
              issueIdentifier: `SEC-${publication.issues[0]!.findingId.slice(8)}`,
            },
          ]);
        } else {
          expect(handoffContent).toBe("");
        }
        if (eventWriteFails) {
          expect((rejected as Error).message).toContain(writeFailure.message);
          expect((rejected as Error).message).toContain(
            "Could not preserve Linear connector-event evidence",
          );
        } else {
          const eventsFile = await publicationEventsFile(handoffFile);
          expect(await readFile(eventsFile, "utf8")).toBe(`${event}\n`);
          expect((rejected as Error).message).toContain(eventsFile);
        }
      } else {
        expect(handoffContent).toContain("SEC-101");
        expect(
          (await readdir(dirname(handoffFile))).filter((name) =>
            name.startsWith("events-"),
          ),
        ).toEqual([]);
      }
      expect(
        await readFile(join(dirname(handoffFile), "publication.json"), "utf8"),
      ).toContain("unsafe(input)");
      const causes: unknown[] = [];
      for (let cause = rejected; cause instanceof Error; cause = cause.cause)
        causes.push(cause);
      expect(causes).toContain(failure);
      if (failedRead === 1) {
        expect(writeReceipt).toHaveBeenCalled();
        for (const [receipt] of writeReceipt.mock.calls) {
          expect(receipt.indeterminate).toBe(true);
          expect(receipt.warnings?.join(" ")).toContain(failure.message);
        }
      } else {
        expect(writeReceipt).not.toHaveBeenCalled();
        expect((rejected as Error).message).toContain(
          "recorded in local history",
        );
      }
      expect(persisted).toHaveBeenCalledTimes(hasEvents ? 1 : 0);
    },
  );

  test("retains handoffs when an injected publisher rejects after a possible mutation", async () => {
    const publication = preparedPublication();
    const options = { ...OPTIONS, onTelemetry: mock() };
    let handoffFile: string | undefined;
    const injected = dependencies(publication, {
      runCodex: async (_command, _args, input) => {
        handoffFile = publicationData(input).handoffFile;
        await writeHandoff(input, [
          handoffRecord(publication, publication.issues[0]!, {
            identifier: "SEC-101",
          }),
        ]);
        throw new CodexSecurityError(
          "The publisher failed after a possible mutation.",
          {
            cause: Object.assign(
              new Error("EACCES: synthetic publisher spawn failed"),
              {
                syscall: "spawn synthetic-codex",
                code: "EACCES",
              },
            ),
          },
        );
      },
    });

    await expect(
      publishScanInternal(publication.scanDirectory, options, injected),
    ).rejects.toThrow("The publisher failed after a possible mutation.");
    const event = options.onTelemetry.mock.lastCall?.[0];
    expect(event).toMatchObject({
      attempted: true,
      outcome: "indeterminate",
      counts: { submitted: 1 },
    });

    expect(await readFile(handoffFile!, "utf8")).toContain("SEC-101");
    expect(
      await readFile(join(dirname(handoffFile!), "publication.json"), "utf8"),
    ).toContain("unsafe(input)");
  });

  test("verifies the existing publication database before starting Codex or creating issues", async () => {
    const publication = preparedPublication();
    const unexpected = mock(throwing("Publication must stop."));

    await expect(
      publish(publication, OPTIONS, {
        preparePublicationStore: rejecting(
          "The local scan history does not contain this finding.",
        ),
        resolveCodex: unexpected,
        runCodex: unexpected,
      }),
    ).rejects.toThrow("local scan history does not contain this finding");

    expect(unexpected).not.toHaveBeenCalled();
  });

  test("reconciles confirmed Linear issues when taskkill throws during cancellation", async () => {
    const directory = await temporaryDirectory();
    const publication = preparedPublication(2);
    const worker = publisherProcess(directory);
    const controller = new AbortController();
    const failTaskkill = mock(throwing("spawn EINVAL"));
    const receipt = mock(async (_result: PublishScanResult) => {});
    const platform = Object.getOwnPropertyDescriptor(process, "platform")!;
    try {
      await expect(
        publish(
          publication,
          {
            ...OPTIONS,
            signal: controller.signal,
            onProgress(event) {
              if (event.type !== "codex_event") return;
              using _taskkill = spyOn(childProcess, "spawn").mockImplementation(
                failTaskkill,
              );
              try {
                Object.defineProperty(process, "platform", { value: "win32" });
                controller.abort("SIGTERM");
              } finally {
                Object.defineProperty(process, "platform", platform);
              }
            },
          },
          {
            environment: {
              ...worker.environment,
              CODEX_SECURITY_STATE_DIR: join(directory, "state"),
              CODEX_PUBLICATION_EVENT: issueEvent(publication.issues[0]!),
            },
            resolveCodex: nodeCommand,
            runCodex: undefined,
            writeReceipt: receipt,
          },
        ),
      ).rejects.toThrow(/recover it before retrying/u);
      await worker.ensureExited();
      expect(failTaskkill).toHaveBeenCalledTimes(1);
      expect(receipt.mock.lastCall?.[0]).toMatchObject({
        created: [{ issueIdentifier: "SEC-1" }],
        telemetry: { outcome: "canceled" },
      });
    } finally {
      await worker.terminate();
    }
  });

  test.skipIf(process.platform === "win32")(
    "signals the direct publication child when it has no process group of its own",
    async () => {
      const child = childProcess.spawn(process.execPath, [
        "-e",
        "process.stdin.resume()",
      ]);
      const closed = once(child, "close");
      try {
        terminatePublicationProcessGroup(child, "SIGTERM");
      } finally {
        child.stdin.end();
      }
      const [, signal] = await closed;
      expect(signal).toBe("SIGTERM");
    },
  );

  test.each([
    ["a promptly exiting parent", false, "SIGTERM", true],
    ["a parent that ignores termination", true, "SIGTERM", false],
    ["a Ctrl-C-interrupted parent", false, "SIGINT", false],
  ] as const)(
    "cancellation stops %s and its signal-resistant Codex descendants",
    async (_name, ignoresSignal, signal, verifyTaskkill) => {
      const directory = await temporaryDirectory(
        "codex-security-publication-cancel-",
      );
      const publication = preparedPublication(2);
      const worker = publisherProcess(directory, {
        ignoreSignals: ignoresSignal,
        event: issueEvent(publication.issues[0]!),
      });
      const controller = new AbortController();
      const reason =
        signal === "SIGINT"
          ? "SIGINT"
          : new DOMException("Publication deadline expired", "TimeoutError");
      let taskkill: [string, readonly string[]] | undefined;
      let posixKill: unknown;
      const state = join(directory, "state");
      const injected = dependencies(publication, {
        environment: { ...worker.environment, CODEX_SECURITY_STATE_DIR: state },
        resolveCodex: nodeCommand,
        runCodex: undefined,
        writeReceipt: undefined,
      });

      try {
        await expect(
          publishScanInternal(
            publication.scanDirectory,
            {
              ...OPTIONS,
              signal: controller.signal,
              onProgress: (event) => {
                if (event.type !== "codex_event") return;
                if (verifyTaskkill) {
                  forceTerminatePublicationProcesses({
                    platform: "win32",
                    systemRoot: "C:\\Synthetic",
                    runTaskkill: (command, args) => {
                      taskkill = [command, [...args]];
                      return { status: 0 };
                    },
                  });
                }
                controller.abort(reason);
                if (verifyTaskkill && process.platform !== "win32") {
                  using kill = spyOn(process, "kill");
                  forceTerminatePublicationProcesses();
                  posixKill = kill.mock.calls.at(-1)?.slice();
                }
              },
            },
            injected,
          ),
        ).rejects.toThrow(
          /Linear publication was interrupted\. The publication handoff remains at .*; recover it before retrying to avoid creating duplicate issues\./u,
        );

        const parent = await readPid(worker.parentPath);
        if (verifyTaskkill) {
          expect(taskkill).toEqual([
            "C:\\Synthetic\\System32\\taskkill.exe",
            ["/PID", String(parent), "/T", "/F"],
          ]);
          if (process.platform !== "win32")
            expect(posixKill).toEqual([-parent, "SIGKILL"]);
        }
        await worker.ensureExited();
        const persisted = await readReceipt(state, publication.scanId);
        expect(persisted).toMatchObject({
          telemetry: {
            attempted: true,
            outcome: "canceled",
            counts: { submitted: 2 },
          },
        });
        expect(persisted.created.map((issue) => issue.issueIdentifier)).toEqual(
          ["SEC-1"],
        );
        expect(persisted.counts).toEqual({
          findings: 2,
          created: 1,
          failed: 1,
        });
      } finally {
        await worker.terminate();
      }
    },
    30_000,
  );

  test("streams dotted Linear events, ordered progress, and a partial-publication receipt", async () => {
    const directory = await temporaryDirectory(
      "codex-security-publication-stream-",
    );
    const publication = preparedPublication(4);
    const preload = join(directory, "codex-preload.cjs");
    await writeFile(
      preload,
      [
        'const fs = require("node:fs");',
        'const prompt = fs.readFileSync(0, "utf8");',
        'if (!prompt.includes("BEGIN UNTRUSTED PUBLICATION DATA")) process.exit(2);',
        'if ("CODEX_SECURITY_EMBEDDINGS_API_KEY" in process.env) process.exit(3);',
        "const lines = JSON.parse(process.env.CODEX_PUBLICATION_TEST_EVENTS);",
        'fs.writeSync(1, "not-json\\n");',
        "const first = JSON.stringify(lines[0]);",
        "const boundary = Math.floor(first.length / 2);",
        "fs.writeSync(1, first.slice(0, boundary));",
        "fs.writeSync(1, `${first.slice(boundary)}\\r\\n`);",
        "fs.writeSync(1, `${JSON.stringify(lines[1])}\\n`);",
        "fs.writeSync(1, `${JSON.stringify(lines[2])}\\n`);",
        "fs.writeSync(1, JSON.stringify(lines[3]));",
        "process.exit(0);",
      ].join("\n"),
      "utf8",
    );
    const reasoning = {
      type: "item.completed",
      item: { type: "reasoning", text: "Creating the requested issue." },
    };
    const issues = publication.issues.slice(0, 2).map((finding, index) => {
      const issue = toolEvent(finding);
      const identifier = `SEC-${index + 901}`;
      issue.item.tool = "linear.save_issue";
      issue.item.result = {
        content: [],
        structured_content: {
          id: identifier,
          url: `https://linear.app/example/issue/${identifier}`,
        },
      };
      return issue;
    });
    const failure = toolEvent(publication.issues[2]!, {
      status: "failed",
      error: "The connected Linear project rejected this finding.",
    });
    failure.item.tool = "linear.save_issue";
    const updates: PublishScanProgress[] = [];
    const state = join(directory, "state");
    const injected = dependencies(publication, {
      environment: {
        SystemRoot: process.env["SystemRoot"],
        CODEX_SECURITY_STATE_DIR: state,
        NODE_OPTIONS: `--require=${JSON.stringify(preload)}`,
        CODEX_SECURITY_EMBEDDINGS_API_KEY: "synthetic-embedding-key",
        CODEX_PUBLICATION_TEST_EVENTS: JSON.stringify([
          reasoning,
          ...issues,
          failure,
        ]),
      },
      resolveCodex: nodeCommand,
      runCodex: undefined,
      writeReceipt: undefined,
    });

    const result = await publishScanInternal(
      publication.scanDirectory,
      { ...OPTIONS, onProgress: (event) => updates.push(event) },
      injected,
    );

    const created = ["SEC-901", "SEC-902"];
    const errors = [
      "The connected Linear project rejected this finding.",
      "Codex did not report a created Linear issue for this finding.",
    ];
    expect(result.created.map((i) => i.issueIdentifier)).toEqual(created);
    expect(result.failed.map((f) => f.error)).toEqual(errors);
    expect(updates[0]).toEqual({
      type: "started",
      scanId: "scan-example",
      total: 4,
    });
    expect(updates.slice(1, 5)).toEqual(
      [reasoning, ...issues, failure].map((event) => ({
        type: "codex_event",
        event,
      })),
    );
    const terminal = updates.filter((e) => e.type === "issue_completed");
    expect(
      terminal.map((e) => [
        e.findingId,
        e.completed,
        e.total,
        e.issueIdentifier ?? e.error,
      ]),
    ).toEqual(
      [...created, ...errors].map((outcome, i) => [
        `finding-${i + 1}`,
        i + 1,
        4,
        outcome,
      ]),
    );
    expect(updates.at(-1)).toEqual({
      type: "completed",
      created: 2,
      failed: 2,
      total: 4,
    });
    expect(await readReceipt(state, publication.scanId)).toEqual(result);
  });

  test("settles each finding once from final evidence despite unknown, repeated and conflicting streamed successes", async () => {
    const publication = preparedPublication(3);
    const sharedUrl = "https://linear.app/example/issue/SYNTH-SHARED";
    const collisions = publication.issues.slice(0, 2).map((issue, index) =>
      issueEvent(issue, {
        identifier: `SYNTH-STREAM-${index + 1}`,
        url: sharedUrl,
      }),
    );
    const valid = toolEvent(publication.issues[2]!);
    const unknown = toolEvent(publication.issues[2]!);
    unknown.item.arguments.description =
      "**Finding ID:** unknown\n**Occurrence ID:** unknown";
    const events = [
      unknown,
      ...collisions.map((line) => JSON.parse(line) as unknown),
      valid,
      valid,
    ];
    const updates: PublishScanProgress[] = [];

    await expect(
      publish(
        publication,
        { ...OPTIONS, onProgress: (event) => updates.push(event) },
        {
          runCodex: async (_command, _args, _input, _environment, onEvent) => {
            for (const event of events) onEvent!(event);
            expect(updates.some((u) => u.type === "issue_completed")).toBe(
              false,
            );
            return successfulCodexResult(
              [...collisions, JSON.stringify(valid)].join("\n"),
            );
          },
        },
      ),
    ).rejects.toThrow(/could not verify every completed mutation/u);

    expect(
      updates
        .filter((event) => event.type === "codex_event")
        .map((event) => event.event),
    ).toEqual(events);
    expect(updates.filter((event) => event.type === "issue_completed")).toEqual(
      publication.issues.map((issue, index) => ({
        type: "issue_completed",
        findingId: issue.findingId,
        ...(index === 2
          ? { issueIdentifier: "SEC-3" }
          : { error: CLAIM_COLLISION_ERROR, indeterminate: true }),
        completed: index + 1,
        total: 3,
      })),
    );
  });

  test("does not start Codex or write a receipt when the scan has no findings", async () => {
    const unexpected = mock(throwing("Empty scans must stay read-only."));
    const result = await publish(preparedPublication(0), OPTIONS, {
      preparePublicationStore: unexpected,
      resolveCodex: unexpected,
      runCodex: unexpected,
      recordPublishedIssues: unexpected,
      writeReceipt: unexpected,
    });
    expect(unexpected).not.toHaveBeenCalled();
    expect(result.counts).toEqual({ findings: 0, created: 0, failed: 0 });
  });

  test("late cancellation and receipt failure preserve the partial result already stored in history", async () => {
    const publication = preparedPublication(2);
    const controller = new AbortController();
    const progress: PublishScanProgress[] = [];
    const persisted = mock(copyPublishedIssues);
    const rejected = { findingId: "finding-2", error: "Mutation denied" };
    const result = await publish(
      publication,
      {
        ...OPTIONS,
        signal: controller.signal,
        onProgress: (e) => progress.push(e),
      },
      {
        invocation: {
          stdout: [
            issueEvent(publication.issues[1]!, { status: "in_progress" }),
            issueEvent(publication.issues[0]!, { status: "in_progress" }),
            issueEvent(publication.issues[0]!),
            issueEvent(publication.issues[1]!, {
              status: "failed",
              error: rejected.error,
            }),
          ].join("\n"),
        },
        recordPublishedIssues: persisted,
        writeReceipt: async () => {
          controller.abort("SIGINT");
          throw new Error("Receipt unavailable");
        },
      },
    );
    expect(controller.signal.aborted).toBe(true);
    expect(persisted.mock.lastCall?.[1]).toEqual(result.created);
    expect(result.created.map((i) => i.issueIdentifier)).toEqual(["SEC-1"]);
    expect(result.failed).toEqual([rejected]);
    expect(result.warnings?.join(" ")).toMatch(
      /Receipt unavailable.*do not retry publication/u,
    );
    expect(progress.at(-1)).toEqual({
      type: "completed",
      created: 1,
      failed: 1,
      total: 2,
    });
  });

  test("keeps receipt failures fatal when no Linear issues were created", async () => {
    const publication = preparedPublication();
    const persisted = mock(copyPublishedIssues);

    await expect(
      publish(publication, OPTIONS, {
        invocation: { stdout: "" },
        recordPublishedIssues: persisted,
        writeReceipt: rejecting("The receipt disk is unavailable."),
      }),
    ).rejects.toThrow("The receipt disk is unavailable.");

    expect(persisted).not.toHaveBeenCalled();
  });

  test("reports Codex and connected-app failures without invented issue creation", async () => {
    const publication = preparedPublication();
    const result = await publish(publication, OPTIONS, {
      invocation: {
        exitCode: 1,
        stdout: "",
        stderr: "Linear is not connected.",
      },
    });

    expect(result.created).toEqual([]);
    expect(result.failed).toEqual([
      {
        findingId: "finding-1",
        error:
          "Codex could not publish through the connected Linear app: Linear is not connected.",
      },
    ]);
  });

  async function receiptFixture(publication = preparedPublication()) {
    const state = await temporaryDirectory("codex-security-atomic-receipt-");
    const directory = linearDirectory(state);
    const digest = sha256(publication.scanId);
    const latest = join(directory, `${digest}.json`);
    await mkdir(directory, { recursive: true });
    const previous = '{"previous":true}';
    await writeFile(latest, previous);
    const injected = dependencies(publication, {
      environment: { CODEX_SECURITY_STATE_DIR: state },
      writeReceipt: undefined,
    });
    return { publication, directory, digest, latest, previous, injected };
  }

  const concurrentReceipt =
    "each concurrent publisher installs its own complete receipt";
  test(concurrentReceipt, async () => {
    if (runTestInSubprocess(import.meta.path, concurrentReceipt)) return;
    const f = await receiptFixture(
      preparedPublication(2, "../../outside/scan"),
    );
    const publish = (identifier: string) =>
      publishScanInternal("scan", OPTIONS, {
        ...f.injected,
        runCodex: async () =>
          successfulCodexResult(
            [
              issueEvent(f.publication.issues[0]!, { identifier }),
              issueEvent(f.publication.issues[1]!, {
                status: "failed",
                error: `Rejected after ${identifier}`,
              }),
            ].join("\n"),
          ),
      });

    let other: PublishScanResult | undefined;
    const replace = filesystem.rename;
    const rename = spyOn(filesystem, "rename").mockImplementation(
      async (from, to) => {
        if (to === f.latest) {
          rename.mockRestore();
          expect(await readFile(f.latest, "utf8")).toBe(f.previous);
          // Finish a competing publish while this receipt awaits installation.
          other = await publish("SEC-2");
          expect(await readJson(f.latest)).toEqual(other);
        }
        await replace(from, to);
      },
    );
    try {
      const result = await publish("SEC-1");
      expect(other?.created[0]?.issueIdentifier).toBe("SEC-2");
      expect(result.created[0]?.issueIdentifier).toBe("SEC-1");
      expect(await readJson(f.latest)).toEqual(result);
      await writeFile(f.latest, '{"edited":true}');
      const files = await readdir(f.directory);
      const archives = files.filter((name) => name.startsWith(f.digest + "-"));
      expect(files.sort()).toEqual(
        [...archives, f.digest + ".json", "handoffs"].sort(),
      );
      expect(archives).toHaveLength(2);
      const saved = [];
      for (const name of archives) {
        expect(name.endsWith(".json")).toBe(true);
        const path = join(f.directory, name);
        if (process.platform !== "win32")
          expect((await stat(path)).mode & 0o077).toBe(0);
        saved.push(await readJson(path));
      }
      if (process.platform !== "win32")
        expect((await stat(f.latest)).mode & 0o777).toBe(0o600);
      expect(saved).toEqual(expect.arrayContaining([result, other]));
    } finally {
      rename.mockRestore();
    }
  });

  for (const point of ["write", "close", "rename", "collision"] as const) {
    const name = `preserves the previous receipt, archive and original error on ${point} failure`;
    test(name, async () => {
      if (runTestInSubprocess(import.meta.path, name)) return;
      const f = await receiptFixture();
      const failure = new Error(point);
      const cleanup = new Error("cleanup");
      const sentinel = "foreign sentinel";
      const { open, rename, rm } = filesystem;
      let handle: filesystem.FileHandle | undefined;
      let temporary: string | undefined;
      const spies = [
        spyOn(filesystem, "open").mockImplementation(
          async (path, flags, mode) => {
            if (!String(path).endsWith(".json.tmp"))
              return open(path, flags, mode);
            temporary = String(path);
            if (point === "collision") await writeFile(path, sentinel);
            const staged = await open(path, flags, mode);
            handle = staged;
            const close = staged.close.bind(staged);
            if (point === "close")
              staged.close = async () => {
                staged.close = close;
                throw failure;
              };
            if (point === "write") {
              staged.writeFile = async () => {
                await staged.write("partial");
                throw failure;
              };
              staged.close = async () => {
                staged.close = close;
                await close();
                throw cleanup;
              };
            }
            return staged;
          },
        ),
        spyOn(filesystem, "rename").mockImplementation(async (from, to) => {
          if (to === f.latest) {
            expect(handle?.fd).toBe(-1);
            if (point === "rename") throw failure;
          }
          await rename(from, to);
        }),
        spyOn(filesystem, "rm").mockImplementation(async (path, options) => {
          if (point === "write" && path === temporary) throw cleanup;
          await rm(path, options);
        }),
      ];
      const error = "Rejected issue";
      f.injected.runCodex = async () =>
        successfulCodexResult(
          issueEvent(f.publication.issues[0]!, { status: "failed", error }),
        );
      try {
        const pending = publishScanInternal("scan", OPTIONS, f.injected);
        if (point === "collision") {
          await expect(pending).rejects.toMatchObject({ code: "EEXIST" });
          expect(await readFile(temporary!, "utf8")).toBe(sentinel);
        } else {
          await expect(pending).rejects.toBe(failure);
          expect(handle?.fd).toBe(-1);
          if (point === "write")
            expect(await readFile(temporary!, "utf8")).toBe("partial");
          else expect(await Bun.file(temporary!).exists()).toBe(false);
        }
        expect(await readFile(f.latest, "utf8")).toBe(f.previous);
        const archives = (await readdir(f.directory)).filter((name) =>
          name.startsWith(f.digest + "-"),
        );
        expect(archives).toHaveLength(1);
        expect(await readJson(join(f.directory, archives[0]!))).toMatchObject({
          failed: [{ findingId: "finding-1", error }],
        });
      } finally {
        for (const spy of spies) spy.mockRestore();
        await handle?.close();
      }
    });
  }

  test("requires an exact team and rejects a blank supplied project before reading a scan", async () => {
    const publication = preparedPublication();
    for (const [input, message] of [
      [{ destination: "azure" }, "destination must be linear"],
      [{ teamId: "  " }, "team is required"],
      [{ projectId: "  " }, "project cannot be blank"],
      [{ assigneeId: "user-id" }, "API key is required"],
    ] as const) {
      await expect(
        publish(publication, { ...OPTIONS, ...input } as PublishScanOptions, {
          prepare: rejecting("Invalid configuration reached the scan"),
        }),
      ).rejects.toThrow(message);
    }
  });
});

function successfulCodexResult(stdout: string) {
  return { exitCode: 0, stdout, stderr: "" };
}

const recordReceipts =
  (receipts: PublishScanResult[]) => async (receipt: PublishScanResult) => {
    receipts.push(structuredClone(receipt));
  };
