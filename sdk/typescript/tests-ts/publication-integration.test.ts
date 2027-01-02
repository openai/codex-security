import { jsonCodex } from "./support/codex.js";
import { expectCliExit } from "./support/cli-expect.js";
import { createCliTest } from "./support/cli-run.js";
import { sha256 } from "./support/finding-identity.js";
import {
  publicationPayload,
  publisherProcess,
  readPid,
  type PromptFinding,
} from "./support/publication.js";
import { publicationHistory } from "./support/publication-history.js";
import { parseJsonLines, jsonLines, readJson } from "./support/json.js";
import { nodeCommand } from "./support/shell.js";
import { Database } from "bun:sqlite";
import { appendFile, readFile, readdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, mock, test } from "bun:test";
import { main } from "../src/cli.js";
import { prepareScanPublication } from "../src/publication.js";
import { recordPublishedIssues } from "../src/publication-store.js";
import {
  checkScanPublicationInternal,
  forceTerminatePublicationProcesses,
  publishScanInternal,
  type PublishScanDependencies,
  type PublishScanProgress,
  type PublishScanResult,
} from "../src/publish.js";
import { dependencies, FakeSignals } from "./cli-fixtures.js";
import { execFileSync } from "node:child_process";
import { useTestDirectory } from "./support/temporary-directories.js";
import { rejecting, throwing } from "./support/errors.js";

const SCAN_ID = "11111111-1111-4111-8111-111111111111";
const OPTIONS = {
  destination: "linear",
  teamId: "team-example",
  projectId: "project-example",
} as const;

const NODE_EXECUTABLE = nodeCommand().command;
const temporaryDirectory = useTestDirectory(
  afterEach,
  "codex-security-publication-integration-",
);

type PublicationFixture = Awaited<ReturnType<typeof fixture>>;

interface StoredPublication {
  scan_id: string;
  finding_id: string;
  occurrence_id: string;
  destination_type: string;
  team_id: string;
  project_id: string | null;
  external_id: string;
  external_url: string;
}

async function fixture(count: number) {
  return publicationHistory(await temporaryDirectory(), SCAN_ID, { count });
}

type LinearClient = ReturnType<
  NonNullable<PublishScanDependencies["linearClient"]>
>;
type IssueInput = Parameters<LinearClient["createIssue"]>[0];
const key = "lin_api_SYNTHETIC";
function directClient(
  create: (input: IssueInput) => string,
): PublishScanDependencies["linearClient"] {
  return ({ apiKey }) => {
    expect(apiKey).toBe(key);
    return {
      users: rejecting("Unassigned publication looked up users."),
      createIssue: async (input: IssueInput) => {
        const identifier = create(input);
        return {
          success: true,
          issue: Promise.resolve({
            identifier,
            url: `https://linear.app/example/issue/${identifier}`,
          }),
        };
      },
    } as unknown as LinearClient;
  };
}

async function artifactDigests(
  scanDirectory: string,
): Promise<Record<string, string>> {
  const names = (await readdir(scanDirectory)).sort();
  return Object.fromEntries(
    await Promise.all(
      names.map(async (name) => [
        name,
        sha256(await readFile(join(scanDirectory, name))),
      ]),
    ),
  );
}

function storedPublications(fixture: PublicationFixture): StoredPublication[] {
  using database = new Database(
    join(fixture.stateDirectory, "workbench.sqlite3"),
    { readwrite: true, create: false },
  );
  database.exec("PRAGMA query_only = ON");
  return database
    .query<StoredPublication, []>(
      "SELECT scan_id, finding_id, occurrence_id, json_extract(destination_key, '$[0]') AS destination_type, json_extract(destination_key, '$[1]') AS team_id, json_extract(destination_key, '$[2]') AS project_id, external_id, external_url FROM finding_issue_receipts ORDER BY id",
    )
    .all();
}

function receiptPath(fixture: PublicationFixture): string {
  return join(
    fixture.stateDirectory,
    "publications",
    "linear",
    `${sha256(SCAN_ID)}.json`,
  );
}

function completedIssue(
  finding: PromptFinding,
  identifier: string,
  textIdentifier?: string,
) {
  return JSON.stringify({
    type: "item.completed",
    item: {
      id: "linear-publication",
      type: "mcp_tool_call",
      server: "codex_apps",
      tool: "linear.save_issue",
      arguments: finding.arguments,
      status: "completed",
      result: {
        structured_content: {
          identifier,
          url: `https://linear.app/example/issue/${identifier}`,
        },
        content: textIdentifier
          ? [
              {
                type: "text",
                text: JSON.stringify({ identifier: textIdentifier }),
              },
            ]
          : [],
      },
    },
  });
}

function connectedCli(
  completed: PublicationFixture,
  overrides: PublishScanDependencies,
  progress?: (event: PublishScanProgress) => void,
) {
  const signals = new FakeSignals();
  const cli = dependencies({ environment: completed.environment, signals });
  cli.publishScan = (directory, options) =>
    publishScanInternal(
      directory,
      {
        ...options,
        onProgress: (event) => {
          progress?.(event);
          options.onProgress?.(event);
        },
      },
      {
        environment: completed.environment,
        resolveCodex: () => ({ command: "synthetic-codex" }),
        ...overrides,
      },
    );
  const { runCli, stdout, stderr } = createCliTest(main);
  return {
    signals,
    stdout,
    stderr,
    run: (...flags: string[]) =>
      runCli(
        [
          "publish",
          "scan",
          completed.scanDirectory,
          "--to",
          "linear",
          "--linear-team",
          OPTIONS.teamId,
          ...flags,
          "--json",
        ],
        cli,
      ),
  };
}

describe("database-backed Linear publication integration", () => {
  test("tracking and publication reuse each other’s issue receipts, including failed readbacks", async () => {
    const completed = await fixture(2);
    const { scanDirectory, environment, findings } = completed;
    const [first, second] = findings;
    const issue = {
      findingId: first!.findingId,
      occurrenceId: first!.occurrenceId,
      issueIdentifier: "EXAMPLE-711",
      url: "https://linear.app/example/issue/EXAMPLE-711",
    };
    const readback = { status: "failed", error: "Readback unavailable" };
    const track = (action: string, receipts?: object[]) =>
      completed.workbench(
        ["finding-issues"],
        JSON.stringify({
          action,
          scanDirectory,
          destination: {
            type: "linear",
            teamId: OPTIONS.teamId,
            projectId: OPTIONS.projectId,
          },
          receipts,
        }),
      );
    await track("record", [{ ...issue, operation: "create", readback }]);

    const titles: string[] = [];
    const updates: PublishScanProgress[] = [];
    const published = await publishScanInternal(
      scanDirectory,
      {
        ...OPTIONS,
        linearApiKey: key,
        skipExisting: true,
        onProgress: (event) => updates.push(event),
      },
      {
        environment,
        linearClient: directClient((input) => {
          titles.push(input.title ?? "");
          return "EXAMPLE-712";
        }),
      },
    );
    const expected = {
      findingId: second!.findingId,
      occurrenceId: second!.occurrenceId,
      issueIdentifier: "EXAMPLE-712",
      url: "https://linear.app/example/issue/EXAMPLE-712",
    };
    expect(titles).toEqual([expect.stringContaining(second!.title)]);
    expect(published.skipped).toEqual([issue]);
    expect(published.created).toEqual([expected]);
    expect(published.telemetry).toMatchObject({
      destination: "linear",
      outcome: "completed",
      attempted: true,
      counts: {
        selected: 2,
        submitted: 1,
        reused: 1,
        created: 1,
        acknowledged: 1,
        failed: 0,
      },
    });
    expect(updates[0]).toEqual({ type: "started", scanId: SCAN_ID, total: 1 });
    expect(updates.at(-1)).toEqual({
      type: "completed",
      created: 1,
      failed: 0,
      total: 1,
    });
    expect((await track("inspect"))["receipts"]).toEqual([
      { ...issue, scanId: SCAN_ID, operation: "create", readback },
      { ...expected, scanId: SCAN_ID, operation: "create" },
    ]);
  });

  test("publishes classified selections while verifying the complete scan history and preserving earlier tickets", async () => {
    const { classifyScanDirectorySeverity } =
      await import("../src/classify-scan-severity.js");
    const completed = await fixture(2);
    const rubricPath = join(completed.stateDirectory, "policy.md");
    await writeFile(rubricPath, "Classify bounded impact as Medium.");
    const created: IssueInput[] = [];
    const publish = () =>
      publishScanInternal(
        completed.scanDirectory,
        { ...OPTIONS, linearApiKey: key, skipExisting: true },
        {
          environment: completed.environment,
          linearClient: directClient(
            (input) => `EXAMPLE-${created.push(input)}`,
          ),
        },
      );
    for (const finding of completed.findings) {
      await classifyScanDirectorySeverity(completed.scanDirectory, {
        environment: completed.environment,
        rubricPath,
        findingIds: [finding.findingId],
        codex: jsonCodex(() => ({
          findingId: finding.findingId,
          decision: "assessed",
          level: "medium",
          rubricLabel: "MEDIUM",
          rationale: "Only bounded impact is established.",
          confidence: "high",
          reviewTrigger: null,
        })),
      });
      const result = await publish();
      expect(result.created).toHaveLength(1);
      expect(result.created[0]!.findingId).toBe(finding.findingId);
      expect(created.at(-1)!.priority).toBe(3);
    }
    const repeated = await publish();
    expect(repeated.created).toEqual([]);
    expect(repeated.skipped).toHaveLength(1);
    expect(created).toHaveLength(2);
    expect(storedPublications(completed)).toHaveLength(2);
  });

  test("checks and retries a partial publication without duplicating recorded successes", async () => {
    const completed = await fixture(2);
    const sealed = await artifactDigests(completed.scanDirectory);
    const environment = {
      ...completed.environment,
      CODEX_SECURITY_LINEAR_API_KEY: key,
      CODEX_SECURITY_LINEAR_TEAM: "  team-example  ",
    };
    const currentDirectory = dirname(completed.scanDirectory);
    const cli = dependencies({
      environment,
      currentDirectory,
      onWorkbench: completed.workbench,
    });
    let assignee: string | undefined;

    const attempted: string[] = [];
    let failSecond = true;
    let nextIssue = 500;
    cli.publishScan = (directory, options) =>
      publishScanInternal(directory, options, {
        environment,
        resolveCodex: throwing("Direct publication started Codex."),
        linearClient: directClient((input) => {
          expect(input).toMatchObject({ teamId: OPTIONS.teamId, priority: 2 });
          expect(input).not.toHaveProperty("projectId");
          if (assignee) expect(input.assigneeId).toBe(assignee);
          else expect(input).not.toHaveProperty("assigneeId");
          const finding = completed.findings.find((f) =>
            input.description?.includes(f.findingId),
          )!;
          attempted.push(finding.findingId);
          if (failSecond && finding === completed.findings[1])
            throw new Error("Synthetic creation failure.");
          return `EXAMPLE-${++nextIssue}`;
        }),
      });
    const command = ["publish", "scan", "--to", "linear"];
    const run = async (exitCode: number, ...flags: string[]) => {
      const { stdout, stderr } = await expectCliExit(
        exitCode,
        [...command, ...flags, "--json"],
        cli,
      );
      expect(stdout).not.toContain(key);
      return {
        result: JSON.parse(stdout) as PublishScanResult,
        progress: stderr,
      };
    };
    const initial = await run(2, "scan");
    expect(initial.result.counts).toEqual({
      findings: 2,
      created: 1,
      failed: 1,
    });
    expect(storedPublications(completed)).toHaveLength(1);

    const checkCli = dependencies({
      environment: completed.environment,
      currentDirectory,
    });
    const remote = mock(throwing("Connected-app preflight must stay local."));
    checkCli.checkScanPublication = (directory, options) =>
      checkScanPublicationInternal(directory, options, {
        environment: completed.environment,
        linearClient: remote,
      });
    const database = completed.databasePath;
    const before = sha256(await readFile(database));
    const { stdout: checkOutput } = await expectCliExit(
      0,
      ["publish", "check", "scan", "--linear-team", OPTIONS.teamId, "--json"],
      checkCli,
    );
    expect(remote).not.toHaveBeenCalled();
    expect(JSON.parse(checkOutput)).toEqual({
      scanId: SCAN_ID,
      destination: { type: "linear", teamId: OPTIONS.teamId },
      counts: { findings: 2, recorded: 1, pending: 1 },
      recorded: initial.result.created,
      access: {
        transport: "connected-app",
        authentication: "not-checked",
        team: "not-checked",
        project: "not-requested",
        assignee: "not-requested",
        issueCreation: "not-tested",
      },
    });
    expect(sha256(await readFile(database))).toBe(before);

    failSecond = false;
    attempted.length = 0;
    const human = await expectCliExit(
      0,
      [...command, "--scan", SCAN_ID, "--skip-existing"],
      cli,
    );
    expect(human.stdout).toContain("1 total issue created");
    expect(human.stdout).toContain("1 previously recorded issue skipped");
    expect(attempted).toEqual([completed.findings[1]!.findingId]);
    const retry = await readJson<PublishScanResult>(receiptPath(completed));
    expect(retry.skipped).toEqual(initial.result.created);
    expect(retry.counts).toEqual({
      findings: 2,
      created: 1,
      failed: 0,
      skipped: 1,
    });
    expect(
      storedPublications(completed).map((row) => [
        row.team_id,
        row.project_id,
        row.external_id,
      ]),
    ).toEqual([
      [OPTIONS.teamId, null, "EXAMPLE-501"],
      [OPTIONS.teamId, null, "EXAMPLE-502"],
    ]);

    const receipt = await readFile(receiptPath(completed), "utf8");
    attempted.length = 0;
    const repeated = await run(0, "--scan-dir", "scan", "--skip-existing");
    expect(repeated.result.counts).toEqual({
      findings: 2,
      created: 0,
      failed: 0,
      skipped: 2,
    });
    expect(attempted).toEqual([]);
    expect(await readFile(receiptPath(completed), "utf8")).toBe(receipt);
    expect(storedPublications(completed)).toHaveLength(2);

    environment.CODEX_SECURITY_LINEAR_TEAM = "wrong-team";
    environment.CODEX_SECURITY_LINEAR_API_KEY = "wrong-key";
    assignee = "user-123";
    const unguarded = await run(
      0,
      "scan",
      "--linear-team",
      OPTIONS.teamId,
      "--linear-api-key",
      key,
      "--linear-assignee",
      assignee,
    );
    const created = unguarded.progress.indexOf("Created");
    expect(unguarded.progress).toContain(
      "[1/2] Saved Linear publication evidence.",
    );
    const recorded = unguarded.progress.indexOf(
      "[2/2] Saved Linear publication evidence.",
    );
    expect(recorded).toBeGreaterThan(-1);
    expect(created).toBeGreaterThan(recorded);
    expect(unguarded.progress).toContain("[1/2] Created EXAMPLE-503");
    expect(unguarded.progress).toContain("[2/2] Created EXAMPLE-504");
    expect(unguarded.progress).toContain("Published 2/2 findings.");
    expect(unguarded.result.counts).toEqual({
      findings: 2,
      created: 2,
      failed: 0,
    });
    expect(storedPublications(completed)).toHaveLength(4);
    expect(await artifactDigests(completed.scanDirectory)).toEqual(sealed);
  });

  test("a later failed batch retains preceding issues and orders receipts by sealed finding", async () => {
    const completed = await fixture(41);
    const sealed = await artifactDigests(completed.scanDirectory);
    const progress: PublishScanProgress[] = [];
    let handoffFile = "";
    const expected = completed.findings.map((finding, index) => ({
      findingId: finding.findingId,
      occurrenceId: finding.occurrenceId,
      issueIdentifier: `SEC-${700 + index}`,
      url: `https://linear.app/example/issue/SEC-${700 + index}`,
    }));
    const missed = expected[20]!;
    const created = expected.filter((issue) => issue !== missed);
    const { run, stdout, stderr } = connectedCli(
      completed,
      {
        runCodex: async (_command, args, prompt, _environment, onEvent) => {
          const payload = await publicationPayload(prompt);
          handoffFile = payload.handoffFile;
          expect(args[args.indexOf("--sandbox") + 1]).toBe("workspace-write");
          expect(args[args.indexOf("--cd") + 1]).toBe(dirname(handoffFile));
          expect(handoffFile.startsWith(completed.scanDirectory)).toBe(false);
          expect(payload.destination).toEqual({
            type: "linear",
            teamId: OPTIONS.teamId,
          });
          expect(payload.batches.map((b) => b.length)).toEqual([20, 20, 1]);
          expect(prompt).toContain("linear_get_team with the supplied team");
          expect(prompt).not.toContain("linear_get_project");
          expect(prompt).toContain(
            "Create issues only in the exact supplied team.",
          );
          expect(prompt).toContain("concurrently with Promise.allSettled");
          for (const batch of payload.batches) {
            const receipts = batch.map((finding) => {
              const issue = expected.find(
                (e) => e.findingId === finding.findingId,
              )!;
              expect(finding.occurrenceId).toBe(issue.occurrenceId);
              expect(finding.arguments).toMatchObject({
                team: OPTIONS.teamId,
                priority: 2,
              });
              expect(finding.arguments["description"]).toContain(
                finding.findingId,
              );
              expect(finding.arguments).not.toHaveProperty("project");
              return {
                scanId: payload.scanId,
                ...finding,
                ...(issue === missed
                  ? { error: "Second batch failed" }
                  : issue),
              };
            });
            await appendFile(handoffFile, jsonLines(receipts.reverse()) + "\n");
          }
          onEvent?.({
            type: "item.completed",
            item: {
              id: "agent-message-1",
              type: "agent_message",
              text: "Created zero issues and imaginary SEC-999999",
            },
          });
          return { exitCode: 0, stdout: "not valid JSON", stderr: "" };
        },
      },
      (event) => progress.push(event),
    );
    expect(await run()).toBe(2);
    expect(stdout.text(), stderr.text()).not.toBe("");
    const result = JSON.parse(stdout.text()) as PublishScanResult;
    expect(result.counts).toEqual({ findings: 41, created: 40, failed: 1 });
    expect(result.created).toEqual(created);
    expect(result.failed).toEqual([
      { findingId: missed.findingId, error: "Second batch failed" },
    ]);
    expect(storedPublications(completed)).toEqual(
      created.map((issue) => ({
        scan_id: SCAN_ID,
        finding_id: issue.findingId,
        occurrence_id: issue.occurrenceId,
        destination_type: "linear",
        team_id: OPTIONS.teamId,
        project_id: null,
        external_id: issue.issueIdentifier,
        external_url: issue.url,
      })),
    );
    expect(
      progress
        .filter((event) => event.type === "issue_completed")
        .map((e) => e.findingId),
    ).toEqual(expected.map((e) => e.findingId));
    expect(progress.at(-1)).toEqual({
      type: "completed",
      created: 40,
      failed: 1,
      total: 41,
    });
    expect(await readJson(receiptPath(completed))).toEqual(result);
    expect(stderr.text()).toContain("Published 40/41 findings (1 failed).");
    expect(await artifactDigests(completed.scanDirectory)).toEqual(sealed);
    expect(await Bun.file(handoffFile).exists()).toBe(false);
  });

  test("a failed optional receipt write does not repeat an accepted project issue", async () => {
    const completed = await fixture(1);
    let calls = 0;
    const message =
      "Receipt storage unavailable: sk-proj-SYNTHETIC_RECEIPT_SECRET";
    const { run, stdout, stderr } = connectedCli(completed, {
      runCodex: async (_command, _args, prompt) => {
        calls++;
        const { scanId, handoffFile, batches } =
          await publicationPayload(prompt);
        const finding = batches[0]![0]!;
        expect(finding.arguments["project"]).toBe(OPTIONS.projectId);
        await appendFile(
          handoffFile,
          JSON.stringify({ scanId, ...finding, issueIdentifier: "SEC-801" }) +
            "\n",
        );
        return { exitCode: 0, stdout: "", stderr: "" };
      },
      writeReceipt: rejecting(message),
    });
    completed.environment["CODEX_SECURITY_LINEAR_PROJECT"] = "wrong-project";
    expect(await run("--project", OPTIONS.projectId)).toBe(0);
    expect(calls).toBe(1);
    const result = JSON.parse(stdout.text()) as PublishScanResult;
    expect(result.counts).toEqual({ findings: 1, created: 1, failed: 0 });
    expect(result.warnings?.[0]).toContain(message);
    expect(result.warnings?.[1]).toContain("SEC-801");
    expect(stderr.text()).toContain("Verify these issue keys in Linear");
    expect(stderr.text()).toContain("do not retry publication");
    expect(storedPublications(completed)).toMatchObject([
      { external_id: "SEC-801", project_id: OPTIONS.projectId },
    ]);
    expect(await Bun.file(receiptPath(completed)).exists()).toBe(false);
    completed.environment["CODEX_SECURITY_LINEAR_PROJECT"] =
      "  project-example  ";
    const unexpected = mock(throwing("Nothing needs publication."));
    const retry = connectedCli(completed, {
      preparePublicationStore: unexpected,
      resolveCodex: unexpected,
      runCodex: unexpected,
      linearClient: unexpected,
      recordPublishedIssues: unexpected,
      writeReceipt: unexpected,
    });
    expect(await retry.run("--skip-existing")).toBe(0);
    expect(unexpected).not.toHaveBeenCalled();
    const skipped = JSON.parse(retry.stdout.text()) as PublishScanResult;
    expect(skipped.warnings).toEqual([expect.stringContaining("SEC-801")]);
    expect(skipped.created).toEqual([]);
    expect(skipped.skipped).toEqual(result.created);
    expect(skipped.counts).toEqual({
      findings: 1,
      created: 0,
      failed: 0,
      skipped: 1,
    });
    expect(skipped.telemetry).toMatchObject({
      outcome: "completed",
      attempted: false,
      counts: {
        selected: 1,
        submitted: 0,
        reused: 1,
        created: 0,
        acknowledged: 0,
        failed: 0,
      },
    });
  });

  test("a skipped issue stays recorded when the connector reports conflicting IDs for a new issue", async () => {
    const completed = await fixture(2);
    const prepared = await prepareScanPublication(
      completed.scanDirectory,
      OPTIONS,
    );
    const first = prepared.issues[0]!;
    const pending = prepared.issues[1]!;
    const existing = {
      findingId: first.findingId,
      occurrenceId: first.occurrenceId,
      issueIdentifier: "SEC-500",
    };
    await recordPublishedIssues(
      prepared,
      [existing],
      completed.environment,
      new Set([existing.issueIdentifier]),
    );
    const before = storedPublications(completed);
    let handoffFile = "",
      handoffLine = "",
      event = "";
    const { run, stdout, stderr } = connectedCli(completed, {
      runCodex: async (_command, _args, prompt) => {
        const payload = await publicationPayload(prompt);
        expect(payload.batches.flat().map((f) => f.findingId)).toEqual([
          pending.findingId,
        ]);
        const finding = payload.batches[0]![0]!;
        handoffFile = payload.handoffFile;
        handoffLine = JSON.stringify({
          scanId: payload.scanId,
          ...finding,
          issueIdentifier: "SYNTH-101",
        });
        await appendFile(handoffFile, handoffLine + "\n");
        event = completedIssue(finding, "SYNTH-101", "SYNTH-102");
        return { exitCode: 0, stdout: event, stderr: "" };
      },
    });
    expect(await run("--project", OPTIONS.projectId, "--skip-existing")).toBe(
      2,
    );
    expect(stdout.text()).toBe("");
    expect(stderr.text()).toContain(
      "could not verify every completed mutation",
    );
    expect(stderr.text()).toContain(handoffFile);
    expect(storedPublications(completed)).toEqual(before);
    expect(await readJson(receiptPath(completed))).toMatchObject({
      indeterminate: true,
      created: [],
      skipped: [existing],
      warnings: expect.arrayContaining([expect.stringContaining("SEC-500")]),
      failed: [
        {
          findingId: pending.findingId,
          error: expect.stringContaining(
            "conflicting created issue identifiers",
          ),
        },
      ],
      counts: { findings: 2, created: 0, failed: 1, skipped: 1 },
    });
    expect(await readFile(handoffFile, "utf8")).toBe(handoffLine + "\n");
    const logs = (await readdir(dirname(handoffFile))).filter((path) =>
      /^events-.*\.jsonl$/u.test(path),
    );
    expect(logs).toHaveLength(1);
    expect(await readFile(join(dirname(handoffFile), logs[0]!), "utf8")).toBe(
      event + "\n",
    );
  });

  test.skipIf(process.platform === "win32")(
    "keeps no-signal SDK publication in the host process group",
    async () => {
      const completed = await fixture(1);
      const root = dirname(completed.scanDirectory);
      const worker = publisherProcess(root);
      const publishing = publishScanInternal(completed.scanDirectory, OPTIONS, {
        environment: { ...completed.environment, ...worker.environment },
        resolveCodex: () => ({ command: NODE_EXECUTABLE }),
      });

      try {
        let publisherPid = await readPid(worker.parentPath);
        for (let attempt = 0; publisherPid < 2 && attempt < 250; attempt += 1) {
          await Bun.sleep(20);
          publisherPid = await readPid(worker.parentPath);
        }
        expect(publisherPid).toBeGreaterThan(1);
        const groups = [process.pid, publisherPid].map((pid) =>
          execFileSync("ps", ["-o", "pgid=", "-p", String(pid)], {
            encoding: "utf8",
          }).trim(),
        );
        expect(groups).toHaveLength(2);
        expect(new Set(groups).size).toBe(1);
        forceTerminatePublicationProcesses({
          platform: "win32",
          runTaskkill: throwing(
            "No-signal publication entered force registry.",
          ),
        });
      } finally {
        await worker.terminate();
        await publishing.catch(() => undefined);
      }
    },
    30_000,
  );

  test("kills connected publication descendants before a later signal forces exit", async () => {
    const completed = await fixture(1);
    const root = dirname(completed.scanDirectory);
    const worker = publisherProcess(root, {
      event: '{"type":"synthetic.publisher_ready"}',
      ignoreSignals: true,
      recordMutation: true,
    });
    const environment = {
      ...completed.environment,
      ...worker.environment,
      CODEX_SECURITY_LINEAR_TEAM: OPTIONS.teamId,
    };
    const signals = new FakeSignals();
    const cli = dependencies({
      currentDirectory: completed.scanDirectory,
      environment,
      signals,
    });
    cli.forceExit = () => undefined;
    cli.publishScan = async (directory, options) =>
      await publishScanInternal(
        directory,
        {
          ...options,
          onProgress: (event) => {
            options.onProgress?.(event);
            if (event.type !== "codex_event") return;
            signals.emit("SIGINT");
            signals.emit("SIGTERM");
          },
        },
        {
          environment,
          resolveCodex: () => ({ command: NODE_EXECUTABLE }),
        },
      );

    try {
      expect(
        await Promise.race([
          createCliTest(main).runCli(
            ["publish", "scan", completed.scanDirectory, "--to", "linear"],
            cli,
          ),
          Bun.sleep(20_000).then(() => -1),
        ]),
      ).toBe(130);
      await worker.ensureExited();
      const handoffRoot = join(root, "state/publications/linear/handoffs");
      const handoffs = await readdir(handoffRoot);
      expect(handoffs).toHaveLength(1);
      const handoff = join(handoffRoot, handoffs[0]!);
      expect(await readFile(join(handoff, "issues.jsonl"), "utf8")).toContain(
        '"possibleMutation":true',
      );
      expect(
        await readFile(join(handoff, "publication.json"), "utf8"),
      ).toContain(completed.findings[0]!.findingId);
    } finally {
      await worker.terminate();
    }
  }, 30_000);

  test("recovers verified SQLite publications before an interrupted CLI exits", async () => {
    const completed = await fixture(3);
    const sealed = await artifactDigests(completed.scanDirectory);
    let handoffFile = "";
    const { signals, run, stdout, stderr } = connectedCli(completed, {
      runCodex: async (
        _command,
        _args,
        prompt,
        _environment,
        _onEvent,
        signal,
      ) => {
        const payload = await publicationPayload(prompt);
        const [recorded, salvaged] = payload.batches[0]!;
        handoffFile = payload.handoffFile;
        await appendFile(
          handoffFile,
          JSON.stringify({
            scanId: payload.scanId,
            ...recorded,
            issueIdentifier: "SEC-701",
            url: "https://linear.app/example/issue/SEC-701",
          }) + "\n",
        );
        signals.emit("SIGINT");
        expect(signal?.reason).toBe("SIGINT");
        return {
          exitCode: 1,
          stdout: completedIssue(salvaged!, "SEC-702"),
          stderr: "Publication interrupted.",
        };
      },
    });
    expect(await run()).toBe(130);
    expect(stdout.text()).toBe("");
    expect(stderr.text()).toContain("Publication canceled by Ctrl-C.");
    expect(stderr.text()).toContain(handoffFile);
    expect(stderr.text()).toContain("avoid creating duplicate issues");
    expect(
      storedPublications(completed).map(({ external_id }) => external_id),
    ).toEqual(["SEC-701", "SEC-702"]);

    const receipt = JSON.parse(
      await readFile(receiptPath(completed), "utf8"),
    ) as PublishScanResult;
    expect(receipt.counts).toEqual({ findings: 3, created: 2, failed: 1 });
    expect(
      receipt.created.map(({ issueIdentifier }) => issueIdentifier),
    ).toEqual(["SEC-701", "SEC-702"]);
    const recovered = parseJsonLines<{
      issueIdentifier: string;
      arguments: Record<string, unknown>;
    }>(await readFile(handoffFile, "utf8"));
    expect(recovered.map((r) => r.issueIdentifier)).toEqual([
      "SEC-701",
      "SEC-702",
    ]);
    for (const record of recovered)
      expect(record.arguments).not.toHaveProperty("project");
    expect(signals.listeners.get("SIGINT")?.size).toBe(0);
    expect(signals.listeners.get("SIGTERM")?.size).toBe(0);
    expect(await artifactDigests(completed.scanDirectory)).toEqual(sealed);
  });
});
