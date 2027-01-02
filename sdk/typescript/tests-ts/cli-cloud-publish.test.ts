import { setImmediate } from "node:timers/promises";
import { writePublicationFindings } from "./support/sealed-scan.js";
import {
  cp,
  mkdir,
  readFile,
  realpath,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, test, mock } from "bun:test";
import { main } from "../src/cli.js";
import {
  publishFindingsCsvToCloud,
  publishScanToCloud,
} from "../src/cloud-publish.js";
import type { JsonObject } from "../src/index.js";
import {
  capture,
  dependencies,
  FakeSignals,
  SYNTHETIC_CREDENTIALS,
  mustNotInitializeCodex,
} from "./cli-fixtures.js";
import { copyCompletedScan } from "./plugin-root.js";
import {
  csvHeader,
  csvRow,
  writeCloudLogin,
} from "./support/cloud-publication.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import { rejecting, throwing } from "./support/errors.js";
import { expectCliExit } from "./support/cli-expect.js";

import { failingOutput } from "./support/cli-run.js";

const receipt = {
  scanId: "scan-1",
  findingIds: ["finding-1"],
  findingCount: 1,
};

const temporaryDirectory = useTestDirectory(
  afterEach,
  "cloud-saved-scans-",
  false,
);

function cloud(...args: string[]) {
  return ["publish", "scan", "--to", "cloud", ...args];
}

async function savedScansFixture(count: number) {
  const signals = new FakeSignals();
  const root = await realpath(await temporaryDirectory());
  const scans = await Promise.all(
    Array.from({ length: count }, async (_, offset) => {
      const index = offset + 1;
      const scanId = `${String(index).repeat(8)}-1111-4111-8111-111111111111`;
      const scanDir = await copyCompletedScan(join(root, `batch ${index}`));
      await writePublicationFindings(scanDir, scanId, 1);
      return {
        scanId,
        scanDir,
        inCurrentWorktree: true,
        targetPath: join(root, "project"),
        targetSummary: `Commit ${scanId.slice(0, 7)}`,
        progress: { status: "complete" },
        findingCount: 1,
      };
    }),
  );
  const workbenchCalls: string[][] = [];
  const deps = dependencies({
    signals,
    onWorkbench: (args): JsonObject => {
      workbenchCalls.push([...args]);
      if (args[0] === "list-scans") return { scans };
      expect(args.slice(0, 2)).toEqual(["get-scan", "--scan-id"]);
      const scan = scans.find(({ scanId }) => scanId.startsWith(args[2]!));
      if (!scan) throw new Error("Codex Security scan not found.");
      return { scan };
    },
  });
  return { scans, deps, workbenchCalls, root, signals };
}

async function signedIn(count: number) {
  const { scans, deps, root, signals, workbenchCalls } =
    await savedScansFixture(count);
  const home = join(root, "credentials");
  await writeCloudLogin(home);
  deps.environment = {
    CODEX_HOME: home,
    CODEX_SECURITY_STATE_DIR: join(root, "state"),
    CODEX_SECURITY_LINEAR_API_KEY: "synthetic-linear-key",
  };
  let now = 0;
  deps.now = () => now;
  const forceExit = mock();
  deps.forceExit = forceExit;
  const interrupt = (signal: "SIGINT" | "SIGTERM") => {
    signals.emit(signal);
    now += 500;
    signals.emit(signal);
  };
  const run = async (exitCode: number, ...selectors: string[]) => {
    const output = await expectCliExit(
      exitCode,
      cloud(...selectors, "--json"),
      deps,
    );
    expect(forceExit).not.toHaveBeenCalled();
    for (const listeners of signals.listeners.values())
      expect(listeners.size).toBe(0);
    return output;
  };
  return { scans, deps, interrupt, run, root, workbenchCalls };
}

function accepted(id: string) {
  return Response.json({
    status: "accepted",
    finding_ids: [id],
    finding_count: 1,
  });
}

describe("publish scan to Cloud", () => {
  test("preserves native CSV read and decode failures in CLI output", async () => {
    const root = await temporaryDirectory();
    const invalid = join(root, "invalid.csv");
    // Truncate a UTF-8 code point after an otherwise valid row.
    await writeFile(
      invalid,
      Buffer.concat([
        Buffer.from(csvHeader + "\n" + csvRow),
        Buffer.from([0xe2, 0x82]),
      ]),
    );
    const deps = dependencies({
      onConfig: throwing("unexpected model setup"),
      onWorkbench: throwing("unexpected scan lookup"),
    });
    const fetchMock = mock(rejecting("unexpected request"));
    deps.cloudFetch = fetchMock;
    for (const path of [invalid, join(root, "missing.csv")]) {
      const cause = await publishFindingsCsvToCloud(path, {
        environment: {},
        fetch: fetchMock,
      }).then(
        () => undefined,
        (error: Error) => error.cause as Error,
      );
      if (path === invalid) expect(cause).toBeInstanceOf(TypeError);
      else expect(cause).toMatchObject({ code: "ENOENT" });
      const detail = await readFile(path)
        .then((bytes) =>
          new TextDecoder("utf-8", { fatal: true }).decode(bytes),
        )
        .catch((error: Error) => error.message);
      expect(cause!.message).toBe(detail);
      const { stdout, stderr } = await expectCliExit(
        2,
        cloud("--csv", path, "--dry-run"),
        deps,
      );
      expect(stdout).toBe("");
      expect(stderr).toContain(`Could not read findings CSV. ${detail}`);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test("previews a repository-relative CSV without a login, history lookup or upload", async () => {
    const directory = await temporaryDirectory();
    const deps = dependencies({
      currentDirectory: directory,
      onWorkbench: unexpectedScanHistory,
    });
    const send = mock(rejecting("unexpected upload"));
    deps.cloudFetch = send;
    await writeFile(join(directory, "findings.csv"), `${csvHeader}\n${csvRow}`);
    const { stdout, stderr } = await expectCliExit(
      0,
      cloud("--csv", "findings.csv", "--dry-run", "--json"),
      deps,
    );
    expect(JSON.parse(stdout)).toMatchObject({
      scanId: expect.stringMatching(/^scan_csv_/),
      findingCount: 1,
      dryRun: true,
      findings: [
        { title: "Unsafe archive extraction, including nested entries" },
      ],
    });
    expect(send).not.toHaveBeenCalled();
    expect(stderr).toBe("");
  });

  test.each([
    [
      "--scan 11111111 --csv findings.csv --to cloud",
      "Use --csv or scan directory and ID inputs",
    ],
    [
      "scan --csv findings.csv --to cloud",
      "Use --csv or scan directory and ID inputs",
    ],
    [
      "--to linear --linear-team team --csv findings.csv",
      "--csv is only supported with --to cloud",
    ],
    [
      "--scan 11111111 --scan-dir external-scan --to cloud",
      "Use --scan or scan directory inputs",
    ],
    [
      "scan-one --scan-dir scan-two --to linear --linear-team team",
      "Multiple scan directories",
    ],
    ["--scan --json --to cloud", "--scan"],
    ["--scan= --to cloud", "--scan"],
    ["--scan-dir --json --to cloud", "--scan-dir"],
    ["--scan-dir= --to cloud", "--scan-dir"],
    ["scan-one scan-two --to cloud", "positional"],
    ...[
      "--linear-team team",
      "--linear-project project",
      "--project project",
      "--linear-assignee user",
      "--linear-api-key key",
      "--skip-existing",
    ].map(
      (option) =>
        [
          `scan --to cloud ${option}`,
          "cannot be combined with Linear options",
        ] as const,
    ),
  ])(
    "rejects incompatible selectors %s before lookup or upload",
    async (args, message) => {
      const unexpected = mock(rejecting("unexpected publication"));
      const deps = dependencies({ onWorkbench: unexpectedScanHistory });
      deps.publishScan = unexpected;
      deps.publishScanToCloud = unexpected;
      deps.publishFindingsCsvToCloud = unexpected;
      const { stdout, stderr } = await expectCliExit(
        2,
        ["publish", "scan", ...args.split(" ")],
        deps,
      );
      expect(stderr).toContain(message);
      expect(stdout).toBe("");
      expect(unexpected).not.toHaveBeenCalled();
    },
  );

  test("identifies the saved scan for a manual retry after latest changes", async () => {
    const { scans, deps, run } = await signedIn(2);
    const original = scans[0]!;
    const requests: string[] = [];
    deps.cloudFetch = async (_, request) => {
      requests.push(String(request.body));
      if (requests.length === 1) return new Response(null, { status: 502 });
      return accepted("accepted-finding");
    };

    const failed = await run(2, "--scan", "latest");
    expect(failed.stdout).toBe("");
    expect(failed.stderr).toContain(original.scanId);
    expect(failed.stderr).toMatch(/502.*check.*accepted/i);
    expect(requests).toHaveLength(1);

    scans.reverse();
    const retry = await run(0, "--scan", original.scanId);
    expect(requests).toHaveLength(2);
    expect(requests[1]).toBe(requests[0]);
    expect(JSON.parse(retry.stdout)).toEqual({
      scanId: original.scanId,
      findingCount: 1,
      findingIds: ["accepted-finding"],
    });
  });

  test("resolves IDs, prefixes, and latest before publishing and deduplicates aliases", async () => {
    const { scans, deps, workbenchCalls } = await savedScansFixture(2);
    const [first, second] = scans;
    const args = cloud(
      "--scan",
      first!.scanId,
      `--scan=${second!.scanId.slice(0, 8)}`,
      "--scan",
      "latest",
      "--dry-run",
      "--json",
    );
    const { stdout, stderr } = await expectCliExit(0, args, deps);
    expect(workbenchCalls).toContainEqual([
      "list-scans",
      "--repository",
      resolve(deps.currentDirectory()),
      "--prefer-worktree",
      "--status",
      "complete",
      "--limit",
      "1",
    ]);
    const receipts = scans.map(({ scanId, scanDir }) =>
      expect.objectContaining({ scanId, scanDir, dryRun: true }),
    );
    expect(JSON.parse(stdout)).toEqual({
      results: receipts,
      failed: [],
      notAttempted: [],
    });
    expect(stderr).toBe("");

    second!.scanDir = first!.scanDir;
    const changed = await expectCliExit(2, args, deps);
    expect(JSON.parse(changed.stdout)).toEqual({
      results: [receipts[0]],
      failed: [
        {
          scanDir: first!.scanDir,
          scanId: second!.scanId,
          error: expect.stringContaining(
            "do not match selected scan " + second!.scanId,
          ),
        },
      ],
      notAttempted: [],
    });
  });

  test.each([
    ["missing", "not found"],
    ["incomplete", "not complete"],
    ["unavailable", "artifacts or run a new scan"],
  ])(
    "rejects a %s saved scan before uploading any selected scan",
    async (failure, message) => {
      const { scans, deps } = await savedScansFixture(2);
      const [first, second] = scans;
      let requestedId = second!.scanId;
      if (failure === "missing") requestedId = "99999999";
      if (failure === "incomplete") second!.progress.status = "running";
      if (failure === "unavailable")
        await rm(second!.scanDir, { recursive: true });
      const publishScanToCloud = mock(rejecting("unexpected publication"));
      deps.publishScanToCloud = publishScanToCloud;
      const { stderr } = await expectCliExit(
        2,
        cloud("--scan", first!.scanId, "--scan", requestedId),
        deps,
      );
      expect(publishScanToCloud).toHaveBeenCalledTimes(0);
      expect(stderr).toContain(message);
      if (failure !== "missing") expect(stderr).toContain(second!.scanId);
    },
  );

  test("checks both saved IDs when a stale entry points at the next scan", async () => {
    const { scans, deps, run } = await signedIn(2);
    const current = scans[0]!;
    const stale = scans[1]!;
    stale.scanDir = current.scanDir;
    const uploaded: string[] = [];
    deps.cloudFetch = async (_, request) => {
      uploaded.push(JSON.parse(String(request.body)).scan.id);
      return accepted("id-1");
    };
    const mismatch = "do not match selected scan " + stale.scanId;
    const single = await run(2, "--scan", stale.scanId);
    expect(single.stderr).toContain(mismatch);
    expect(uploaded).toEqual([]);

    const { stdout } = await run(
      2,
      "--scan",
      stale.scanId,
      "--scan",
      current.scanId,
    );
    expect(uploaded).toEqual([current.scanId]);
    expect(JSON.parse(stdout)).toMatchObject({
      results: [{ scanId: current.scanId }],
      failed: [
        { scanId: stale.scanId, error: expect.stringContaining(mismatch) },
      ],
      notAttempted: [],
    });
  });

  test("uploads checked scans in order from a single checkbox prompt", async () => {
    const { scans, deps, workbenchCalls, run } = await signedIn(3);
    const ids = scans.map((s) => s.scanId);
    let selections = 0;
    deps.publishPrompt = {
      isInteractive: () => true,
      select: unexpectedSingleSelect,
      checkbox: async (_question, choices, presentation, signal) => {
        selections++;
        expect(signal).toBeInstanceOf(AbortSignal);
        expect(presentation).toMatchObject({
          header: expect.stringContaining("SCAN ID"),
          required: true,
        });
        expect(choices.map(({ value }) => String(value))).toEqual(ids);
        for (const [i, choice] of choices.entries()) {
          const { targetSummary, scanDir } = scans[i]!;
          expect(choice.label).toContain(`project · ${targetSummary}`);
          expect(choice.label).not.toContain(scanDir);
        }
        return choices.slice(1).map(({ value }) => value);
      },
    };
    const uploaded: string[] = [];
    deps.cloudFetch = async (_, request) => {
      uploaded.push(JSON.parse(String(request.body)).scan.id);
      return accepted("id-" + uploaded.length);
    };
    await run(0);
    expect(selections).toBe(1);
    expect(workbenchCalls).toContainEqual([
      "list-scans",
      "--status",
      "complete",
    ]);
    expect(uploaded).toEqual(ids.slice(1));
  });

  test("cancels in the picker without uploading already selected scans", async () => {
    const { deps, signals } = await savedScansFixture(2);
    deps.publishPrompt = {
      isInteractive: () => true,
      select: unexpectedSingleSelect,
      checkbox: async (_question, choices, _presentation, signal) => {
        signals.emit("SIGINT");
        expect(signal?.aborted).toBe(true);
        return choices.map(({ value }) => value);
      },
    };
    const publishScanToCloud = mock(rejecting("unexpected publication"));
    deps.publishScanToCloud = publishScanToCloud;
    const { stderr } = await expectCliExit(130, cloud(), deps);
    expect(publishScanToCloud).not.toHaveBeenCalled();
    expect(stderr).toContain("Publication canceled");
    expect(stderr).not.toMatch(/accepted|retry/i);
    for (const listeners of signals.listeners.values())
      expect(listeners.size).toBe(0);
  });

  test.each([
    [1, 1, 0],
    [3, 2, 143],
    [3, 3, 0],
  ] as const)(
    "keeps accepted receipts for %i scans when interrupted reading receipt %i",
    async (count, interruptAt, expectedCode) => {
      const { scans, deps, run, interrupt } = await signedIn(count);
      const ids = scans.map((scan) => scan.scanId);
      const attempts: string[] = [];
      deps.cloudFetch = async (_url, request) => {
        const { scan } = JSON.parse(String(request.body));
        attempts.push(scan.id);
        const response = accepted(`finding-${attempts.length}`);
        if (attempts.length === interruptAt) {
          const read = response.json.bind(response);
          response.json = async () => {
            const confirmed = await read();
            interrupt(count === 1 ? "SIGINT" : "SIGTERM");
            return confirmed;
          };
        }
        return response;
      };
      const { stdout, stderr } = await run(
        expectedCode,
        ...ids.flatMap((id) => ["--scan", id]),
      );
      expect(attempts).toEqual(ids.slice(0, interruptAt));
      const receipts = attempts.map((scanId, i) => ({
        scanId,
        findingIds: [`finding-${i + 1}`],
        findingCount: 1,
      }));
      if (count === 1) expect(JSON.parse(stdout)).toEqual(receipts[0]);
      else
        expect(JSON.parse(stdout)).toEqual({
          results: receipts.map((receipt, i) => ({
            ...receipt,
            scanDir: scans[i]!.scanDir,
          })),
          failed: [],
          notAttempted: ids.slice(interruptAt),
        });
      expect(stderr).toBe(
        expectedCode === 0
          ? ""
          : "codex-security: Publication terminated by SIGTERM.\n",
      );
    },
  );

  test("deduplicates mixed positional and flag paths after home expansion and resolving links", async () => {
    const root = await realpath(await temporaryDirectory());
    const parent = join(root, "scans");
    const first = join(parent, "scan one");
    await mkdir(first, { recursive: true });
    await symlink(
      parent,
      join(root, "linked"),
      process.platform === "win32" ? "junction" : "dir",
    );
    const second = join(homedir(), "synthetic-cloud-scan");
    const deps = dependencies({
      currentDirectory: root,
      environment: { CODEX_SECURITY_LINEAR_API_KEY: " " },
      onWorkbench: unexpectedScanHistory,
    });
    deps.createSecurity = mustNotInitializeCodex;
    deps.publishScan = rejecting("unexpected Linear publication");
    let publishing = false;
    const directories: string[] = [];
    deps.publishScanToCloud = async (directory, options) => {
      expect(publishing).toBe(false);
      publishing = true;
      expect(options?.dryRun).toBe(true);
      directories.push(directory);
      await Promise.resolve();
      publishing = false;
      return { ...receipt, dryRun: true };
    };
    const { stdout, stderr } = await expectCliExit(
      0,
      [
        "publish",
        "scan",
        "linked/scan one",
        "--scan-dir",
        first,
        "--scan-dir=~/synthetic-cloud-scan",
        "--scan-dir",
        second,
        "--to=cloud",
        "--json",
        "--dry-run",
      ],
      deps,
    );
    expect(directories).toEqual([first, second]);
    expect(JSON.parse(stdout)).toEqual({
      results: directories.map((scanDir) => ({
        scanDir,
        ...receipt,
        dryRun: true,
      })),
      failed: [],
      notAttempted: [],
    });
    expect(stderr).toBe("");
  });

  test.each(["writable", "sync", "async"] as const)(
    "reports a failed scan and continues the batch (stderr %s)",
    async (kind) => {
      const failure = `Cloud failed: ${SYNTHETIC_CREDENTIALS}\u001b[2J\ncontinued`;
      const deps = dependencies();
      const dirs = ["one", "two", "three"].map((name) =>
        resolve(deps.currentDirectory(), name),
      );
      const send = mock(async (directory: string) => {
        if (directory === dirs[1]) throw new Error(failure);
        await setImmediate();
        return {
          ...receipt,
          scanId: directory === dirs[0] ? "scan-1" : "scan-3",
        };
      });
      deps.publishScanToCloud = send;
      const stdout = capture();
      const stderr = kind === "writable" ? capture() : failingOutput(kind);
      const args = cloud(
        "--json",
        ...dirs.flatMap((dir) => ["--scan-dir", dir]),
      );
      expect(await main(args, stdout.stream, stderr.stream, deps)).toBe(2);
      expect(send.mock.calls.map(([dir]) => dir)).toEqual(dirs);
      expect(JSON.parse(stdout.text())).toEqual({
        results: [
          { scanDir: dirs[0], ...receipt },
          { scanDir: dirs[2], ...receipt, scanId: "scan-3" },
        ],
        failed: [{ scanDir: dirs[1], error: failure }],
        notAttempted: [],
      });
      if ("check" in stderr) await stderr.check();
      else
        expect(stderr.text()).toBe(
          `codex-security: ${dirs[1]}: Cloud failed: ${SYNTHETIC_CREDENTIALS} [2J continued\n`,
        );
    },
  );

  test("reports a failed Cloud batch even when only successes are selected", async () => {
    const deps = dependencies();
    deps.publishScanToCloud = mock(async () => receipt).mockRejectedValueOnce(
      new Error("denied"),
    );
    const dirs = ["--scan-dir", "one", "--scan-dir", "two"];
    const { stdout } = await expectCliExit(
      2,
      cloud(...dirs, "--json", "--full-output", "--filter-output=results"),
      deps,
    );
    const envelope = JSON.parse(stdout);
    expect(envelope).toMatchObject({
      ok: false,
      error: { code: "PUBLICATION_FAILED" },
    });
    const scanDir = resolve(deps.currentDirectory(), "two");
    expect(envelope.data).toEqual({ results: [{ scanDir, ...receipt }] });
  });

  test.each(["lost receipt", "reordered manifest"])(
    "does not resend a copied report in the same batch (%s)",
    async (outcome) => {
      const { scans, deps, run, root } = await signedIn(2);
      const [first, other] = scans;
      const copy = join(root, "copy");
      await cp(first!.scanDir, copy, { recursive: true });
      if (outcome === "reordered manifest") {
        const path = join(copy, "scan-manifest.json");
        const manifest = JSON.parse(await readFile(path, "utf8"));
        manifest.scan = Object.fromEntries(
          Object.entries(manifest.scan).reverse(),
        );
        await writeFile(path, JSON.stringify(manifest));
      }
      const attempts: string[] = [];
      deps.cloudFetch = async (_, request) => {
        attempts.push(JSON.parse(String(request.body)).scan.id);
        if (attempts.length === 1 && outcome === "lost receipt")
          throw new Error("connection lost");
        return accepted("accepted-finding");
      };
      const { stdout } = await run(
        2,
        ...[first!.scanDir, copy, other!.scanDir].flatMap((dir) => [
          "--scan-dir",
          dir,
        ]),
      );
      expect(attempts).toEqual([first!.scanId, other!.scanId]);
      const { results, failed, notAttempted } = JSON.parse(stdout);
      expect(results).toMatchObject(
        outcome === "lost receipt"
          ? [{ scanDir: other!.scanDir }]
          : [{ scanDir: first!.scanDir }, { scanDir: other!.scanDir }],
      );
      expect(failed).toHaveLength(outcome === "lost receipt" ? 2 : 1);
      expect(failed.at(-1)).toMatchObject({
        scanDir: copy,
        error: expect.stringContaining(first!.scanId),
      });
      expect(notAttempted).toEqual([]);
    },
  );

  test.each(["preflight", "lost receipt", "denied"] as const)(
    "accounts for the first and remaining uploads after canceling the second during %s",
    async (stage) => {
      const { scans, deps, run, interrupt } = await signedIn(3);
      const beforeSend = stage === "preflight";
      const [first, second, third] = scans;
      const attempts: string[] = [];
      deps.cloudFetch = async (_, request) => {
        attempts.push(JSON.parse(String(request.body)).scan.id);
        if (attempts.length === 1) return accepted("accepted-finding");
        if (stage === "denied") {
          interrupt("SIGTERM");
          return new Response(null, { status: 403 });
        }
        return new Response(
          new ReadableStream({
            pull(body) {
              interrupt("SIGTERM");
              body.error(request.signal!.reason);
            },
          }),
          { status: 201 },
        );
      };
      if (beforeSend)
        deps.publishScanToCloud = (directory, options) => {
          const result = publishScanToCloud(directory, options);
          if (directory === second!.scanDir) interrupt("SIGINT");
          return result;
        };
      const selectors = beforeSend
        ? scans.flatMap(({ scanDir }) => ["--scan-dir", scanDir])
        : scans.flatMap(({ scanId }) => ["--scan", scanId]);
      const { stdout, stderr } = await run(
        beforeSend ? 130 : 143,
        ...selectors,
      );
      expect(attempts).toEqual(
        beforeSend ? [first!.scanId] : [first!.scanId, second!.scanId],
      );
      const errors = {
        preflight: "SIGINT",
        "lost receipt": expect.stringMatching(/accepted.*check.*retry/i),
        denied: expect.stringMatching(/403.*not authorized/i),
      };
      expect(JSON.parse(stdout)).toEqual({
        results: [
          {
            scanDir: first!.scanDir,
            scanId: first!.scanId,
            findingCount: 1,
            findingIds: ["accepted-finding"],
          },
        ],
        failed: [
          {
            scanDir: second!.scanDir,
            ...(beforeSend ? {} : { scanId: second!.scanId }),
            error: errors[stage],
          },
        ],
        notAttempted: [beforeSend ? third!.scanDir : third!.scanId],
      });
      if (beforeSend)
        expect(stderr).toBe(
          "codex-security: Publication canceled by Ctrl-C.\n",
        );
      else expect(stderr).toEqual(errors[stage]);
    },
  );

  test("warns about acceptance only when a canceled single upload reached the network", async () => {
    const { scans, deps, run, interrupt } = await signedIn(1);
    const send = mock(async (_url: string, request: RequestInit) => {
      interrupt("SIGTERM");
      request.signal!.throwIfAborted();
      throw new Error("Request still active");
    });
    deps.cloudFetch = send;
    const { stdout, stderr } = await run(143, scans[0]!.scanDir);
    expect(send).toHaveBeenCalledTimes(1);
    expect(stdout).toBe("");
    expect(stderr).toMatch(/terminated.*accepted.*check.*retry/i);
  });

  test.each([
    ["request", "SIGINT", 130],
    ["receipt", "SIGTERM", 143],
  ] as const)(
    "identifies the submitted CSV after cancellation during the %s",
    async (stage, signal, expectedCode) => {
      const { root, deps, run, interrupt } = await signedIn(0);
      const csv = join(root, "findings.csv");
      await writeFile(csv, `${csvHeader}\n${csvRow}`);
      const send = mock(async (_url: string, request: RequestInit) => {
        const cancel = async (): Promise<never> => {
          await writeFile(csv, "changed after submission");
          interrupt(signal);
          request.signal!.throwIfAborted();
          throw new Error("Request still active");
        };
        if (stage === "request") return cancel();
        const response = accepted("accepted");
        response.json = cancel;
        return response;
      });
      deps.cloudFetch = send;
      const { stdout, stderr } = await run(expectedCode, "--csv", csv);
      expect(send).toHaveBeenCalledTimes(1);
      const { scan } = JSON.parse(send.mock.calls[0]![1].body as string);
      expect(stdout).toBe("");
      expect(stderr).toMatch(/accepted.*check.*retry/i);
      expect(stderr).toContain(`CSV scan ${scan.id}.`);
      expect(stderr).toContain(
        `unchanged CSV and Codex Security ${scan.producer.version}.`,
      );
    },
  );

  test.each(["CSV read", "scan preview"])(
    "cancels a %s before an upload",
    async (stage) => {
      const { root, scans, deps, run, interrupt } = await signedIn(
        stage === "CSV read" ? 0 : 1,
      );
      const csv = join(root, "findings.csv");
      await writeFile(csv, `${csvHeader}\n${csvRow}`);
      const send = mock(async () => accepted("accepted"));
      deps.cloudFetch = send;
      deps.publishFindingsCsvToCloud = (path, options) => {
        const result = publishFindingsCsvToCloud(path, options);
        interrupt("SIGINT");
        return result;
      };
      deps.publishScanToCloud = (directory, options) => {
        const result = publishScanToCloud(directory, options);
        interrupt("SIGINT");
        return result;
      };
      const args =
        stage === "CSV read"
          ? ["--csv", csv]
          : [scans[0]!.scanDir, "--dry-run"];
      expect(await run(130, ...args)).toEqual({
        stdout: "",
        stderr: "codex-security: Publication canceled by Ctrl-C.\n",
      });
      expect(send).not.toHaveBeenCalled();
    },
  );

  test("requests an explicit scan outside a terminal without suggesting Linear options", async () => {
    const deps = dependencies();
    deps.publishPrompt = {
      isInteractive: () => false,
      select: rejecting("unexpected picker"),
    };
    deps.publishScanToCloud = rejecting("unexpected publication");
    const { stderr } = await expectCliExit(2, cloud(), deps);
    expect(stderr).toContain("--scan SCAN_ID --to cloud");
    expect(stderr).not.toContain("--linear-team");
  });

  test("keeps the internal Cloud destination out of help and discovery", async () => {
    for (const flag of ["--help", "--schema", "--llms", "--llms-full"]) {
      const deps = dependencies();
      deps.publishScanToCloud = rejecting("unexpected publication");
      const { stdout } = await expectCliExit(
        0,
        ["publish", "scan", flag],
        deps,
      );
      expect(stdout.toLowerCase()).not.toContain("cloud");
      if (flag === "--help") {
        expect(stdout).not.toContain("--csv");
        expect(stdout).not.toContain("Findings CSV");
      }
    }
  });

  test("reports original publication failures without claiming success", async () => {
    const deps = dependencies();
    deps.publishScanToCloud = rejecting(
      `Cloud failed: ${SYNTHETIC_CREDENTIALS}\u001b[2J\ncontinued`,
    );
    const { stdout, stderr } = await expectCliExit(
      2,
      cloud("completed-scan"),
      deps,
    );
    expect(stdout).toBe("");
    expect(stderr).toBe(
      `codex-security: Cloud failed: ${SYNTHETIC_CREDENTIALS} [2J continued\n`,
    );
  });
});

const unexpectedSingleSelect = rejecting("unexpected single-select prompt");

const unexpectedScanHistory = throwing("must not inspect scan history");
