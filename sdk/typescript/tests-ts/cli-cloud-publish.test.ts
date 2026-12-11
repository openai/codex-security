import { hash } from "node:crypto";
import {
  nativeCloudServer,
  nativeCloudDestination,
} from "./support/cloud-import.js";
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
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { rejecting, throwing } from "./support/errors.js";

import { createCliTest, captureCli, failingOutput } from "./support/cli-run.js";

const receipt = {
  scanId: "scan-1",
  findingIds: ["finding-1"],
  findingCount: 1,
};

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "cloud-saved-scans-",
  false,
);
afterEach(cleanup);

function cloud(...args: string[]) {
  return ["publish", "scan", "--to", "cloud", ...args];
}

async function savedScansFixture(signals = new FakeSignals()) {
  const root = await realpath(await temporaryDirectory());
  const scans = await Promise.all(
    [1, 2, 3].map(async (index) => {
      const scanId = `${String(index).repeat(8)}-1111-4111-8111-111111111111`;
      const scanDir = await copyCompletedScan(join(root, `batch ${index}`));
      await writePublicationFindings(scanDir, scanId, 1);
      const path = join(scanDir, "scan-manifest.json");
      const manifest = JSON.parse(await readFile(path, "utf8"));
      const repositoryProvenance = {
        remote: "https://github.com/example/repo",
        repositoryPath: ".",
      };
      const targetRevision = "a".repeat(40);
      Object.assign(manifest.scan.target, repositoryProvenance, {
        revision: targetRevision,
      });
      const raw = JSON.stringify(manifest);
      await writeFile(path, raw);
      return {
        repositoryProvenance,
        targetRevision,
        sealManifestDigest: "sha256:" + hash("sha256", raw),
        scanId,
        scanDir,
        targetSummary: `example/repo-${index}`,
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

async function signedIn() {
  const { scans, deps, root, signals, workbenchCalls } =
    await savedScansFixture();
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
  const cli = createCliTest(main);
  const run = async (...selectors: string[]) => {
    const environment = selectors.includes("--csv")
      ? []
      : ["--cloud-environment", "env-1"];
    const code = await cli.runCli(
      cloud(...selectors, ...environment, "--json"),
      deps,
    );
    expect(forceExit).not.toHaveBeenCalled();
    expect(
      [...signals.listeners.values()].every(
        (listeners) => listeners.size === 0,
      ),
    ).toBe(true);
    return { code, stdout: cli.stdout.text(), stderr: cli.stderr.text() };
  };
  return { scans, deps, interrupt, run, root, workbenchCalls };
}

// Return a fresh, immutable receipt for each create in a batch.
function nativeUploads(
  onCreate: (
    id: string,
    response: Response,
    request: RequestInit,
  ) => Response | Promise<Response>,
) {
  return async (url: string, request: RequestInit) => {
    const server = nativeCloudServer({ accepted: true });
    const response = await server.fetch(url, request);
    return request.method === "GET"
      ? response
      : onCreate(server.create!.source_scan_id, response, request);
  };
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
    await writeFile(invalid, Buffer.from([0xff]));
    const deps = dependencies({
      onConfig: throwing("unexpected model setup"),
      onWorkbench: throwing("unexpected scan lookup"),
    });
    const fetchMock = mock(rejecting("unexpected request"));
    deps.cloudFetch = fetchMock;
    for (const path of [invalid, join(root, "missing.csv")]) {
      let nativeError: Error | undefined;
      try {
        new TextDecoder("utf-8", { fatal: true }).decode(await readFile(path));
      } catch (error) {
        nativeError = error as Error;
      }
      expect(nativeError).toBeInstanceOf(Error);
      const { stdout, stderr, runCli } = createCliTest(main);
      expect(await runCli(cloud("--csv", path, "--dry-run"), deps)).toBe(2);
      expect(stdout.text()).toBe("");
      expect(stderr.text()).toContain(
        `Could not read findings CSV. ${nativeError!.message}`,
      );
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
    const { stdout, stderr, runCli } = createCliTest(main);
    expect(
      await runCli(cloud("--csv", "findings.csv", "--dry-run", "--json"), deps),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toMatchObject({
      scanId: expect.stringMatching(/^scan_csv_/),
      findingCount: 1,
      dryRun: true,
      findings: [
        { title: "Unsafe archive extraction, including nested entries" },
      ],
    });
    expect(send).not.toHaveBeenCalled();
    expect(stderr.text()).toBe("");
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
    ["--cloud-environment env-1 --to linear", "--cloud-environment"],
    ["--to cloud --csv file --cloud-environment env-1", "--cloud-environment"],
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
      const { runCli, stdout, stderr } = createCliTest(main);
      expect(await runCli(["publish", "scan", ...args.split(" ")], deps)).toBe(
        2,
      );
      expect(stderr.text()).toContain(message);
      expect(stdout.text()).toBe("");
      expect(unexpected).not.toHaveBeenCalled();
    },
  );

  test("identifies the saved scan for a manual retry after latest changes", async () => {
    const { scans, deps, run } = await signedIn();
    const original = scans[0]!;
    const requests: string[] = [];
    deps.cloudFetch = nativeUploads((_, response, request) => {
      requests.push(String(request.body));
      return requests.length === 1
        ? new Response(null, { status: 502 })
        : response;
    });

    const failed = await run("--scan", "latest");
    expect(failed.code).toBe(2);
    expect(failed.stdout).toBe("");
    expect(failed.stderr).toContain(original.scanId);
    expect(failed.stderr).toMatch(/502.*resume/i);
    expect(requests).toHaveLength(1);

    scans.reverse();
    const retry = createCliTest(main);
    expect(
      await retry.runCli(
        cloud(
          "--scan",
          original.scanId,
          "--cloud-environment",
          "env-1",
          "--json",
        ),
        deps,
      ),
    ).toBe(0);
    expect(requests).toHaveLength(2);
    expect(requests[1]).toBe(requests[0]);
    expect(JSON.parse(retry.stdout.text())).toMatchObject({
      scanId: original.scanId,
      findingCount: 1,
      findingIds: [],
      publication: { upload_status: "accepted" },
    });
  });

  test("resolves IDs, prefixes, and latest before publishing and deduplicates aliases", async () => {
    const { scans, deps, workbenchCalls } = await savedScansFixture();
    const [first, second, third] = scans;
    const args = cloud(
      "--scan",
      first!.scanId,
      `--scan=${second!.scanId.slice(0, 8)}`,
      "--scan",
      "latest",
      "--dry-run",
      "--json",
    );
    const { stdout, stderr, runCli } = createCliTest(main);
    expect(await runCli(args, deps), stderr.text()).toBe(0);
    expect(workbenchCalls).toContainEqual([
      "list-scans",
      "--repository",
      resolve(deps.currentDirectory()),
      "--status",
      "complete",
      "--limit",
      "1",
    ]);
    const receipts = scans
      .slice(0, 2)
      .map(({ scanId, scanDir }) =>
        expect.objectContaining({ scanId, scanDir, dryRun: true }),
      );
    expect(JSON.parse(stdout.text()).results).toEqual(receipts);
    expect(stderr.text()).toBe("");

    second!.scanDir = third!.scanDir;
    const changed = captureCli(main, "stdout");
    expect(await changed.run(args, deps)).toBe(2);
    expect(JSON.parse(changed.text())).toEqual({
      results: [receipts[0]],
      failed: [
        {
          scanDir: third!.scanDir,
          scanId: second!.scanId,
          error: expect.stringContaining("sealed scan manifest changed"),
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
      const { scans, deps } = await savedScansFixture();
      const [first, second] = scans;
      let requestedId = second!.scanId;
      if (failure === "missing") requestedId = "99999999";
      if (failure === "incomplete") second!.progress.status = "running";
      if (failure === "unavailable")
        await rm(second!.scanDir, { recursive: true });
      const publishScanToCloud = mock(rejecting("unexpected publication"));
      deps.publishScanToCloud = publishScanToCloud;
      const stderr = captureCli(main, "stderr");
      expect(
        await stderr.run(
          cloud("--scan", first!.scanId, "--scan", requestedId),
          deps,
        ),
      ).toBe(2);
      expect(publishScanToCloud).toHaveBeenCalledTimes(0);
      expect(stderr.text()).toContain(message);
      if (failure !== "missing")
        expect(stderr.text()).toContain(second!.scanId);
    },
  );

  test.each(["stale", "current"])(
    "checks both saved IDs when scans share a directory (%s first)",
    async (first) => {
      const { scans, deps, run } = await signedIn();
      const current = scans[0]!;
      const stale = scans[1]!;
      stale.scanDir = current.scanDir;
      const uploaded: string[] = [];
      deps.cloudFetch = nativeUploads((id, response) => {
        uploaded.push(id);
        return response;
      });
      const order = first === "stale" ? [stale, current] : [current, stale];
      const { code, stdout } = await run(
        ...order.flatMap(({ scanId }) => ["--scan", scanId]),
      );
      expect(code).toBe(2);
      expect(uploaded).toEqual([current.scanId]);
      expect(JSON.parse(stdout)).toMatchObject({
        results: [{ scanId: current.scanId }],
        failed: [
          {
            scanId: stale.scanId,
            error: expect.stringContaining("sealed scan manifest changed"),
          },
        ],
        notAttempted: [],
      });
    },
  );

  test("uploads checked scans in order from a single checkbox prompt", async () => {
    const { scans, deps, workbenchCalls, run } = await signedIn();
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
        for (const [i, choice] of choices.entries())
          expect(choice.label).not.toContain(scans[i]!.scanDir);
        return choices.slice(1).map(({ value }) => value);
      },
    };
    const uploaded: string[] = [];
    deps.cloudFetch = nativeUploads((id, response) => {
      uploaded.push(id);
      return response;
    });
    const { code, stderr } = await run();
    expect(code, stderr).toBe(0);
    expect(selections).toBe(1);
    expect(workbenchCalls).toContainEqual([
      "list-scans",
      "--status",
      "complete",
    ]);
    expect(uploaded).toEqual(ids.slice(1));
  });

  test("cancels in the picker without uploading already selected scans", async () => {
    const signals = new FakeSignals();
    const { deps } = await savedScansFixture(signals);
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
    const { stderr, runCli } = createCliTest(main);
    deps.listCloudDestinations = async () => [nativeCloudDestination];
    expect(await runCli(cloud("--cloud-environment", "env-1"), deps)).toBe(130);
    expect(publishScanToCloud).toHaveBeenCalledTimes(0);
    expect(stderr.text()).toContain("Publication canceled");
    expect(stderr.text()).not.toMatch(/accepted|retry/i);
    expect(
      [...signals.listeners.values()].every(
        (listeners) => listeners.size === 0,
      ),
    ).toBe(true);
  });

  test.each([
    [1, 1, 0],
    [3, 2, 143],
    [3, 3, 0],
  ] as const)(
    "keeps accepted receipts for %i scans when interrupted reading receipt %i",
    async (count, interruptAt, expectedCode) => {
      const { scans, deps, run, interrupt } = await signedIn();
      const ids = scans.slice(0, count).map((scan) => scan.scanId);
      const attempts: string[] = [];
      deps.cloudFetch = nativeUploads((id, response) => {
        attempts.push(id);
        if (attempts.length === interruptAt) {
          const read = response.json.bind(response);
          response.json = async () => {
            const confirmed = await read();
            interrupt(count === 1 ? "SIGINT" : "SIGTERM");
            return confirmed;
          };
        }
        return response;
      });
      const { code, stdout, stderr } = await run(
        ...ids.flatMap((id) => ["--scan", id]),
      );
      expect(code, stderr).toBe(expectedCode);
      expect(attempts).toEqual(ids.slice(0, interruptAt));
      const receipts = attempts.map((scanId) => ({
        scanId,
        findingIds: [],
        publication: expect.objectContaining({
          upload_status: "accepted",
          source_scan_id: scanId,
        }),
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
    const { stdout, stderr, runCli } = createCliTest(main);
    expect(
      await runCli(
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
      ),
    ).toBe(0);
    expect(directories).toEqual([first, second]);
    expect(JSON.parse(stdout.text())).toEqual({
      results: directories.map((scanDir) => ({
        scanDir,
        ...receipt,
        dryRun: true,
      })),
      failed: [],
      notAttempted: [],
    });
    expect(stderr.text()).toBe("");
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

  test.each(["accepted", "lost receipt", "reordered manifest"])(
    "does not resend a copied report in the same batch (%s)",
    async (outcome) => {
      const { scans, deps, run, root } = await signedIn();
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
      deps.cloudFetch = nativeUploads((id, response) => {
        attempts.push(id);
        if (attempts.length === 1 && outcome === "lost receipt")
          throw new Error("connection lost");
        return response;
      });
      const { code, stdout } = await run(
        ...[first!.scanDir, copy, other!.scanDir].flatMap((dir) => [
          "--scan-dir",
          dir,
        ]),
      );
      expect(attempts).toEqual([first!.scanId, other!.scanId]);
      expect(code).toBe(2);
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
      const { scans, deps, run, interrupt } = await signedIn();
      const beforeSend = stage === "preflight";
      const [first, second, third] = scans;
      const attempts: string[] = [];
      deps.cloudFetch = nativeUploads((id, response, request) => {
        attempts.push(id);
        if (attempts.length === 1) return response;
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
      });
      if (beforeSend)
        deps.publishScanToCloud = (directory, options) => {
          const result = publishScanToCloud(directory, options);
          if (directory === second!.scanDir) interrupt("SIGINT");
          return result;
        };
      const selectors = beforeSend
        ? scans.flatMap(({ scanDir }) => ["--scan-dir", scanDir])
        : scans.flatMap(({ scanId }) => ["--scan", scanId]);
      const { code, stdout, stderr } = await run(...selectors);
      expect(code, stderr).toBe(beforeSend ? 130 : 143);
      expect(attempts).toEqual(
        beforeSend ? [first!.scanId] : [first!.scanId, second!.scanId],
      );
      const errors = {
        preflight: "SIGINT",
        "lost receipt": expect.stringMatching(/not confirmed.*resume/i),
        denied: expect.stringMatching(/403.*not authorized/i),
      };
      expect(JSON.parse(stdout)).toEqual({
        results: [
          {
            scanDir: first!.scanDir,
            scanId: first!.scanId,
            findingCount: 1,
            findingIds: [],
            publication: expect.objectContaining({ upload_status: "accepted" }),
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

  test.each(["GET", "POST"])(
    "cancellation during %s reports only a possible upload",
    async (method) => {
      const { scans, deps, run, interrupt } = await signedIn();
      const server = nativeCloudServer();
      deps.cloudFetch = async (url, request) => {
        if (request.method === method) {
          interrupt("SIGTERM");
          request.signal!.throwIfAborted();
        }
        return server.fetch(url, request);
      };
      const { code, stdout, stderr } = await run("--scan", scans[0]!.scanId);
      expect(code).toBe(143);
      expect(stdout).toBe("");
      expect(stderr).toContain("terminated");
      if (method === "GET") {
        expect(stderr).not.toMatch(/resume|accepted|Selected scan/i);
      } else {
        expect(stderr).toContain(scans[0]!.scanId);
        expect(stderr).toMatch(/not confirmed.*resume/i);
      }
    },
  );

  test("selects an authorized repository before listing scans and checks the selection again", async () => {
    const { deps, workbenchCalls, scans } = await signedIn();
    const other = {
      ...nativeCloudDestination,
      repository_id: "other",
      repository_remote: "https://github.com/example/other",
      repository_full_name: "example/other",
    };
    const server = nativeCloudServer({
      destinations: [other, nativeCloudDestination],
      accepted: true,
    });
    deps.cloudFetch = server.fetch;
    deps.publishPrompt = {
      isInteractive: () => true,
      select: async (_question, choices) => {
        expect(workbenchCalls).toEqual([]);
        expect(choices[1]!.label).toContain("example/repo");
        return choices[1]!.value;
      },
      checkbox: async (_question, choices) => [choices[0]!.value],
    };
    const { runCli, stderr } = createCliTest(main);
    expect(await runCli(cloud("--json"), deps), stderr.text()).toBe(0);
    expect(server.create?.repository_id).toBe("repo-1");
    expect(server.create?.source_scan_id).toBe(scans[0]!.scanId);
  });

  test("a changed destination after scan selection stops before creation", async () => {
    const { deps, run } = await signedIn();
    deps.listCloudDestinations = async () => [nativeCloudDestination];
    const server = nativeCloudServer({
      destinations: [
        { ...nativeCloudDestination, connector_id: "replacement" },
      ],
    });
    deps.cloudFetch = server.fetch;
    deps.publishPrompt = {
      isInteractive: () => true,
      select: unexpectedSingleSelect,
      checkbox: async (_question, choices) => [choices[0]!.value],
    };
    const { code, stderr } = await run();
    expect(code).toBe(2);
    expect(stderr).toContain("not an authorized destination");
    expect(server.calls.map((call) => call.method)).toEqual(["GET"]);
  });

  test("previews checked scans offline without asking for Cloud credentials", async () => {
    const { deps, scans } = await savedScansFixture();
    const send = mock(rejecting("unexpected Cloud request"));
    deps.cloudFetch = send;
    deps.publishPrompt = {
      isInteractive: () => true,
      select: unexpectedSingleSelect,
      checkbox: async (_question, choices) => [choices[0]!.value],
    };
    const { runCli, stdout, stderr } = createCliTest(main);
    expect(
      await runCli(cloud("--dry-run", "--json"), deps),
      stderr.text(),
    ).toBe(0);
    expect(JSON.parse(stdout.text())).toMatchObject({
      scanId: scans[0]!.scanId,
      dryRun: true,
    });
    expect(send).not.toHaveBeenCalled();
  });

  test("external scan evidence cannot select one of multiple authorized repositories", async () => {
    const { scans, deps, run } = await signedIn();
    const server = nativeCloudServer({
      destinations: [
        nativeCloudDestination,
        {
          ...nativeCloudDestination,
          repository_id: "other",
          repository_remote: "https://github.com/example/other",
        },
      ],
    });
    deps.cloudFetch = server.fetch;
    deps.publishPrompt = {
      isInteractive: () => false,
      select: unexpectedSingleSelect,
    };
    const { code, stderr } = await run(scans[0]!.scanDir);
    expect(code).toBe(2);
    expect(stderr).toContain("independently selected");
    expect(server.calls.map((call) => call.method)).toEqual(["GET"]);
  });

  test.each([
    ["request", "SIGINT", 130],
    ["receipt", "SIGTERM", 143],
  ] as const)(
    "identifies the submitted CSV after cancellation during the %s",
    async (stage, signal, expectedCode) => {
      const { root, deps, run, interrupt } = await signedIn();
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
      const { code, stdout, stderr } = await run("--csv", csv);
      expect(code).toBe(expectedCode);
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
      const { root, scans, deps, run, interrupt } = await signedIn();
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
      expect(await run(...args)).toEqual({
        code: 130,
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
    const stderr = captureCli(main, "stderr");
    expect(await stderr.run(cloud(), deps)).toBe(2);
    expect(stderr.text()).toContain("--scan SCAN_ID --to cloud");
    expect(stderr.text()).not.toContain("--linear-team");
  });

  test("documents Cloud environment selection and keeps legacy CSV internal", async () => {
    for (const flag of ["--help", "--schema", "--llms", "--llms-full"]) {
      const stdout = captureCli(main, "stdout");
      const deps = dependencies();
      deps.publishScanToCloud = rejecting("unexpected publication");
      expect(await stdout.run(["publish", "scan", flag], deps)).toBe(0);
      expect(stdout.text().toLowerCase()).toContain("cloud");
      if (flag === "--help") {
        expect(stdout.text()).toContain("--cloud-environment");
        expect(stdout.text()).not.toContain("--csv");
        expect(stdout.text()).not.toContain("Findings CSV");
      }
    }
  });

  test("reports original publication failures without claiming success", async () => {
    const deps = dependencies();
    deps.publishScanToCloud = rejecting(
      `Cloud failed: ${SYNTHETIC_CREDENTIALS}\u001b[2J\ncontinued`,
    );
    const { stdout, stderr, runCli } = createCliTest(main);

    expect(await runCli(cloud("completed-scan"), deps)).toBe(2);
    expect(stdout.text()).toBe("");
    expect(stderr.text()).toBe(
      `codex-security: Cloud failed: ${SYNTHETIC_CREDENTIALS} [2J continued\n`,
    );
  });
});

const unexpectedSingleSelect = rejecting("unexpected single-select prompt");

const unexpectedScanHistory = throwing("must not inspect scan history");
