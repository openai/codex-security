import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Writable } from "node:stream";
import { stripVTControlCharacters } from "node:util";
import { describe, expect, test } from "bun:test";
import { parse as parseYaml } from "yaml";
import { estimateTokenCount, sliceByTokens } from "tokenx";
import { main } from "../src/cli.js";
import { ScanResult } from "../src/result.js";
import type { JsonObject } from "../src/config.js";
import {
  capture,
  dependencies,
  fakeResult,
  mustNotInitializeCodex,
} from "./cli-fixtures.js";
import { LEGACY_FINDINGS_PATH, PLUGIN_ROOT } from "./plugin-root.js";
import { createCliTest, failingOutput } from "./support/cli-run.js";
import { throwing } from "./support/errors.js";
import { writeJsonLines } from "./support/json.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const completedId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const latestId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const startedAt = "2026-01-02T12:00:00Z";
const completed = {
  mode: "deep",
  targetPath: "repository",
  scanId: completedId,
  updatedAt: "2026-01-01T12:00:00Z",
  progress: { status: "complete" },
  findings: [],
};

async function history(root: string, status = "failed") {
  const home = join(root, "home");
  await mkdir(join(home, "sessions"), { recursive: true });
  const scanDir = join(root, "scan");
  for (const [id, timestamp, message] of [
    ["latest-thread", "2026-01-02T11:58:00Z", "Saved scan activity"],
    ["worker", "2026-01-02T11:59:00Z", "Bearer SYNTHETIC_TOKEN"],
    ["other", "2026-01-02T12:01:00Z", "PRIVATE LATER SESSION"],
  ]) {
    await writeJsonLines(join(home, "sessions", `rollout-${id}.jsonl`), [
      {
        type: "session_meta",
        payload: { id, timestamp, cwd: join(scanDir, "artifacts") },
      },
      { type: "event_msg", payload: { type: "agent_message", message } },
    ]);
  }
  const latest = {
    ...completed,
    scanId: latestId,
    continuationThreadId: "latest-thread",
    executionThreadIds: ["latest-thread"],
    threadIds: ["latest-thread"],
    scanDir,
    updatedAt: startedAt,
    progress: { status, updatedAt: startedAt },
  };
  const deps = dependencies({
    environment: { CODEX_HOME: home, CODEX_SECURITY_STATE_DIR: root },
    onWorkbench: (args): JsonObject => {
      if (args[0] === "list-scans") {
        expect(args[args.indexOf("--limit") + 1]).toBe("1");
        expect(args[args.indexOf("--repository") + 1]).toBe(
          "/current/repository",
        );
        if (!args.includes("--prefer-worktree"))
          return { scans: [{ scanId: "newer-sibling-scan" }] };
        if (args.includes("complete")) {
          expect(args).not.toContain("--sort");
          return { scans: [completed] };
        }
        expect(args[args.indexOf("--sort") + 1]).toBe("started_desc");
        return { scans: [latest] };
      }
      if (args[0] === "get-scan") {
        const scan = [completed, latest].find(({ scanId }) =>
          scanId.startsWith(args[2]!),
        );
        if (scan) return { scan };
      }
      throw Error(`Unknown scan request ${args}`);
    },
  });
  deps.createSecurity = mustNotInitializeCodex;
  return deps;
}

describe("scan navigation", () => {
  test.each(["sync", "async"] as const)(
    "returns the saved result or history error after a %s stderr failure",
    async (kind) => {
      const show = async (
        onWorkbench: () => JsonObject,
        ...flags: string[]
      ) => {
        const stderr = failingOutput(kind);
        const stdout = capture();
        const status = await main(
          ["scans", "show", completedId, ...flags],
          stdout.stream,
          stderr.stream,
          dependencies({ onWorkbench }),
        );
        await stderr.check();
        return { status, text: stdout.text() };
      };
      const saved = await show(() => ({ scan: completed }));
      expect(saved.status).toBe(0);
      expect(saved.text).toContain(completedId);
      const message = "Saved scan no longer exists.";
      const failed = await show(throwing(message), "--json", "--full-output");
      expect(failed.status).toBe(2);
      expect(JSON.parse(failed.text)).toMatchObject({
        ok: false,
        error: { message },
      });
    },
  );

  test.each(["EPIPE", "ENOSPC"])(
    "still returns saved activity when the navigation stream emits %s",
    async (code) => {
      await using temp = await scopedTemporaryDirectory("logs-navigation-");
      const deps = await history(temp.path);
      const error = Object.assign(Error("diagnostic failed"), { code });
      const stderr = new Writable({
        autoDestroy: false,
        write(_chunk, _encoding, callback) {
          setImmediate(() => callback(error));
        },
      });
      const stdout = capture();
      expect(
        await main(["scans", "logs", latestId], stdout.stream, stderr, deps),
      ).toBe(0);
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(stdout.text()).toContain("Saved scan activity");
      expect(stderr.errored).toBe(error);
      expect(stderr.listenerCount("error")).toBe(0);
    },
  );

  test.each([
    ["failed", false],
    ["running", true],
  ] as const)(
    "navigates the latest completed result and latest %s logs",
    async (status, tty) => {
      await using temp = await scopedTemporaryDirectory("scan-navigation-");
      const deps = await history(temp.path, status);
      const selector = tty ? ["latest"] : [];
      const show = createCliTest(main, { stdout: tty });
      expect(await show.runCli(["scans", "show", ...selector], deps)).toBe(0);
      expect(show.stderr.text()).toContain(`Scan ${completedId} · complete`);
      expect(show.stderr.text()).toContain("Selected latest completed scan");
      expect(show.stderr.text()).toContain(`updated ${completed.updatedAt}`);
      expect(show.stderr.text()).not.toContain("scans logs");
      const logs = createCliTest(main, { stdout: tty });
      expect(await logs.runCli(["scans", "logs", ...selector], deps)).toBe(0);
      expect(logs.stderr.text()).toContain(`Scan ${latestId} · ${status}`);
      expect(logs.stderr.text()).toContain("including failed and active runs");
      expect(logs.stderr.text()).toContain(`scans show ${latestId}`);
      const json = createCliTest(main);
      expect(await json.runCli(["scans", "logs", "--json"], deps)).toBe(0);
      const text = json.stdout.text();
      const { threadId, sessions } = JSON.parse(text);
      expect(threadId).toBe("latest-thread");
      const ids = sessions.map((s: { threadId: string }) => s.threadId);
      expect(ids.sort()).toEqual(
        status === "running"
          ? ["latest-thread", "other", "worker"]
          : ["latest-thread", "worker"],
      );
      expect(text).toContain("Bearer SYNTHETIC_TOKEN");
      expect(text.includes("PRIVATE LATER SESSION")).toBe(status === "running");
      expect(json.stderr.text()).toBe("");
    },
  );

  test("expands an explicit prefix for navigation and emits clean JSON", async () => {
    await using temp = await scopedTemporaryDirectory("scan-navigation-");
    const deps = await history(temp.path);
    for (const command of ["show", "logs"]) {
      const cli = createCliTest(main);
      expect(
        await cli.runCli(["scans", command, latestId.slice(0, 8)], deps),
      ).toBe(0);
      expect(cli.stderr.text()).toContain(`scans show ${latestId}`);
      expect(cli.stderr.text()).toContain(`scans logs ${latestId}`);
      expect(cli.stderr.text()).not.toContain("Selected latest");
    }
    const json = createCliTest(main);
    expect(await json.runCli(["scans", "show", "--json"], deps)).toBe(0);
    expect(JSON.parse(json.stdout.text())).toEqual(completed);
    expect(json.stderr.text()).toBe("");
  });

  test("uses the lifecycle start in navigation and interactive saved details", async () => {
    const startedAt = "2026-01-01T10:00:00Z";
    const scan = { ...completed, lifecycle: { startedAt } };
    const deps = dependencies({ onWorkbench: () => ({ scan }) });
    const cli = createCliTest(main, { stdout: true });
    expect(await cli.runCli(["scans", "show", completedId], deps)).toBe(0);
    expect(cli.stderr.text()).toContain(`started ${startedAt}`);
    expect(stripVTControlCharacters(cli.stdout.text())).toContain(
      `STARTED  ${startedAt}`,
    );

    const json = createCliTest(main);
    expect(
      await json.runCli(["scans", "show", completedId, "--json"], deps),
    ).toBe(0);
    expect(JSON.parse(json.stdout.text())).toEqual(scan);
  });

  test.each(["json", "jsonl", "yaml", "toon", "md"])(
    "escapes terminal controls in saved %s output",
    async (format) => {
      const title = "before\u009d0;test\u009cafter";
      const summary =
        '"quoted", \u001b]0;test\u0007 and \u007f\u009d0;test\u009c';
      const scan = { ...completed, findings: [{ title, summary }] };
      const preview = {
        scanId: completedId,
        uploadId: completedId,
        destination: { type: "linear" as const, teamId: "team" },
        created: [],
        failed: [],
        counts: { findings: 1, created: 0, failed: 0 },
        issues: [
          {
            findingId: "finding-1",
            occurrenceId: "occ-1",
            title,
            description: summary,
          },
        ],
        dryRun: true,
      };
      const deps = dependencies({
        currentDirectory: PLUGIN_ROOT,
        onWorkbench: () => ({ scan }),
      });
      deps.publishScan = async () => preview;
      const owners = {
        schemaVersion: 2 as const,
        revision: "a".repeat(40),
        model: "synthetic-model",
        reasoningEffort: "medium",
        results: [
          {
            findingId: "finding-1",
            occurrenceId: "occ-1",
            status: "abstained" as const,
            owner: null,
            reason: title,
            evidence: [],
            limitations: [summary],
          },
        ],
      };
      deps.suggestOwners = async () => owners;
      const severity = {
        schemaVersion: 1 as const,
        assessedAt: startedAt,
        scanId: completedId,
        rubricSha256: null,
        knowledgeBaseSha256: null,
        assessments: [
          {
            findingId: "finding-1",
            occurrenceId: "occ-1",
            inputSha256: "a".repeat(64),
            source: "rubric" as const,
            decision: "assessed" as const,
            level: "high" as const,
            rubricLabel: null,
            rationale: title,
            confidence: "high" as const,
            reviewTrigger: summary,
          },
        ],
      };
      deps.classifyScanSeverity = async () => severity;
      const deduplicated = {
        scanId: completedId,
        uniqueFindingIds: [title, summary],
        scanRepresentativeFindingIds: [title, summary],
        duplicateGroups: [],
        deduplicationStatus: "completed" as const,
      };
      deps.deduplicateScan = async () => deduplicated;
      const publish = ["publish", "scan", "completed-scan", "--dry-run"];
      for (const [command, result] of [
        [["scans", "show", completedId], scan],
        [
          ["findings", "false-positive", "occ-1", "--reason", "Unreachable"],
          { scan },
        ],
        [[...publish, "--to", "linear", "--linear-team", "team"], preview],
        [["suggest-owners", LEGACY_FINDINGS_PATH], owners],
        [["classify-severity", "--scan", "latest"], severity],
        [
          [
            "dedupe",
            "--scan",
            "latest",
            "--findings-url",
            "http://127.0.0.1:3000",
          ],
          deduplicated,
        ],
      ] as const) {
        const cli = createCliTest(main, { stdout: true });
        const args = [...command, "--format", format];
        expect(await cli.runCli(args, deps)).toBe(0);
        const text = cli.stdout.text();
        expect(text).not.toMatch(/[\u001b\u0007\u007f-\u009f]/u);
        if (format === "yaml") expect(parseYaml(text)).toEqual(result);
        else if (format === "json" || format === "jsonl")
          expect(JSON.parse(text)).toEqual(result);
        else if (format === "toon")
          expect(text).toContain('"before\\u009d0;test\\u009cafter"');
        else expect(text).toContain("\\u009d");
      }
    },
  );

  test.each(["json", "jsonl", "yaml", "toon", "md"])(
    "pages escaped fields of a full %s result",
    async (format) => {
      const scan = {
        ...completed,
        title: "Status",
        label: "\u007f".repeat(6),
        note: "final field",
      };
      const deps = dependencies({ onWorkbench: () => ({ scan }) });
      const run = async (...flags: string[]) => {
        const cli = createCliTest(main);
        expect(
          await cli.runCli(
            [
              "scans",
              "show",
              completedId,
              "--format",
              format,
              "--filter-output",
              "title,label,note",
              ...flags,
            ],
            deps,
          ),
        ).toBe(0);
        return cli.stdout.text().trimEnd();
      };
      const text = await run();
      const total = estimateTokenCount(text);
      expect(await run("--full-output", "--token-count")).toBe(String(total));
      const page = await run("--full-output", "--token-limit", "3");
      expect(page).toContain("nextOffset");
      expect(page).toContain(`0–3 of ${total}`);
      expect(page).not.toContain("final field");
      if (format === "json" || format === "jsonl" || format === "yaml") {
        const envelope = parseYaml(page);
        expect(envelope.data).toStartWith(sliceByTokens(text, 0, 3));
        expect(envelope.meta.nextOffset).toBe(3);
      }
    },
  );

  test("quotes a filtered TOON field without changing its value", async () => {
    const label = 'Sample: "\\",\u0008\u000c\u001b\u009f\n';
    const deps = dependencies({
      onWorkbench: () => ({ scan: { ...completed, label } }),
    });
    const cli = createCliTest(main, { stdout: true });
    expect(
      await cli.runCli(
        [
          "scans",
          "show",
          completedId,
          "--format",
          "toon",
          "--filter-output",
          "label",
        ],
        deps,
      ),
    ).toBe(0);
    expect(cli.stdout.text()).toBe(
      '"Sample: \\"\\\\\\",\\u0008\\u000c\\u001b\\u009f\\u000a"\n',
    );
  });

  test("points to saved history when there are no completed scans", async () => {
    const cli = createCliTest(main);
    expect(await cli.runCli(["scans", "show"], dependencies())).toBe(2);
    expect(cli.stderr.text()).toContain("No completed scans");
    expect(cli.stderr.text()).toContain("codex-security scans list");
    expect(cli.stderr.text()).toContain("failed or active scans");
  });

  test("completion navigation uses the complete scan ID without changing JSON", async () => {
    const result = new ScanResult({ ...fakeResult(["high"]), threadId: "" });
    result.manifest.scan.id = completedId;
    const cli = createCliTest(main);
    expect(await cli.runCli(["scan", "--json"], dependencies({ result }))).toBe(
      0,
    );
    expect(JSON.parse(cli.stdout.text())).toEqual(result.toJSON());
    expect(cli.stderr.text()).toContain(`Scan ${completedId} · complete`);
    expect(cli.stderr.text()).toContain(
      `started ${result.manifest.scan.startedAt}`,
    );
    expect(cli.stderr.text()).toContain(`scans show ${completedId}`);
    expect(cli.stderr.text()).toContain(`scans logs ${completedId}`);
    expect(cli.stderr.text()).toContain(result.scanDir);
  });

  test("mock scan completion points to its saved result without offering session logs", async () => {
    const result = new ScanResult({ ...fakeResult(), threadId: "" });
    result.manifest.scan.scope.runtimeStatus = "mock";
    const cli = createCliTest(main, { stderr: true });
    expect(await cli.runCli(["scan", "--mock"], dependencies({ result }))).toBe(
      0,
    );
    expect(cli.stderr.text()).toContain(
      `scans show ${result.manifest.scan.id}`,
    );
    expect(cli.stderr.text()).toContain("MOCK FINDINGS");
    const warning = cli.stderr.text().indexOf("Mock scan");
    expect(warning).toBeGreaterThanOrEqual(0);
    expect(cli.stderr.text().indexOf("\u001B[?1049h")).toBeGreaterThan(warning);
    expect(cli.stderr.text()).not.toContain("scans logs");
  });

  test("identifies the registered scan and required custom prompts without a history lookup", async () => {
    await using temp = await scopedTemporaryDirectory(
      "failed-scan-navigation-",
    );
    const root = temp.path;
    const scanDir = join(root, "results");
    await mkdir(scanDir);
    const repository = join(root, "repository");
    await mkdir(repository);
    const promptFile = join(root, "instructions.md");
    await writeFile(promptFile, "Review the authorized source.");
    const failure = "Reducer could not record its result";
    const cli = createCliTest(main);
    let lookups = 0;
    const deps = dependencies({
      currentDirectory: repository,
      onTurn: (_repository, options) => {
        options.onOutputDirReady?.(scanDir);
        options.onScanRegistered?.({
          scanId: latestId,
          scanDir,
          startedAt,
        });
        options.onProgress?.({
          phase: "discovery",
          filesCompleted: 1,
          filesTotal: 2,
        });
        throw new Error(failure);
      },
      onWorkbench: () => {
        lookups += 1;
        throw new Error("History unavailable");
      },
    });
    expect(
      await cli.runCli(
        [
          "scan",
          "--json",
          "--verbose",

          "--scan-prompt-file",
          promptFile,
          "--validation-prompt-file",
          promptFile,
        ],
        deps,
      ),
    ).toBe(2);
    expect(lookups).toBe(0);
    expect(cli.stderr.text()).toContain(failure);
    expect(cli.stderr.text()).toContain(`Scan ${latestId}`);
    expect(cli.stderr.text()).toContain(startedAt);
    expect(cli.stderr.text()).toContain("Last observed phase: reviewing files");
    expect(
      cli.stderr.text().split(`Output directory: ${scanDir}`),
    ).toHaveLength(2);
    expect(cli.stderr.text()).not.toContain("partial_output=");
    expect(cli.stderr.text()).not.toContain("Partial output was kept");
    expect(cli.stderr.text()).not.toContain("Retained results:");
    expect(cli.stderr.text()).toContain(`scans show ${latestId}`);
    expect(cli.stderr.text()).toContain(`scans logs ${latestId}`);
    expect(cli.stderr.text()).toContain("Inspect the saved scan status");
    expect(cli.stderr.text()).not.toContain("scans rerun");
    expect(cli.stderr.text()).not.toContain("scans resume");

    expect(cli.stderr.text()).toContain(
      "original instructions via --scan-prompt-file and --validation-prompt-file",
    );
  });

  test("does not adopt another scan in the same directory before registration", async () => {
    const scanDir = join("/tmp", "shared-output-directory");
    const cli = createCliTest(main);
    let lookups = 0;
    const deps = dependencies({
      onTurn: (_repository, options) => {
        options.onOutputDirReady?.(scanDir);
        throw new Error("Original scan registration failed");
      },
      onWorkbench: () => {
        lookups += 1;
        return { scans: [{ scanId: completedId, scanDir, startedAt }] };
      },
    });
    expect(await cli.runCli(["scan", "--json"], deps)).toBe(2);
    expect(cli.stderr.text()).toContain("Original scan registration failed");
    expect(cli.stderr.text()).not.toContain("scans show");
    expect(cli.stderr.text()).not.toContain(completedId);
    expect(lookups).toBe(0);
  });
});

test("full scan output retrieves dismissed occurrences beyond the preview", async () => {
  const scan = { ...completed, findingsTruncated: true, findingCount: 2 };
  const dismissed = {
    occurrenceId: "outside-preview",
    triage: { note: "Already mitigated" },
  };
  const deps = dependencies({
    onWorkbench: (args): JsonObject => {
      if (args[0] !== "list-findings") return { scan };
      expect(args[args.indexOf("--limit") + 1]).toBe("2");
      expect(args[args.indexOf("--scan-id") + 1]).toBe(completedId);
      return {
        findingsPage: args.includes("--offset")
          ? { findings: [dismissed] }
          : { findings: [{}], nextOffset: 1 },
      };
    },
  });
  const cli = createCliTest(main);
  expect(
    await cli.runCli(
      ["scans", "show", completedId.slice(0, 8), "--json", "--full-output"],
      deps,
    ),
  ).toBe(0);
  expect(JSON.parse(cli.stdout.text()).data).toMatchObject({
    findingsTruncated: false,
    findings: [{}, dismissed],
  });
});
