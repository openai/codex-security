import { confirmedGroup, findingPair } from "./support/finding-matches.js";
import { codexWithRun } from "./support/codex.js";
import { mkdir, rm, symlink, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { describe, expect, test, mock } from "bun:test";
import type { CodexSecurityConfig, JsonObject } from "../src/index.js";
import { DiffTarget, type ScanOptions } from "../src/index.js";
import { requireResumeContext } from "../src/saved-scan.js";
import { findingPages } from "../src/api.js";
import { normalizeTarget } from "../src/targets.js";
import { matchScanFindings } from "../src/scan-comparison.js";
import {
  savedRecipe,
  dependencies,
  FakeSignals,
  fakeResult,
} from "./cli-fixtures.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { rejecting, throwing } from "./support/errors.js";
import { expectCliExit } from "./support/cli-expect.js";

type HistoryOptions = NonNullable<Parameters<typeof dependencies>[0]>;
async function readHistory(args: string[], options: HistoryOptions) {
  const deps = dependencies(options);
  deps.createSecurity = throwing("history must not initialize Codex");
  const cli = await expectCliExit(0, [...args, "--json"], deps);
  return JSON.parse(cli.stdout);
}

async function historyError(args: string[], options: HistoryOptions) {
  const cli = await expectCliExit(2, args, dependencies(options));
  return cli.stderr;
}

async function replay(
  verb: "rerun" | "resume",
  id: string,
  saved: JsonObject,
  currentDirectory?: string,
) {
  const onConfig = mock<(config: CodexSecurityConfig) => void>();
  const onTurn = mock<(repository: string, options: ScanOptions) => void>();
  const deps = dependencies({
    currentDirectory,
    onConfig,
    onTurn,
    onWorkbench: (args) => {
      const command =
        verb === "resume" ? "get-cli-scan-resume" : "get-scan-recipe";
      expect(args).toEqual([command, "--scan-id", id]);
      return saved;
    },
  });
  await expectCliExit(0, ["scans", verb, id, "--json"], deps);
  expect(onTurn).toHaveBeenCalledTimes(1);
  const [repository, options] = onTurn.mock.lastCall!;
  return {
    repository,
    options,
    config: onConfig.mock.lastCall![0].codexOverrides,
  };
}

describe("CLI workbench", () => {
  test("findings list pages a saved scan without imposing the repository status filter", async () => {
    const filters = [
      "--query",
      "api",
      "--severity",
      "high",
      "--offset",
      "4",
      "--limit",
      "2",
    ];
    const page = {
      scanId: "01234567-1234-4234-8234-123456789abc",
      findings: [
        { occurrenceId: "old", title: "api", triage: { status: "closed" } },
        { occurrenceId: "new", title: "api", triage: { status: "open" } },
      ],
      offset: 4,
      limit: 2,
      nextOffset: 6,
    };
    const result = await readHistory(
      ["findings", "list", "--scan", "01234567", ...filters],
      {
        onWorkbench: (args) => {
          expect(args).toEqual([
            "list-findings",
            "--scan-id",
            "01234567",
            ...filters,
          ]);
          return { findingsPage: structuredClone(page) };
        },
      },
    );
    expect(result).toEqual(page);
    expect(
      await historyError(["findings", "list", ".", "--scan", "01234567"], {}),
    ).toContain("repository argument");
  });

  test("bulk resume requires the resolved ID and directory", () => {
    const scanDir = resolve("attempt-1");
    const scanId = "deadbeef-1234-4234-8234-123456789abc";
    const saved = { scanId, scanDir };
    expect(requireResumeContext(saved, "uuid:" + scanId.toUpperCase())).toEqual(
      saved,
    );
    expect(requireResumeContext(saved, scanId, scanDir)).toEqual(saved);
    expect(() => requireResumeContext(saved, "deadbeef", scanDir)).toThrow(
      "different scan",
    );
    expect(() =>
      requireResumeContext(saved, scanId, resolve("attempt-2")),
    ).toThrow("different scan directory");
    expect(() =>
      requireResumeContext({ scanId, scanDir: "." }, scanId),
    ).toThrow("invalid scan resume");
  });

  test("distinguishes an empty final page from invalid envelopes, rows and cursors", async () => {
    const scanId = "01234567-1234-4234-8234-123456789abc";
    const args = ["findings", "list", "--scan", scanId, "--offset", "4"];
    const empty = { scanId, findings: [], offset: 4, nextOffset: null };
    expect(
      await readHistory(args, {
        onWorkbench: () => ({ findingsPage: structuredClone(empty) }),
      }),
    ).toEqual(empty);
    const replies: [JsonObject, string][] = [
      [{ findings: [] }, "unavailable"],
      [{ findingsPage: { findings: [] } }, "invalid scan ID"],
      [{ findingsPage: { findings: [], scanId: "other" } }, "different scan"],
      [{ findingsPage: { findings: [null], scanId } }, "unavailable"],
      [
        { findingsPage: { projectionAvailable: false, findings: [], scanId } },
        "unavailable",
      ],
      [
        { findingsPage: { offset: 0, findings: [], scanId } },
        "invalid page offset",
      ],
      [
        { findingsPage: { nextOffset: -1, findings: [], scanId } },
        "invalid page offset",
      ],
      [
        { findingsPage: { nextOffset: 4, findings: [], scanId } },
        "invalid page offset",
      ],
    ];
    for (const [reply, reason] of replies)
      expect(await historyError(args, { onWorkbench: () => reply })).toContain(
        reason,
      );
  });

  test("pins a resolved prefix across pages and preserves partial history rows", async () => {
    const scanId = "deadbeef-1234-4234-8234-123456789abc";
    const row = { title: "historical" };
    const pages = findingPages(
      async (args): Promise<JsonObject> => {
        if (!args.includes("--offset"))
          return { findingsPage: { scanId, findings: [row], nextOffset: 1 } };
        expect(args).toEqual([
          "list-findings",
          "--scan-id",
          scanId,
          "--offset",
          "1",
        ]);
        return {
          findingsPage: { scanId: scanId.slice(0, -1) + "d", findings: [] },
        };
      },
      { scanId: "DEADBEEF" },
    );
    expect((await pages.next()).value).toEqual([row]);
    await expect(pages.next()).rejects.toThrow("different scan");
  });

  test.each(["resume", "rerun"])(
    "%s rejects a different saved scan before launching",
    async (action) => {
      const scanId = "01234567-1234-4234-8234-123456789abc";
      const onTurn = mock(() => {});
      const error = await historyError(["scans", action, scanId], {
        onWorkbench: () => ({
          ...savedRecipe(),
          scanDir: process.cwd(),
          scanId: scanId.slice(0, -1) + "d",
        }),
        onTurn,
      });
      expect(error).toContain("different scan");
      expect(onTurn).not.toHaveBeenCalled();
    },
  );

  test("implicit rerun treats the worktree scan ID as exact", async () => {
    const scanId = "worktree";
    const error = await historyError(["scans", "rerun"], {
      onWorkbench: ([command]): JsonObject =>
        command === "list-scans"
          ? {
              scans: [
                { scanId, targetPath: process.cwd(), inCurrentWorktree: true },
              ],
            }
          : { ...savedRecipe(), scanId: scanId + "-other" },
    });
    expect(error).toContain("different scan");
  });

  test("findings list shows dismissed groups across repositories with a continuation offset", async () => {
    const deps = dependencies({
      onWorkbench: (args) => {
        expect(args).toEqual([
          "list-global-findings",
          "--status",
          "closed",
          "--limit",
          "1",
        ]);
        return {
          findings: [
            {
              occurrenceId: "occ_a",
              title: "example",
              status: "closed",
              targetPath: "/repo",
              severity: "medium",
            },
          ],
          limit: 1,
          nextOffset: 1,
        };
      },
    });
    const { stdout: tty } = await expectCliExit(
      0,
      [
        "findings",
        "list",
        "--all-repositories",
        "--status",
        "closed",
        "--limit",
        "1",
      ],
      deps,
      { stdout: true },
    );
    for (const text of ["closed", "/repo", "--offset 1", "occ_a"])
      expect(tty).toContain(text);
  });

  test("findings show previews the selected occurrence without inferring runtime reproduction", async () => {
    const finding = {
      title: "Example",
      occurrenceId: "occ_a",
      scanId: "scan",
      targetPath: "/repo",
      severity: "high",
      confidence: { level: "high" },
      triage: { status: "closed", note: "Reviewed earlier" },
      validation: {
        method: "Static source review",
        disposition: "confirmed",
        limitations: ["No runtime available"],
      },
    };
    const deps = {
      onWorkbench: (args: readonly string[]) => {
        expect(args).toEqual(["get-finding", "--occurrence-id", "occ_a"]);
        return { finding };
      },
    };
    const args = ["findings", "show", "occ_a"];
    expect(await readHistory(args, deps)).toEqual({ kind: "scan", finding });
    const { stdout: tty } = await expectCliExit(0, args, dependencies(deps), {
      stdout: true,
    });
    expect(tty).toContain("Reviewed earlier");
    expect(tty).toContain("VALIDATION PREVIEW");
    expect(tty).toContain("Static source review");
    expect(tty).toContain("confirmed");
    expect(tty).toContain("No runtime available");
    expect(tty.toLowerCase()).not.toContain("reproduced");
    expect(
      await historyError(["findings", "show", "different"], {
        onWorkbench: () => ({ finding }),
      }),
    ).toContain("requested occurrence");
  });
  test("findings list resolves parent paths for missing checkouts", async () => {
    await using temp = await scopedTemporaryDirectory("missing-checkout-");
    const moved = join(temp.path, "moved");
    await mkdir(join(moved, "child"), { recursive: true });
    const requests = [["moved/../missing", join(temp.path, "missing")]] as [
      string,
      string,
    ][];
    if (process.platform !== "win32") {
      await symlink(join(moved, "child"), join(temp.path, "link"));
      await symlink(temp.path, join(moved, "archive"));
      requests.push([
        "link/../archive/missing",
        join(moved, "archive", "missing"),
      ]);
    }
    for (const [requested, repository] of requests) {
      const result = await readHistory(["findings", "list", requested], {
        currentDirectory: temp.path,
        onWorkbench: (args) => {
          expect(args[args.indexOf("--repository") + 1]).toBe(repository);
          return { findings: [] };
        },
      });
      expect(result.repository).toBe(repository);
    }
  });

  test("the terminal lists open findings across pages under the caller’s directory alias", async () => {
    await using temp = await scopedTemporaryDirectory("findings-alias-");
    const repository = join(temp.path, "repo");
    const alias = join(temp.path, "requested-alias");
    await mkdir(repository);
    await symlink(
      repository,
      alias,
      process.platform === "win32" ? "junction" : "dir",
    );
    const row = (name: string) => ({
      title: name + " finding",
      occurrenceId: "occ_" + name.toLowerCase(),
      severity: "high",
      path: "source.ts:1",
    });
    const pages: JsonObject[] = [
      { findings: [row("First")], nextOffset: 7 },
      { findings: [row("Second")] },
    ];
    const onWorkbench = mock((_args: readonly string[]) => pages.shift()!);
    const deps = dependencies({ currentDirectory: alias, onWorkbench });
    const { stdout: tty } = await expectCliExit(0, ["findings"], deps, {
      stdout: true,
    });
    const args = [
      "list-global-findings",
      "--repository",
      alias,
      "--status",
      "open",
    ];
    expect(onWorkbench.mock.calls.map(([command]) => command)).toEqual([
      args,
      [...args, "--offset", "7"],
    ]);
    for (const value of [
      "requested-alias",
      "First finding",
      "Second finding",
      "occ_second",
    ])
      expect(tty).toContain(value);

    pages.push(
      { findings: [row("First")], nextOffset: 7 },
      { findings: [], projectionAvailable: false },
    );
    const cli = await expectCliExit(2, ["findings", "list", "--json"], deps);
    expect(cli.stderr).toContain("findings are unavailable");
    expect(cli.stdout).toBe("");
  });
  test.each([false, true])(
    "distinguishes missing repository history from an empty finding list in the terminal (scanned=%j)",
    async (scanned) => {
      const repository = resolve("/sample/repository");
      const historyQueries: Array<readonly string[]> = [];
      const deps = dependencies({
        currentDirectory: repository,
        onWorkbench: (args): JsonObject => {
          if (args[0] === "list-scans") {
            historyQueries.push(args);
            return { scans: scanned ? [{ scanId: "saved" }] : [] };
          }
          return { findings: [], nextOffset: null };
        },
      });
      const { stdout: tty } = await expectCliExit(
        0,
        ["findings", "list"],
        deps,
        { stdout: true },
      );
      expect(tty).toContain(
        scanned ? "0 open findings" : `No saved scan for ${repository}`,
      );
      const { stdout: json } = await expectCliExit(
        0,
        ["findings", "list", "--json"],
        deps,
      );
      expect(JSON.parse(json)).toEqual({ repository, findings: [] });
      expect(historyQueries).toEqual([
        ["list-scans", "--repository", repository, "--limit", "1"],
      ]);
    },
  );
  test.each([
    [
      [true, false],
      "2 (1 confirmed in latest repository scan; 1 previously found; 2 high)",
    ],
    [[], "0"],
    [undefined, "1 (1 high)"],
  ] as const)(
    "summarizes projected findings %j, falling back to scan results only for absent history",
    async (confirmed, expected) => {
      const result = fakeResult(["high"]);
      if (confirmed)
        Object.assign(result, {
          repositoryFindings: confirmed.map((confirmedInLatestScan) => ({
            severity: { level: "high" },
            confirmedInLatestScan,
          })),
        });
      const { stderr } = await expectCliExit(
        0,
        ["scan"],
        dependencies({ result }),
      );
      expect(stderr).toContain(`FINDINGS  ${expected}\n`);
    },
  );

  test("explains when a saved scan has no associated session", async () => {
    expect(
      await historyError(["scans", "logs", "scan-1"], {
        onWorkbench: () => ({ scan: { scanId: "scan-1" } }),
      }),
    ).toContain("No session is associated with scan scan-1.");
  });

  test("requires two completed scans for a default comparison", async () => {
    expect(
      await historyError(["scans", "compare"], {
        onWorkbench: () => ({ scans: [{ scanId: "scan-1" }] }),
      }),
    ).toContain(
      "At least 2 completed scans are required for the current repository.",
    );
  });

  const before = [{ occurrenceId: "before" }];
  const after = [{ occurrenceId: "after" }];
  const pair = { matchingInputs: { before, after } };
  const totals = {
    repository: "/repo",
    scanCount: 2,
    unavailableScans: 0,
    skippedPairs: 0,
  };
  const plan = {
    ...totals,
    findingsByScanId: { before, after },
    batches: [{ afterScanId: "after", beforeScans: [{ scanId: "before" }] }],
  };

  test.each([
    { args: [], count: "2", beforeId: "previous" },
    { args: ["--skip-model"], count: "2", beforeId: "previous" },
    { args: ["baseline"], count: "1", beforeId: "baseline" },
  ])(
    "selects the latest completed scans in this repository for compare $args",
    async ({ args, count, beforeId }) => {
      const repository = resolve("/sample/repository");
      const onWorkbench = mock((_args: readonly string[]): JsonObject => ({
        matchingCached: true,
        summary: {},
      })).mockReturnValueOnce({
        scans: [{ scanId: "latest" }, { scanId: "previous" }],
      });
      await readHistory(["scans", "compare", ...args], {
        currentDirectory: repository,
        onWorkbench,
      });
      expect(onWorkbench.mock.calls.map(([command]) => command)).toEqual([
        [
          "list-scans",
          "--repository",
          repository,
          "--status",
          "complete",
          "--limit",
          count,
        ],
        [
          "compare-scans",
          "--before-scan-id",
          beforeId,
          "--after-scan-id",
          "latest",
          ...(args[0] === "--skip-model"
            ? []
            : ["--include-matching-inputs", "if-missing"]),
        ],
      ]);
    },
  );

  test("reports automatic matching failures without saving a comparison", async () => {
    const onWorkbench = mock(() => pair);
    expect(
      await historyError(["scans", "compare", "before", "after"], {
        onWorkbench,
        onMatch: rejecting("Root-cause matching failed."),
      }),
    ).toContain("Root-cause matching failed.");
    expect(onWorkbench).toHaveBeenCalledTimes(1);
  });

  test.each([false, true])(
    "keeps matching progress on stderr with TTY=%p",
    async (isTTY) => {
      const { stdout, stderr } = await expectCliExit(
        0,
        ["scans", "match", "before", "after", "--json"],
        dependencies({
          onWorkbench: (args): JsonObject =>
            args[0] === "compare-scans"
              ? { matchingInputs: { before: [], after: [] } }
              : { summary: { persisting: 1 } },
          onMatch: async (_input, options) => {
            const progress = {
              phase: "catalogue" as const,
              beforeFindings: 10,
              beforeIssues: 3,
              afterFindings: 2,
              page: 1,
              pages: 2,
            };
            options?.onProgress?.(progress);
            options?.onProgress?.(progress);
            options?.onProgress?.({ ...progress, phase: "evidence" });
            return { matches: [], uncertain: [] };
          },
        }),
        { stderr: isTTY },
      );
      expect(JSON.parse(stdout)).toEqual({ summary: { persisting: 1 } });
      if (isTTY) {
        expect(stderr.match(/Matching 2 findings/g)).toHaveLength(1);
        expect(stderr).toContain("3 known issues");
        expect(stderr).toContain("catalogue page 1/2");
        expect(stderr).toContain("selected finding evidence");
      } else {
        expect(stderr).toBe("");
      }
    },
  );

  test("uses the singular for one finding and one known issue in matching progress", async () => {
    const { stderr } = await expectCliExit(
      0,
      ["scans", "match", "before", "after", "--json"],
      dependencies({
        onWorkbench: (args): JsonObject =>
          args[0] === "compare-scans"
            ? { matchingInputs: { before: [], after: [] } }
            : { summary: { persisting: 1 } },
        onMatch: async (_input, options) => {
          options?.onProgress?.({
            phase: "catalogue",
            beforeFindings: 1,
            beforeIssues: 1,
            afterFindings: 1,
            page: 1,
            pages: 1,
          });
          return { matches: [], uncertain: [] };
        },
      }),
      { stderr: true },
    );
    expect(stderr).toContain("Matching 1 finding against 1 known issue.");
  });

  test.each([
    [["before", "after"], "model", "SIGINT"],
    [["--all"], "model", "SIGTERM"],
    [["before", "after"], "compare-scans", "SIGTERM"],
    [["--all"], "list-unmatched-scan-pairs", "SIGTERM"],
    [["before", "after"], "save-scan-comparison", "SIGTERM"],
  ] as const)("cancels %j at %s on %s", async (args, stage, signal) => {
    const signals = new FakeSignals();
    const calls: string[] = [];
    let aborted: AbortSignal | undefined;
    function visit(command: string, request?: AbortSignal) {
      calls.push(command);
      if (command === stage) {
        signals.emit(signal);
        aborted = request;
      }
    }
    const environment = { CODEX_SECURITY_STATE_DIR: "/synthetic/state" };
    const deps = dependencies({
      signals,
      environment,
      onWorkbench: (args, _, request): JsonObject => {
        visit(args[0]!, request);
        if (args[0] === "compare-scans")
          return { ...pair, matchingCached: stage === "compare-scans" };
        if (args[0] === "list-unmatched-scan-pairs")
          return stage === "list-unmatched-scan-pairs" ? { batches: [] } : plan;
        return { summary: {} };
      },
      onMatch: async (_, options) => {
        expect(options?.environment).toEqual(environment);
        visit("model", options?.signal);
        return { matches: [], uncertain: [] };
      },
    });
    const cli = await expectCliExit(
      signal === "SIGINT" ? 130 : 143,
      ["scans", "match", ...args, "--json"],
      deps,
    );
    expect(calls.at(-1)).toBe(stage);
    expect(aborted?.reason).toBe(signal);
    expect(cli.stdout).toBe("");
    expect(cli.stderr).toContain("Saved comparisons are preserved");
    expect(
      [...signals.listeners.values()].every(
        (listeners) => listeners.size === 0,
      ),
    ).toBe(true);
  });

  test("forces exit on a different signal during a blocked history comparison", async () => {
    const signals = new FakeSignals();
    const force = mock((_signal: string) => {});
    let now = 0;
    let request: AbortSignal | undefined;
    const deps = dependencies({
      signals,
      onWorkbench: (_, __, signal) => {
        request = signal;
        signals.emit("SIGINT");
        now = 499;
        signals.emit("SIGINT");
        signals.emit("SIGTERM");
        signals.emit("SIGTERM");
        return { matchingCached: true, summary: {} };
      },
    });
    deps.now = () => now;
    deps.forceExit = force;
    await expectCliExit(130, ["scans", "match", "before", "after"], deps);
    expect(request?.reason).toBe("SIGINT");
    expect(force.mock.calls).toEqual([["SIGTERM"]]);
  });

  test("saves an empty comparison without starting Codex", async () => {
    const onWorkbench = mock(
      (_args: readonly string[], _input?: string): JsonObject => ({}),
    ).mockReturnValueOnce({ ...plan, findingsByScanId: { before, after: [] } });
    expect(
      await readHistory(["scans", "match", "--all"], {
        onWorkbench,
        onMatch: rejecting("unexpected model call"),
      }),
    ).toMatchObject({ matchedPairs: 1 });
    const [command, payload] = onWorkbench.mock.lastCall!;
    expect(command[0]).toBe("save-scan-comparison");
    expect(JSON.parse(payload!)).toEqual({ matches: [], uncertain: [] });
  });

  const invalidInline = {
    afterScanId: "after",
    afterFindings: after,
    beforeScans: [
      { scanId: "before", findings: before, crossModeOccurrenceIds: [1] },
    ],
  };
  const invalidInputs: [string, JsonObject][] = [
    ["scanCount", { ...plan, scanCount: "2" }],
    ["knownLeadIds", { matchingInputs: { before, after, knownLeadIds: [1] } }],
    [
      "knownLeadIds",
      { ...plan, batches: [{ ...plan.batches[0], knownLeadIds: [1] }] },
    ],
    [
      "knownFindingGroups",
      { matchingInputs: { before, after, knownFindingGroups: [[1]] } },
    ],
    [
      "findingsByScanId",
      { ...plan, findingsByScanId: { before, after: [null] } },
    ],
    ["crossModeOccurrenceIds", { ...totals, batches: [invalidInline] }],
    [
      "globally unique",
      {
        ...plan,
        findingsByScanId: { before: [...before, ...before], after: [] },
      },
    ],
  ];
  test.each(invalidInputs)(
    "rejects malformed matching input before matching or saving (%s)",
    async (diagnostic, reply) => {
      const args = "matchingInputs" in reply ? ["before", "after"] : ["--all"];
      const onWorkbench = mock(() => reply);
      const onMatch = mock(rejecting("unexpected model call"));
      expect(
        await historyError(["scans", "match", ...args], {
          onWorkbench,
          onMatch,
        }),
      ).toContain(diagnostic);
      expect(onMatch).not.toHaveBeenCalled();
      expect(onWorkbench).toHaveBeenCalledTimes(1);
    },
  );

  test("rejects a missing scan before matching or saving any part of its batch", async () => {
    const onWorkbench = mock(() => ({
      ...plan,
      batches: [
        {
          afterScanId: "after",
          beforeScans: [{ scanId: "before" }, { scanId: "missing" }],
        },
      ],
    }));
    expect(
      await historyError(["scans", "match", "--all"], {
        onWorkbench,
        onMatch: rejecting("unexpected model call"),
      }),
    ).toContain("missing findings for scan missing");
    expect(onWorkbench).toHaveBeenCalledTimes(1);
  });
  test("projects uncertainty by scan and reuses a confirmed link in the next batch", async () => {
    const after = { occurrenceId: "after", findingId: "new" };
    const confirmed = { occurrenceId: "confirmed", findingId: "old" };
    const candidates = ["one", "two"].map((id) => ({
      occurrenceId: id,
      findingId: id,
    }));
    const uncertain = candidates.map(({ occurrenceId }) =>
      findingPair(occurrenceId, "after", "Possibly the same root cause."),
    );
    const beforeScan = { scanId: "before", findings: [confirmed] };
    const batch: JsonObject = {
      afterScanId: "latest",
      afterFindings: [after],
      beforeScans: [
        beforeScan,
        {
          scanId: "earlier",
          findings: candidates,
          crossModeOccurrenceIds: ["one", "after"],
        },
      ],
    };
    const next = {
      afterScanId: "next",
      afterFindings: [{ occurrenceId: "next", findingId: "renamed" }],
      knownFindingGroups: [["new", "renamed"]],
      beforeScans: [beforeScan],
    };
    const run = mock(async (prompt: string) => {
      const cards = JSON.parse(prompt.split("\n").at(-1)!).findings;
      expect(
        cards.before.find(
          (card: { occurrenceId: string }) => card.occurrenceId === "one",
        ),
      ).toMatchObject({ crossModeSite: true });
      expect(cards.after[0]).toMatchObject({ crossModeSite: true });
      const matches = [
        confirmedGroup(["confirmed"], ["after"], "Same control."),
      ];
      return { finalResponse: JSON.stringify({ matches, uncertain }) };
    });
    const saved: unknown[] = [];
    const totals = {
      repository: "/repo",
      scanCount: 5,
      unavailableScans: 2,
      skippedPairs: 1,
    };
    expect(
      await readHistory(["scans", "match", "--all"], {
        onWorkbench: (args, input): JsonObject => {
          if (args[0] === "list-unmatched-scan-pairs")
            return { ...totals, batches: [batch, next] };
          saved.push([args[2], JSON.parse(input!)]);
          return {};
        },
        onMatch: (input, options) =>
          matchScanFindings(input, { ...options, codex: codexWithRun(run) }),
      }),
    ).toEqual({
      ...totals,
      matchedPairs: 3,
      findingMatches: 2,
      uncertainPairs: 2,
      relatedPairs: 0,
    });
    expect(run).toHaveBeenCalledTimes(1);
    expect(saved).toMatchObject([
      [
        "before",
        {
          matches: [
            {
              beforeOccurrenceIds: ["confirmed"],
              afterOccurrenceIds: ["after"],
            },
          ],
          uncertain: [],
        },
      ],
      ["earlier", { matches: [], uncertain }],
      [
        "before",
        {
          matches: [
            {
              beforeOccurrenceIds: ["confirmed"],
              afterOccurrenceIds: ["next"],
            },
          ],
        },
      ],
    ]);
  });

  test.each([
    [["compare", "--skip-model", "--force"], "cannot be combined"],
    [["compare", "--skip-model", "--model", "m"], "cannot be combined"],
    [["compare", "--skip-model", "--effort", "high"], "cannot be combined"],
    [["match", "before"], "requires two scan identifiers"],
    [["match", "--all=false"], "requires two scan identifiers"],
    [["match", "--all", "before"], "does not accept scan identifiers"],
    [
      ["rerun", "--format", "md"],
      "Markdown output is not supported for scan results",
    ],
  ] as const)(
    "rejects scans %j before querying history",
    async (args, message) => {
      const onWorkbench = mock(() => ({}));
      expect(await historyError(["scans", ...args], { onWorkbench })).toContain(
        message,
      );
      expect(onWorkbench).not.toHaveBeenCalled();
    },
  );

  test.each([null, "unknown"])(
    "rejects an invalid saved severity policy: %j",
    async (failOnSeverity) => {
      const onRun = mock();
      const saved = savedRecipe();
      const { stderr } = await expectCliExit(
        2,
        ["scans", "rerun", saved.scanId],
        dependencies({
          onRun,
          onWorkbench: () => ({
            ...saved,
            recipe: { ...saved.recipe, failOnSeverity },
          }),
        }),
      );
      expect(stderr).toContain("invalid severity policy");
      expect(onRun).not.toHaveBeenCalled();
    },
  );

  test.each([
    ["standard", "rerun"],
    ["deep", "resume"],
  ] as const)(
    "%s %s preserves literal paths from a saved scope",
    async (mode, command) => {
      await using temp = await scopedTemporaryDirectory("saved-literal-paths-");
      const root = temp.path;
      const repository = join(root, "repository");
      const outside = join(root, "outside");
      await mkdir(join(repository, "~"), { recursive: true });
      await mkdir(join(repository, "nested"));
      await mkdir(outside);
      const files = ["~/source.ts", "~name", "nested/~", "with space"];
      for (const file of files)
        await writeFile(join(repository, file), "synthetic source\n");
      const paths: [string, ...string[]] = ["~", ...files, "."];
      const target = await normalizeTarget(
        repository,
        paths.map((path) => `./${path}`),
      );
      expect(target).toEqual({ kind: "paths", paths });
      const recipe = {
        repository,
        target: { ...target, paths: [...target.paths] },
        mode,
        config: {},
      };
      const result = await replay(
        command,
        "saved-literal",
        { scanId: "saved-literal", scanDir: join(root, "scan"), recipe },
        outside,
      );
      expect(result.repository).toBe(repository);
      const replayTarget = result.options.target!;
      // Check the arguments before normalization can consult the real home.
      expect(replayTarget).toEqual([
        "./~",
        "./~/source.ts",
        "~name",
        "nested/~",
        "with space",
        ".",
      ]);
      expect(await normalizeTarget(repository, replayTarget)).toEqual(target);
      expect(recipe.target).toEqual({ kind: "paths", paths });

      await rm(join(repository, "~", "source.ts"));
      await expect(normalizeTarget(repository, replayTarget)).rejects.toThrow(
        "Path target does not exist: ./~/source.ts",
      );
      await rm(join(repository, "~"), { recursive: true });
      await symlink(
        outside,
        join(repository, "~"),
        process.platform === "win32" ? "junction" : "dir",
      );
      await expect(normalizeTarget(repository, replayTarget)).rejects.toThrow(
        "Path target is outside the repository: ./~",
      );
    },
  );

  test("preserves home syntax for fresh scan path arguments", async () => {
    const onTurn = mock<(repository: string, options: ScanOptions) => void>();
    await expectCliExit(
      0,
      ["scan", "/current/repository", "--path", "~", "--path", "~/source.ts"],
      dependencies({ onTurn }),
    );
    expect(onTurn.mock.lastCall![1].target).toEqual(["~", "~/source.ts"]);
  });

  test("reruns canonical recipes with exact config, policy, plugin, and lineage", async () => {
    await using temp = await scopedTemporaryDirectory("rerun-recipe-");
    const root = temp.path;
    const scanId = "12345678-1234-4234-8234-123456789abc";
    const repository = join(root, "repository");
    await mkdir(join(repository, "src"), { recursive: true });
    await mkdir(join(repository, "packages", "core"), { recursive: true });
    const knowledgeBasePath = join(root, "security.md");
    await writeFile(knowledgeBasePath, "Synthetic architecture context.\n");
    const savedConfig = {
      approval_policy: "on-request",
      model: "gpt-original",
      model_reasoning_effort: "high",
      features: { goals: true },
      "features.cli_daybreak": false,
      agents: { max_threads: 6 },
    };
    const deepScan = {
      workers: 2,
      subagents: 0,
      stopAfterNoNew: 3,
      maxDiscoveryRuns: 10,
      maxTimeHours: 1.5,
    };
    const result = await replay("rerun", "12345678", {
      scanId,
      recipe: {
        repository,
        target: { kind: "paths", paths: ["src", "packages/core"] },
        excludePaths: ["src/examples"],
        mode: "deep",
        pluginVersion: "1.2.3",
        failOnSeverity: "high",
        knowledgeBasePaths: [knowledgeBasePath],
        deepScan,
        config: savedConfig,
        requestedCyberAccessProgram: "standard",
      },
    });
    expect(result.config).toEqual(savedConfig);
    expect(result.options.cyberAccessProgram).toBeUndefined();
    expect(result.repository).toBe(repository);
    expect(result.options).toMatchObject({
      target: ["src", "packages/core"],
      excludePaths: ["src/examples"],
      mode: "deep",
      parentScanId: scanId,
      expectedPluginVersion: "1.2.3",
      failureSeverity: "high",
      knowledgeBasePaths: [knowledgeBasePath],
      ...deepScan,
    });
  });
  test("a rerun rejects a malformed parent identifier before launching", async () => {
    const onRun = mock();
    expect(
      await historyError(["scans", "rerun", "saved"], {
        onWorkbench: () => ({ ...savedRecipe(), scanId: 42 }),
        onRun,
      }),
    ).toContain("invalid scan rerun context");
    expect(onRun).not.toHaveBeenCalled();
  });

  const inconsistentTargets: Array<[JsonObject, string]> = [
    [{ kind: "paths", paths: [] }, "invalid target"],
    [{ kind: "repository", paths: ["src"] }, "invalid target"],
    [{ kind: "refs", paths: ["src"], base: "HEAD~" }, "invalid target"],
    [{ kind: "working_tree", paths: ["src"] }, "invalid target"],
    [{ kind: "paths", paths: [""] }, "invalid paths"],
    [{ kind: "refs", paths: [], base: 17 }, "invalid Git base"],
    [
      { kind: "refs", paths: [], base: "main", headRef: false },
      "invalid Git head",
    ],
  ];
  test.each(inconsistentTargets)(
    "rejects inconsistent saved scopes before rerunning %j",
    async (target, message) => {
      const saved = savedRecipe({}, target);
      const onRun = mock();
      const error = await historyError(["scans", "rerun", saved.scanId], {
        onRun,
        onWorkbench: () => saved,
      });
      expect(error).toContain(message);
      expect(onRun).not.toHaveBeenCalled();
    },
  );

  test("reruns legacy targets with original names, refs before SHAs, and no approvals", async () => {
    const cases: Array<[JsonObject, ScanOptions["target"]]> = [
      [{ kind: "paths", paths: ["~\\source.ts"] }, ["./~\\source.ts"]],
      [
        {
          kind: "refs",
          paths: [],
          base: "old-base-sha",
          baseRef: "origin/main",
          head: "old-head-sha",
          headRef: "feature",
        },
        DiffTarget.refs({ base: "origin/main", head: "feature" }),
      ],
      [
        { kind: "refs", paths: [], base: "old-base-sha" },
        DiffTarget.refs({ base: "old-base-sha", head: "HEAD" }),
      ],
    ];
    for (const [target, expected] of cases) {
      const saved = savedRecipe({}, target);
      const result = await replay("rerun", saved.scanId, saved);
      expect(result.options.target).toEqual(expected);
      expect(result.config).toEqual({ approval_policy: "never" });
    }
  });
});
