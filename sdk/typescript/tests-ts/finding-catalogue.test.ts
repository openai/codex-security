import { confirmedGroup, findingPair } from "./support/finding-matches.js";
import { recordingCodex } from "./support/codex.js";
import { describe, expect, spyOn, test } from "bun:test";
import {
  catalogueCard,
  compactFinding,
  type ComparisonFinding,
} from "../src/finding-catalogue.js";
import {
  matchScanFindings,
  matchScanFindingsInternal,
  type ScanComparisonInput,
  type ScanComparisonOptions,
  type ScanComparisonResult,
} from "../src/scan-comparison.js";

const empty = { matches: [], uncertain: [] } satisfies ScanComparisonResult;
const evidenceRequest = (
  beforeOccurrenceIds: string[],
  afterOccurrenceIds: string[] = [],
  offset = 0,
) => ({ kind: "evidence", beforeOccurrenceIds, afterOccurrenceIds, offset });

const evidenceResponse = (...args: Parameters<typeof evidenceRequest>) => ({
  ...empty,
  request: evidenceRequest(...args),
});

const confirmedPair = (
  before: string,
  after: string,
): ScanComparisonResult => ({
  matches: [confirmedGroup([before], [after], "The same synthetic control.")],
  uncertain: [],
});
const finding = (
  occurrenceId: string,
  details: Record<string, unknown> = {},
): ComparisonFinding => ({ occurrenceId, ...details });
const data = <T>(prompt: string): T =>
  JSON.parse(prompt.slice(prompt.lastIndexOf("\n") + 1)) as T;
type CatalogueData = {
  page: number;
  findings: ScanComparisonInput;
};
type EvidenceData = {
  beforeOccurrenceIds: string[];
  afterOccurrenceIds: string[];
  content: string;
  offset: number;
  nextOffset: number | null;
};
const characters = (value: string): number => Array.from(value).length;

function conversation(
  response: ScanComparisonResult | ((prompt: string, index: number) => unknown),
) {
  const { codex, calls } = recordingCodex(
    typeof response === "function"
      ? (turn: number, prompt: string) => response(prompt, turn - 1)
      : response,
  );
  const startThread = spyOn(codex, "startThread");
  const match = (
    input: ScanComparisonInput,
    options: ScanComparisonOptions = {},
  ) => matchScanFindings(input, { codex, ...options });
  return { codex, match, calls, startThread };
}

describe("finding catalogue", () => {
  test("equal earlier descriptions retain the first occurrence's data", () => {
    const cwe = ["CWE-79"];
    const card = catalogueCard([
      finding("first", { taxonomy: { cwe } }),
      finding("second", { taxonomy: { cwe: [...cwe] } }),
      finding("latest"),
    ]);
    cwe.push("CWE-80");
    expect(card["earlierDescriptions"]).toEqual([{ taxonomy: { cwe } }]);
  });

  test("only string roles identify control locations", () => {
    const control = { path: "owner", role: "expected_control" };
    const card = compactFinding(
      finding("old", {
        locations: [{ path: "other", role: ["expected_control"] }, control],
      }),
    );
    expect(card["locations"]).toEqual([control]);
  });

  test("location fallback is resolved before reading the title", () => {
    let selected = false;
    class Locations extends Array<{ path: string }> {
      override slice(start?: number, end?: number) {
        selected = true;
        return super.slice(start, end);
      }
    }
    const locations = new Locations({ path: "fallback" });
    Object.defineProperty(locations, "filter", {
      get() {
        throw new Error("Filtering must use the projected locations.");
      },
    });
    const card = compactFinding({
      occurrenceId: "old",
      locations,
      get title() {
        return selected ? "selected" : "pending";
      },
    });
    expect(card).toMatchObject({
      title: "selected",
      locations: [{ path: "fallback" }],
    });
  });

  test("confirmed links use every indexed ID even with a custom iterator", async () => {
    class Group extends Array<string> {
      override [Symbol.iterator]() {
        return this.slice(0, 1).values();
      }
    }
    const observed = conversation(empty);
    const result = await observed.match({
      before: [finding("old", { findingId: "a" })],
      after: [finding("new", { findingId: "b" })],
      knownFindingGroups: [new Group("a", "b")],
    });
    expect(observed.startThread).not.toHaveBeenCalled();
    expect(result.matches).toMatchObject([
      { beforeOccurrenceIds: ["old"], afterOccurrenceIds: ["new"] },
    ]);
  });

  test("an unmatched lead prevents an implicit match between its Standard siblings", async () => {
    const identity = { anchor: "image decoder" };
    const common = { ruleId: "image", identity, findingId: "shared" };
    const locations = [{ path: "receipts.ts", startLine: 3 }];
    const before = [
      finding("avatars", {
        ...common,
        locations: [{ path: "avatars.ts", startLine: 3 }],
      }),
      finding("old", {
        ...common,
        identity: { ...identity, instance: "site-receipts" },
        findingId: "receipts",
        locations,
        provenance: { lead: { ruleId: "image" }, preservedIdentity: identity },
      }),
    ];
    const after = [finding("new", { ...common, locations })];
    const result = await conversation(empty).match({ before, after });
    expect(result.matches).toEqual([]);

    const corroborated = await conversation(empty).match({
      before: [
        {
          ...before[0]!,
          provenance: { corroboratingLeads: [{ ruleId: "image" }] },
        },
      ],
      after,
    });
    expect(corroborated.matches).toEqual([]);
  });

  test("component matches keep earlier confirmed lead occurrences together", async () => {
    const component = (id: string) =>
      finding(id, {
        findingId: id,
        locations: [{ path: id + ".ts", startLine: 3 }],
        provenance: { lead: { ruleId: "image" } },
      });
    const result = await conversation(confirmedPair("b", "c")).match({
      before: [component("a"), component("b")],
      after: [component("c")],
      knownFindingGroups: [["a", "b"]],
    });
    expect(result.matches).toMatchObject([
      { beforeOccurrenceIds: ["a", "b"], afterOccurrenceIds: ["c"] },
    ]);
  });

  test("blank IDs neither identify a card nor bridge confirmed groups", async () => {
    const blank = { findingId: "  " };
    const before = [
      finding("old", blank),
      finding("old-a", { findingId: "a" }),
    ];
    const after = [finding("new", blank), finding("new-b", { findingId: "b" })];
    const observed = conversation(empty);
    expect(
      await observed.match({
        before,
        after,
        knownFindingGroups: [
          ["", "  "],
          ["  ", "a"],
          ["  ", "b"],
        ],
      }),
    ).toEqual(empty);
    expect(
      data<CatalogueData>(observed.calls[0]!.prompt).findings.before[0],
    ).not.toHaveProperty("issueId");
  });

  test("rejects uncertainty for a finding with a known identity match", async () => {
    const observed = conversation(() => ({
      matches: [],
      uncertain: [
        findingPair(
          "old",
          "other",
          "The earlier finding may instead match another result.",
        ),
      ],
    }));
    await expect(
      observed.match(
        {
          before: [finding("old", { findingId: "identity-a" })],
          after: [
            finding("new", { findingId: "identity-b" }),
            finding("other", { findingId: "identity-c" }),
          ],
          knownFindingGroups: [["identity-a", "identity-b"]],
        },
        { allowHistoricalUncertainty: true },
      ),
    ).rejects.toThrow("invalid uncertain pair");
  });

  test("extends semantic matches through aliases found only on the later side", async () => {
    const observed = conversation(() => ({
      matches: [
        confirmedGroup(
          ["old-y"],
          ["new-b"],
          "The second route reaches the shared control.",
        ),
        confirmedGroup(
          ["old-x"],
          ["new-a"],
          "The first route reaches the shared control.",
        ),
      ],
      uncertain: [],
      related: [
        findingPair(
          "old-x",
          "new-b",
          "The model did not reuse the confirmed alias.",
        ),
      ],
    }));
    const result = await observed.match({
      before: [finding("old-x"), finding("old-y")],
      after: [
        finding("new-a", { findingId: "identity-a" }),
        finding("new-b", { findingId: "identity-b" }),
        finding("new-c", { findingId: "identity-c" }),
      ],
      knownFindingGroups: [
        ["identity-a", "identity-b"],
        ["identity-b", "identity-c"],
      ],
    });
    expect(result.matches).toEqual([
      {
        beforeOccurrenceIds: ["old-y", "old-x"],
        afterOccurrenceIds: ["new-b", "new-a", "new-c"],
        confidence: "high",
        reason:
          "The second route reaches the shared control. The first route reaches the shared control.",
      },
    ]);
    expect(result.related).toEqual([]);
  });

  test("the catalogue summarizes a transitive history and sends full evidence only for selected findings", async () => {
    const location = { path: "shared", startLine: 8, role: "root_control" };
    const issue = (id: string, findingId: string, title: string) =>
      finding(id, {
        findingId,
        title,
        ruleId: "",
        root_cause: { summary: "Ownership", code: "PRIVATE" },
        locations: [{ role: "entrypoint" }, location],
        attackPath: {
          data_flow: {
            source: "id",
            sink: "read",
            transformations: ["PRIVATE"],
          },
        },
        codeEvidence: [{ code: "PRIVATE_" + id }],
      });
    const history = [
      issue("first", "a", "Earlier"),
      issue("repeat", "a", "Earlier"),
      issue("latest", "c", "Current"),
    ];
    const before = [...history, issue("unrelated", "d", "Earlier")];
    const after = [issue("new", "e", "New")];
    const observed = conversation((prompt, index) => {
      if (index === 0) {
        expect(data<CatalogueData>(prompt).findings.before).toEqual([
          {
            occurrenceId: "latest",
            issueId: "a",
            findingId: "c",
            title: "Current",
            rootCause: "Ownership",
            locations: [location],
            attackPath: { dataFlow: { source: "id", sink: "read" } },
            occurrenceCount: 3,
            earlierDescriptions: [{ title: "Earlier" }],
          },
          expect.objectContaining({ occurrenceId: "unrelated" }),
        ]);
        expect(prompt).not.toContain("PRIVATE");
        return evidenceResponse(["latest"], ["new"]);
      }
      expect(JSON.parse(data<EvidenceData>(prompt).content)).toEqual({
        before: history,
        after,
      });
      return confirmedPair("latest", "new");
    });
    const phases: string[] = [];
    const result = await observed.match(
      {
        before,
        after,
        knownFindingGroups: [
          ["a", "b"],
          ["b", "c"],
        ],
      },
      {
        cyberAccessProgram: "daybreak_blue",
        onProgress(progress) {
          phases.push(progress.phase);
          const error = new Error("Optional observer");
          if (progress.phase === "evidence") return Promise.reject(error);
          throw error;
        },
      },
    );
    expect(result.matches[0]?.beforeOccurrenceIds).toEqual([
      "first",
      "repeat",
      "latest",
    ]);
    expect(observed.startThread).toHaveBeenCalledTimes(1);
    expect(observed.calls.map(({ turn }) => turn.cyberAccessProgram)).toEqual([
      "daybreak_blue",
      "daybreak_blue",
    ]);
    expect(phases).toEqual(["catalogue", "evidence", "complete"]);
  });

  test("automatic matching defers an evidence request after its first model call", async () => {
    const input = { before: [finding("old")], after: [finding("new")] };
    const evidence = conversation(() => evidenceResponse(["old"], ["new"]));
    await expect(
      matchScanFindingsInternal(
        input,
        { codex: evidence.codex },
        { surface: "sdk", singleTurn: true },
      ),
    ).rejects.toThrow("scans match --all");
    expect(evidence.calls).toHaveLength(1);
  });

  test.each(["multiple cards", "one oversized card"] as const)(
    "defers a cost-limited catalogue with %s before starting Codex",
    async (scenario) => {
      const observed = conversation(empty);
      await expect(
        matchScanFindingsInternal(
          {
            before:
              scenario === "multiple cards"
                ? [
                    finding("a", { rootCause: "a".repeat(600_000) }),
                    finding("b", { rootCause: "b".repeat(600_000) }),
                  ]
                : [finding("a", { rootCause: "a".repeat(1 << 20) })],
            after: [finding("new")],
          },
          { codex: observed.codex },
          { surface: "sdk", singleTurn: true },
        ),
      ).rejects.toThrow("scans match --all");
      expect(observed.startThread).not.toHaveBeenCalled();
    },
  );

  test("delivers the skipped middle page after a model jumps to the final catalogue page", async () => {
    const input = {
      before: [
        finding("a", { rootCause: "a".repeat(600_000) }),
        finding("b", { rootCause: "b".repeat(600_000) }),
      ],
      after: [finding("c", { rootCause: "c".repeat(600_000) })],
    };
    const observed = conversation((_prompt, index) =>
      index === 0
        ? { ...empty, request: { kind: "catalogue", page: 2 } }
        : empty,
    );
    expect(
      await observed.match(input, {
        cyberAccessProgram: "daybreak_red",
      }),
    ).toEqual(empty);
    expect(observed.calls.map(({ turn }) => turn.cyberAccessProgram)).toEqual([
      "daybreak_red",
      "daybreak_red",
      "daybreak_red",
    ]);
    expect(observed.startThread).toHaveBeenCalledTimes(1);
    expect(
      observed.calls.map(({ prompt }) => data<CatalogueData>(prompt).page),
    ).toEqual([0, 2, 1]);
    const seen = observed.calls.flatMap(({ prompt }) => {
      expect(characters(prompt)).toBeLessThanOrEqual(1 << 20);
      const page = data<CatalogueData>(prompt).findings;
      return [...page.before, ...page.after].map((item) => item.occurrenceId);
    });
    expect(seen.toSorted()).toEqual(["a", "b", "c"]);
  });

  test("reads every omitted description before accepting a no-match verdict", async () => {
    const input = {
      before: [finding("old", { rootCause: "🙂".repeat(1 << 20) })],
      after: [finding("new", { rootCause: "n".repeat(1 << 20) })],
    };
    const pieces: string[] = [];
    let offset = 0;
    const revised = confirmedPair("old", "new");
    const observed = conversation((prompt, index) => {
      expect(characters(prompt)).toBeLessThanOrEqual(1 << 20);
      if (index === 0) {
        expect(data<CatalogueData>(prompt).findings).toEqual({
          before: [{ occurrenceId: "old", detailsOmitted: true }],
          after: [{ occurrenceId: "new", detailsOmitted: true }],
        });
        return empty;
      }
      const page = data<EvidenceData>(prompt);
      expect(page).toMatchObject({
        beforeOccurrenceIds: ["old"],
        afterOccurrenceIds: ["new"],
        offset,
      });
      expect(page.content.isWellFormed()).toBe(true);
      pieces.push(page.content);
      offset += characters(page.content);
      if (page.nextOffset === null) return revised;
      expect(page.nextOffset).toBe(offset);
      return empty;
    });
    expect(await observed.match(input)).toEqual(revised);
    expect(JSON.parse(pieces.join(""))).toEqual(input);
  });

  test("oversized omitted IDs use separate requests, and only approved sites keep their cross-mode marker", async () => {
    const old = "a".repeat(530_000);
    const current = "b".repeat(530_000);
    const rootCause = "🙂".repeat(530_000);
    const cards: ComparisonFinding[] = [];
    const selected = new Set<string>();
    const observed = conversation((prompt) => {
      expect(characters(prompt)).toBeLessThanOrEqual(1 << 20);
      const payload = data<CatalogueData | EvidenceData>(prompt);
      if ("content" in payload) {
        const ids = [
          ...payload.beforeOccurrenceIds,
          ...payload.afterOccurrenceIds,
        ];
        expect(ids).toHaveLength(1);
        selected.add(ids[0]!);
      } else cards.push(...payload.findings.before, ...payload.findings.after);
      return empty;
    });
    await matchScanFindingsInternal(
      {
        before: [finding(old, { rootCause, crossModeSite: true })],
        after: [finding(current, { rootCause })],
        crossModeOccurrenceIds: [current],
      },
      { codex: observed.codex },
      { surface: "cli" },
    );
    expect(cards).toEqual([
      { occurrenceId: old, detailsOmitted: true },
      { occurrenceId: current, detailsOmitted: true, crossModeSite: true },
    ]);
    expect(selected).toEqual(new Set([old, current]));
  });

  test("finishes pending evidence for a proposed match while leaving unrelated pages unread", async () => {
    const original = finding("old", {
      codeEvidence: [{ code: "x".repeat(2_200_000) }],
    });
    const unrelated = finding("other", { codeEvidence: "o".repeat(1 << 20) });
    const proposed = confirmedPair("old", "new");
    const pieces: string[] = [];
    let offset = 0;
    const observed = conversation((prompt, index) => {
      if (index === 0) return evidenceResponse(["other"]);
      const page = data<EvidenceData>(prompt);
      if (index === 1) {
        expect(page.beforeOccurrenceIds).toEqual(["other"]);
        expect(page.nextOffset).not.toBeNull();
        return evidenceResponse(["old"]);
      }
      expect(page.beforeOccurrenceIds).toEqual(["old"]);
      expect(page.offset).toBe(offset);
      pieces.push(page.content);
      offset += characters(page.content);
      return proposed;
    });
    expect(
      await observed.match({
        before: [original, unrelated],
        after: [finding("new")],
      }),
    ).toEqual(proposed);
    expect(pieces.length).toBeGreaterThan(1);
    expect(JSON.parse(pieces.join(""))).toEqual({
      before: [original],
      after: [],
    });
  });

  test("interleaved evidence resumes with the original or filtered IDs without reloading content", async () => {
    const small = finding("small");
    const ids = ["a", "b"] as const;
    type Id = (typeof ids)[number];
    const text = {
      a: "a".repeat(2 << 20) + "🙂",
      b: "b".repeat(1 << 20) + "🙂",
    };
    const reads = { a: 0, b: 0 };
    const pieces: Record<Id, string[]> = { a: [], b: [] };
    const offsets = new Map<Id, number | null>();
    const request = (id: Id, offset = 0) => {
      const selection =
        id === "a" && pieces.a.length < 2 ? ["small", id] : [id];
      return evidenceResponse(selection, [], offset);
    };
    const before = ids.map((id) =>
      finding(id, {
        codeEvidence: [
          {
            get code() {
              reads[id] += 1;
              return text[id];
            },
          },
        ],
      }),
    );
    const observed = conversation((prompt, index) => {
      if (index === 0) return evidenceResponse(["small"]);
      const page = data<EvidenceData>(prompt);
      if (index === 1) {
        expect(JSON.parse(page.content)).toEqual({
          before: [small],
          after: [],
        });
        return request("a");
      }
      const id = page.beforeOccurrenceIds[0] as Id;
      expect(page.beforeOccurrenceIds).toEqual([id]);
      pieces[id].push(page.content);
      offsets.set(id, page.nextOffset);
      const other = id === "a" ? "b" : "a";
      if (!offsets.has(other)) return request(other);
      const next = offsets.get(other);
      if (next != null) return request(other, next);
      return page.nextOffset === null ? empty : request(id, page.nextOffset);
    });
    expect(
      await observed.match({
        before: [small, ...before],
        after: [finding("new")],
      }),
    ).toEqual(empty);
    expect(reads).toEqual({ a: 1, b: 1 });
    for (const id of ids) {
      expect(pieces[id].length).toBeGreaterThan(id === "a" ? 2 : 1);
      expect(JSON.parse(pieces[id].join(""))).toEqual({
        before: [finding(id, { codeEvidence: [{ code: text[id] }] })],
        after: [],
      });
    }
  });

  test.each(["overlap", "skip"] as const)(
    "rejects an evidence cursor that would %s the previous page",
    async (scenario) => {
      const observed = conversation((prompt, index) => {
        if (index === 0) return largeEvidenceRequest(0);
        const nextOffset = data<EvidenceData>(prompt).nextOffset;
        expect(nextOffset).not.toBeNull();
        return largeEvidenceRequest(
          nextOffset! + (scenario === "overlap" ? -1 : 1),
        );
      });
      await expect(
        observed.match({
          before: [finding("large", { codeEvidence: "x".repeat(1 << 21) })],
          after: [finding("new")],
        }),
      ).rejects.toThrow("invalid evidence offset");
      expect(observed.calls).toHaveLength(2);
    },
  );

  test.each([
    ["no findings", evidenceRequest([]), "outside its findings"],
    ["another finding", evidenceRequest(["outside"]), "outside its findings"],
    [
      "a nonzero first offset",
      evidenceRequest(["old"], [], 1),
      "invalid evidence offset",
    ],
    [
      "an unknown page",
      { kind: "catalogue", page: 9 },
      "unknown catalogue page",
    ],
  ])("rejects requests for %s", async (_label, request, message) => {
    const observed = conversation(() => ({ ...empty, request }));
    await expect(
      observed.match({ before: [finding("old")], after: [finding("new")] }),
    ).rejects.toThrow(message);
    expect(observed.calls).toHaveLength(1);
  });

  test("honors cancellation before sending the requested evidence", async () => {
    const request = evidenceRequest(["old"]);
    const input = { before: [finding("old")], after: [finding("new")] };
    const controller = new AbortController();
    const canceled = conversation(() => ({ ...empty, request }));
    await expect(
      canceled.match(input, {
        signal: controller.signal,
        onProgress(progress) {
          if (progress.phase === "evidence")
            controller.abort(new Error("Canceled"));
        },
      }),
    ).rejects.toThrow("Canceled");
    expect(canceled.calls).toHaveLength(1);
  });

  test("a reordered repeat after an intervening request is rejected", async () => {
    const requests = [
      evidenceResponse(["a", "b"]),
      evidenceResponse([], ["new"]),
      evidenceResponse(["b", "a", "a"]),
    ];
    const observed = conversation((_, i) => requests[i]);
    await expect(
      observed.match({
        before: [finding("a"), finding("b")],
        after: [finding("new")],
      }),
    ).rejects.toThrow("invalid evidence offset");
    expect(observed.calls).toHaveLength(3);
  });

  test("sends only new evidence from overlapping selections", async () => {
    const ids = ["a", "b", "c", "d"];
    const sentBefore: string[] = [];
    const sentAfter: string[] = [];
    const request = (beforeOccurrenceIds: string[]) =>
      evidenceResponse(beforeOccurrenceIds, ["new"]);
    const observed = conversation((prompt, index) => {
      if (index > 0) {
        const payload = data<EvidenceData>(prompt);
        const evidence = JSON.parse(payload.content) as ScanComparisonInput;
        sentBefore.push(...evidence.before.map((item) => item.occurrenceId));
        sentAfter.push(...evidence.after.map((item) => item.occurrenceId));
        expect(payload.beforeOccurrenceIds).toEqual([ids[index - 1]!]);
        expect(payload.afterOccurrenceIds).toEqual(index === 1 ? ["new"] : []);
      }
      return request(index < ids.length ? ids.slice(0, index + 1) : ["b", "d"]);
    });
    await expect(
      observed.match({
        before: ids.map((id) => finding(id)),
        after: [finding("new")],
      }),
    ).rejects.toThrow("without making progress");
    expect(sentBefore).toEqual(ids);
    expect(sentAfter).toEqual(["new"]);
    expect(observed.calls).toHaveLength(ids.length + 1);
  });

  test("does not resend catalogue pages already delivered", async () => {
    const observed = conversation((_prompt, index) => ({
      ...empty,
      request: { kind: "catalogue", page: index === 0 ? 1 : 0 },
    }));
    await expect(
      observed.match({
        before: [
          finding("a", { rootCause: "a".repeat(600_000) }),
          finding("b", { rootCause: "b".repeat(600_000) }),
        ],
        after: [finding("new")],
      }),
    ).rejects.toThrow("without making progress");
    expect(observed.calls).toHaveLength(2);
  });

  test("allows related pairs across different confirmed groups", async () => {
    const input = {
      before: ["a1", "a2", "b", "unmatched-before"].map((id) => finding(id)),
      after: ["x1", "x2", "y", "unmatched-after"].map((id) => finding(id)),
    };
    const pair = (beforeOccurrenceId: string, afterOccurrenceId: string) =>
      findingPair(
        beforeOccurrenceId,
        afterOccurrenceId,
        "Separate synthetic controls.",
      );
    const response: ScanComparisonResult = {
      matches: [
        confirmedGroup(["a1", "a2"], ["x1", "x2"], "First synthetic control."),
        confirmedGroup(["b"], ["y"], "Second synthetic control."),
      ],
      uncertain: [],
      related: [pair("a2", "y"), pair("unmatched-before", "unmatched-after")],
    };
    expect(await conversation(response).match(input)).toEqual(response);
    const unconfirmed = pair("unmatched-before", "unmatched-after");
    for (const invalid of [
      { ...response, related: [pair("a2", "x2")] },
      { ...response, related: [unconfirmed, unconfirmed] },
      { ...response, related: [pair("outside", "x1")] },
      { ...response, uncertain: [unconfirmed] },
    ])
      await expect(conversation(invalid).match(input)).rejects.toThrow(
        "invalid related pair",
      );
  });
});

const largeEvidenceRequest = (offset: number) =>
  evidenceResponse(["large"], [], offset);
