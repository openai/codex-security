import { describe, expect, mock, spyOn, test } from "bun:test";
import { readdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { assessPluginFindings } from "../src/plugin-validation.js";
import {
  continuumProviderFromConfig,
  findingToOcsf,
  type ContinuumAwsLauncher,
} from "../src/continuum-validation-provider.js";
import {
  continuumTestRepository,
  creation,
  provider,
  recorded,
  registeredSource,
  requestBody,
  submissionTime,
  submittedFinding as finding,
  transport,
} from "./support/continuum-validation-fixtures.js";

const context = continuumTestRepository();

const launch = transport();
const source = recorded.environmentId;
const receipt = creation(finding.findingId, source);

describe("Continuum validation provider", () => {
  test("checks both new and saved finding IDs before polling", async () => {
    const invalid = creation("invalid-id", source);
    const aws = mock<ContinuumAwsLauncher>(async (op, args) =>
      op === "create-code-finding" ? invalid : launch(op, args),
    );
    const state = join(
      process.env["CODEX_SECURITY_STATE_DIR"]!,
      "continuum-submissions",
    );
    const receipts = async () =>
      (await readdir(state)).filter((name) => name.endsWith(".receipt.json"));
    const check = async () => {
      const result = await provider(aws).validate(finding, context);
      expect(result.record?.verdict).toBe("UNAVAILABLE");
      expect(result.record?.findingId).toBeUndefined();
      expect(aws.mock.calls.map(([op]) => op)).not.toContain(
        "get-code-finding",
      );
    };
    await check();
    expect(await receipts()).toHaveLength(0);

    const valid = await provider().validate(finding, context);
    expect(valid.record?.verdict).toBe("EXPLOITABLE");
    const [saved] = await receipts();
    await writeFile(
      join(state, saved!),
      JSON.stringify({ ...invalid, time: Date.parse(submissionTime) }),
    );
    aws.mockClear();
    await check();
    expect(aws.mock.calls.map(([op]) => op)).not.toContain(
      "create-code-finding",
    );
  });

  test.each(["createdIssueId", "mergedIntoIssueId", "duplicateOfIssueId"])(
    "requires a short ID for %s before recording or reading the issue",
    async (field) => {
      const aws = mock<ContinuumAwsLauncher>(async (op, args) => {
        const result = await launch(op, args);
        if (op === "get-code-finding")
          result[field] = field === "mergedIntoIssueId" ? 42 : "invalid-id";
        return result;
      });
      const result = await provider(aws).validate(finding, context);
      expect(result.record).toMatchObject({
        verdict: "UNAVAILABLE",
        issueUnlinked: true,
      });
      expect(result.record?.issueId).toBeUndefined();
      expect(aws.mock.calls.map(([op]) => op)).not.toContain("get-code-issue");
    },
  );

  test.each(["VALIDATION_EVIDENCE", "EVIDENCE"])(
    "checks the %s artifact ID before reading it",
    async (kind) => {
      const aws = mock<ContinuumAwsLauncher>(async (op, args) => {
        if (op === "list-code-issue-artifacts" && args.at(-1) === kind)
          return { items: [{ artifactId: " padded ", artifactType: kind }] };
        return launch(op, args);
      });
      const result = await provider(aws).validate(finding, context);
      expect(result.record?.verdict).toBe("UNAVAILABLE");
      const sent = aws.mock.calls.flatMap(([, args]) => args);
      expect(sent.some((arg) => arg.trim() === "padded")).toBe(false);
    },
  );

  test("a configured batch shares one deadline and rejects invalid inputs before AWS setup", async () => {
    const resolveHostPaths = mock(() => {
      throw new Error("Unexpected AWS setup");
    });
    const local = { ...context, resolveHostPaths };
    const p = continuumProviderFromConfig({
      environment_id: source,
      wait_minutes: 1.5,
    });
    using deadline = spyOn(AbortSignal, "timeout");
    expect(await p.validateBatch([], local)).toEqual([]);
    const results = await p.validateBatch(
      [
        { ...finding, summary: "a".repeat(65537) },
        { ...finding, summary: "📋".repeat(22000) },
        "plain input without a location",
      ],
      local,
    );
    expect(results[0]?.unavailable).toContain("65,536");
    expect(results[1]?.unavailable).toContain("256 KiB");
    expect(results[2]?.record).toMatchObject({
      itemId: "supplied-finding",
      invalidInput: true,
    });
    expect(deadline.mock.calls).toEqual([[90_000]]);
    expect(resolveHostPaths).not.toHaveBeenCalled();
  });

  test.each([
    ["findingArn", "another finding"],
    ["sourceFindingId", "another source finding"],
  ])(
    "rejects a different %s before reading the issue",
    async (field, error) => {
      const aws = mock<ContinuumAwsLauncher>(async (op, args) => {
        const result = await launch(op, args);
        if (op === "get-code-finding") result[field] = "foreign";
        return result;
      });
      const result = await provider(aws).validate(finding, context);
      expect(result.unavailable).toContain(error);
      expect(result.record?.verdict).toBe("UNAVAILABLE");
      expect(aws.mock.calls.map(([op]) => op)).not.toContain("get-code-issue");
    },
  );
  test("replays the exact document after a lost response and resumes from its receipt", async () => {
    const requests: string[] = [];
    let failPoll = true;
    const launcher: ContinuumAwsLauncher = async (op, args, signal) => {
      if (op === "create-code-finding") {
        requests.push(requestBody(args));
        if (requests.length === 1) throw new Error("receipt lost");
      }
      if (op === "get-code-finding" && failPoll)
        throw new Error("read interrupted");
      return launch(op, args, signal);
    };
    const at = (time: string) =>
      provider(launcher, { now: () => new Date(time) });
    const submittedAt = submissionTime;
    expect(
      (await at(submittedAt).validate(finding, context)).unavailable,
    ).toContain("receipt lost");
    const pending = await at("2026-11-14").validate(finding, context);
    expect(pending.record).toMatchObject({
      ...receipt,
      submittedAt,
      verdict: "UNAVAILABLE",
    });
    failPoll = false;
    const complete = await at("2026-11-15").validate(finding, context);
    expect(complete.record).toMatchObject({
      ...receipt,
      submittedAt,
      issueId: recorded.issueId,
      issueArn: recorded.issue.issueArn,
      verdict: "EXPLOITABLE",
      resultScope: "issue",
      freshness: { stale: false },
    });
    expect(requests).toHaveLength(2);
    expect(requests[1]).toBe(requests[0]);
    await at(submittedAt).validate(
      { ...finding, summary: "Revised claim" },
      context,
    );
    expect(JSON.parse(requests[2]!).clientToken).not.toBe(
      JSON.parse(requests[0]!).clientToken,
    );
  });

  test("sends only local method and summary on opt-in, and resumes each receipt", async () => {
    const validation = {
      method: "Query fixture A. ",
      summary: " Two rows.\nOne belongs to B.",
      evidenceRefs: ["private artifact"],
    };
    const input = { ...finding, validation, includeLocalValidation: true };
    const sent: unknown[] = [];
    const send: ContinuumAwsLauncher = (op, args, signal) => {
      if (op === "create-code-finding")
        sent.push(JSON.parse(requestBody(args)).ocsfDocument);
      return launch(op, args, signal);
    };
    for (const includeLocalValidation of [undefined, true, false, true]) {
      const p = provider(send, { includeLocalValidation });
      expect((await p.validate(input, context)).unavailable).toBeUndefined();
    }
    const summary =
      finding.summary +
      "\n\nCodex local validation method\n" +
      validation.method +
      "\n\nCodex local validation summary\n" +
      validation.summary;
    expect(sent).toMatchObject(
      [finding.summary, summary].map((message) => ({
        message,
        finding_info: { uid: finding.occurrenceId, desc: message },
        vulnerabilities: [{ desc: message }],
      })),
    );
    expect(JSON.stringify(sent[0])).not.toContain("fixture A");
    expect(JSON.stringify(sent)).not.toContain("private artifact");
  });

  test("checks enriched descriptions and UTF-8 document size before submission", () => {
    const convert = (summary: string) =>
      findingToOcsf(
        { ...finding, validation: { method: " ", summary } },
        new Date(0),
        true,
      );
    const prefix = finding.summary + "\n\nCodex local validation summary\n";
    const limit = "x".repeat(65_536 - prefix.length - 1) + "📋";
    expect(convert(limit)["message"]).toBe(prefix + limit);
    expect(() => convert(limit + "x")).toThrow("65,536");
    expect(() => convert("📋".repeat(22_000))).toThrow("256 KiB");
    expect(() => convert("\u0001".repeat(15_000))).toThrow("256 KiB");
  });

  test("concurrent senders share a receipt", async () => {
    const send = mock(launch);
    const results = await Promise.all(
      [provider(send), provider(send)].map((p) => p.validate(finding, context)),
    );
    expect(
      send.mock.calls.filter(([op]) => op === "create-code-finding"),
    ).toHaveLength(1);
    expect(results.map((r) => r.record?.verdict)).toEqual([
      "EXPLOITABLE",
      "EXPLOITABLE",
    ]);
  });

  test("rejects a different source before sending the finding", async () => {
    const aws = mock(launch);
    const p = provider(
      async (op, args, signal) =>
        registeredSource(op, source, "other/repo") ?? aws(op, args, signal),
    );
    const result = await p.validate(finding, context);
    expect(result.unavailable).toContain("does not match");
    expect(aws).not.toHaveBeenCalled();
  });
  test("keeps the issue link and full diagnostic when reading evidence fails", async () => {
    const message = `Command failed: aws continuum get-code-issue-artifact --artifact-id ${"a".repeat(180)}\nAccessDeniedException`;
    const p = provider(
      async (op, args) => {
        if (op === "get-code-issue-artifact") throw new Error(message);
        return launch(op, args);
      },
      { consoleBaseUrl: "https://console.example/continuum/" },
    );
    const result = await p.validate(finding, context);
    expect(result.record?.unavailable).toBe(message);
    expect(result.record?.issueUrl).toBe(
      `https://console.example/continuum/environments/${source}/code-vulnerabilities/issues/${recorded.issueId}?region=us-east-1`,
    );
  });
  test("a downstream discard has unknown match and keeps Codex severity", async () => {
    const result = await provider(async (op, args) => {
      const response = await launch(op, args);
      if (op === "get-code-finding")
        return {
          ...response,
          status: "DISCARDED",
          statusMessage: "Location not actionable",
        };
      return response;
    }).validate(finding, context);
    expect(result.record).toMatchObject({
      verdict: "DISCARDED",
      statusMessage: "Location not actionable",
      claimMatch: "unknown",
      severityAfter: "high",
    });
    expect(result.disposition).toBe("not_applicable");
    expect(result.record?.providerSeverity).toBeUndefined();
    expect(result.record?.freshness.validatedAt).toBeUndefined();
    expect(result.provenance.validatedAt).toBeUndefined();
    expect(result.report).toContain("Location not actionable");
    expect(result.report).not.toContain("validated at");
    expect(result.report).not.toContain("proved a related flaw");
  });

  const open = "DUPLICATE_OF_OPEN_ISSUE";
  const closed = "DUPLICATE_OF_CLOSED_ISSUE";
  const duplicate = { duplicateOfIssueId: recorded.issueId };
  const created = { createdIssueId: recorded.issueId };
  const merged = {
    mergedIntoIssueId: recorded.issueId,
    duplicateOfIssueId: "old",
  };
  test.each([
    ["DISCARDED", open, duplicate, "EXPLOITABLE", "reportable"],
    ["DISCARDED", closed, duplicate, "DISCARDED", "not_applicable"],
    ["NOT_PURSUED", open, duplicate, "NOT_PURSUED", "not_applicable"],
    ["DISCARDED", open, created, "UNAVAILABLE", "deferred"],
    ["DISCARDED", open, merged, "UNAVAILABLE", "deferred"],
  ] as const)(
    "a %s finding with reason %s and links %j has the verdict %s",
    async (status, discardReason, links, verdict, disposition) => {
      const fake = structuredClone(recorded);
      Object.assign(fake.findings[finding.findingId], {
        status,
        discardReason,
        createdIssueId: undefined,
        ...links,
      });
      fake.issue.findingIds = ["original"];
      const result = await provider(transport(fake)).validate(finding, context);
      expect(result.disposition).toBe(disposition);
      expect(result.record).toMatchObject({ verdict });
      if (disposition === "reportable")
        expect(result.record).toMatchObject({
          issueId: recorded.issueId,
          resultScope: "issue",
        });
      else if (disposition === "deferred")
        expect(result.record?.issueUnlinked).toBe(true);
      else expect(result.record?.issueId).toBeUndefined();
    },
  );

  test.each(["deadline", "abort"])("batch order on %s", async (stop) => {
    const caller = new AbortController();
    const waiting = ["1", "2", "3", "4"];
    const ids = [...waiting, finding.occurrenceId, "rejected"];
    const sent: string[] = [];
    const firstPoll = new Set<string>();
    let now = Date.parse(submissionTime);
    const p = provider(
      async (op, args) => {
        if (op === "create-code-finding") {
          const id = JSON.parse(requestBody(args)).ocsfDocument.finding_info
            .uid;
          sent.push(id);
          if (id === "rejected") throw new Error("Submission rejected");
          return id === finding.occurrenceId ? receipt : creation(id, source);
        }
        if (op === "get-code-finding") {
          if (sent.length !== ids.length)
            throw new Error("Started polling before sending every item");
          const id = args.at(-1)!;
          if (now === Date.parse(submissionTime)) firstPoll.add(id);
          if (waiting.includes(id))
            return { ...creation(id, source), status: "SUBMITTED" };
        }
        return launch(op, args);
      },
      {
        now: () => new Date(now),
        delay: async (_, signal) => {
          if (stop === "abort") {
            caller.abort(new Error("Cancelled by caller"));
            signal?.throwIfAborted();
          }
          now += 60000;
        },
      },
    );
    const inputs = ids.map((occurrenceId) => ({ ...finding, occurrenceId }));
    const run = p.validateBatch(inputs, { ...context, signal: caller.signal });
    inputs.reverse();
    const results = await run;
    expect(results.map((r) => r.record?.itemId)).toEqual(ids);
    expect(firstPoll).toEqual(new Set([...waiting, receipt.findingId]));
    for (const result of results.slice(0, 4))
      expect(result.unavailable).toContain(
        stop === "deadline" ? "timed out" : "Cancelled by caller",
      );
    expect(results[4]?.record?.verdict).toBe("EXPLOITABLE");
    expect(results[5]?.record?.unavailable).toBe("Submission rejected");
    expect(results[5]?.provenance.validatedAt).toBeUndefined();
  });

  test("retries a throttled submission after backoff", async () => {
    const requests: string[] = [];
    const delays: number[] = [];
    const p = provider(
      async (op, args) => {
        if (op === "create-code-finding") {
          requests.push(requestBody(args));
          if (requests.length === 1) throw new Error("ThrottlingException");
        }
        return launch(op, args);
      },
      {
        delay: async (ms) => {
          delays.push(ms);
        },
      },
    );
    expect((await p.validate(finding, context)).record?.verdict).toBe(
      "EXPLOITABLE",
    );
    expect(delays).toEqual([1000]);
    expect(requests[1]).toBe(requests[0]);
  });
  test("only retries the pending receipt alongside permanent local input errors", async () => {
    const aws = mock(launch);
    let polls = 0;
    const p = provider(async (op, args, signal) => {
      if (op === "get-code-finding" && ++polls === 1)
        throw new Error("read interrupted");
      return aws(op, args, signal);
    });
    const inputs = [
      { occurrenceId: "no_location" },
      { ...finding, occurrenceId: "oversize", summary: "x".repeat(65_537) },
      finding,
    ];
    const batches: unknown[] = [];
    const resolve = () => ({
      name: p.name,
      version: p.version,
      validate: p.validate.bind(p),
      validateBatch: (items: Parameters<typeof p.validateBatch>[0]) => {
        batches.push(items);
        return p.validateBatch(items, context);
      },
    });
    const config = { provider: "continuum" };
    const first = await assessPluginFindings(config, inputs, context, resolve);
    expect(first.retry).not.toBeNull();
    const next = await assessPluginFindings(
      config,
      inputs,
      context,
      resolve,
      first.retry!,
    );
    expect(batches).toEqual([inputs, [finding]]);
    expect(next.status).toBe("incomplete");
    expect(next.retry).toBeNull();
    for (const item of next.records.items.slice(0, 2)) {
      expect(item.invalidInput).toBe(true);
      expect(item.terminalStatus).toBeUndefined();
      expect(item.unavailable).toContain("No upload attempted");
    }
    expect(next.records.items[2]?.verdict).toBe("EXPLOITABLE");
    expect(
      aws.mock.calls.filter(([op]) => op === "create-code-finding"),
    ).toHaveLength(1);
  });

  test("orders sink before its source and preserves CWE and severity in OCSF", () => {
    const code = findingToOcsf({
      ...finding,
      taxonomy: { cwe: ["CWE-639"] },
      codeEvidence: [
        { path: "src/init.ts", startLine: 3, role: "constructor" },
        { path: "src/route.ts", startLine: 10, role: "source" },
        { path: "src/store.ts", startLine: 40, endLine: 42, role: "sink" },
      ],
    });
    expect(code).toMatchObject({
      class_uid: 2002,
      severity_id: 4,
      finding_info: { uid: finding.occurrenceId },
      vulnerabilities: [
        {
          cwe: { uid: "CWE-639" },
          affected_code: [
            { file: { path: "src/store.ts" }, start_line: 40, end_line: 42 },
            { file: { path: "src/init.ts" }, start_line: 3, end_line: 3 },
            { file: { path: "src/route.ts" }, start_line: 10, end_line: 10 },
          ],
        },
      ],
    });
    expect(
      findingToOcsf({
        id: "supplied",
        location: "src/input.ts:7-9",
        severity: "constructor",
      }),
    ).toMatchObject({
      severity_id: 0,
      vulnerabilities: [
        {
          advisory: { uid: "supplied" },
          affected_code: [
            { file: { path: "src/input.ts" }, start_line: 7, end_line: 9 },
          ],
        },
      ],
    });
  });
});
