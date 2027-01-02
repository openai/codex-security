import { afterEach, expect, mock, test } from "bun:test";
import { hash } from "node:crypto";
import { realpath } from "node:fs/promises";
import { join } from "node:path";
import { validationSummary } from "../src/validation-provider-report.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import {
  ValidationProviderSettingsSchema,
  type ValidationProviderSettings,
} from "../src/scan-settings.js";
import {
  findingToTenzaiLead,
  TenzaiValidationProvider,
  type TenzaiValidationContext,
  type TenzaiValidationOptions,
} from "../src/tenzai-validation-provider.js";
import {
  retryableAssessment,
  supplementalValidationStatus,
} from "../src/validation-provider.js";

const target = "https://staging.example.test/";
const token = { TENZAI_SERVICE_ACCOUNT_TOKEN: "synthetic" };
const org = "50000000-0000-4000-8000-000000000001";
const appId = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const consoleApp = "5C2goB0vVRsXMguFbVunOA";
const settings = { target_url: target, application_id: appId };
const temporaryDirectory = useTestDirectory(afterEach, "tenzai-");

function finding(index = 1) {
  const id = String(index).padStart(24, "0");
  return {
    findingId: `csf_${id}`,
    occurrenceId: `occ_${id}`,
    title: `Synthetic flaw ${index}`,
    summary: "A caller can read another account's record.",
    severity: { level: "high" as const },
    taxonomy: { category: "broken access control", cwe: ["CWE-639"] },
    attackPath: {
      summary: "Request another account's record by its identifier.",
      reachability: {
        attacker: "Authenticated customer",
        entrypoint: "GET /api/records/:id",
      },
    },
    locations: [{ path: "app/records.rb", startLine: 12, endLine: 20 }],
    codeEvidence: [
      {
        id: "code-1",
        label: "Read record",
        path: "app/records.rb",
        startLine: 12,
        code: "Record.find(params[:id])",
        explanation: "No ownership check.",
      },
    ],
    remediationTests: ["Reject cross-account reads."],
  };
}

interface TestState {
  status: string;
  message?: string;
  metadata?: Record<string, unknown>;
  profile?: Record<string, unknown>;
  leadPages?: number;
  findingPages?: number;
  lead?: Record<string, unknown>;
  finding?: Record<string, unknown>;
}

const confirmed = {
  status: "SUCCESS",
  lead: { status: "MATERIALIZED" },
  finding: {
    displayId: "FIND-1",
    severity: "MEDIUM",
    applicationFindingId: "cccccccc-bbbb-4ccc-8ddd-eeeeeeeeeeee",
  },
};
const blockedTest = {
  status: "ERROR",
  lead: { status: "BLOCKED", closedReason: "Missing login credentials" },
};

async function readTest(id: string, state: TestState) {
  return Response.json({
    id,
    applicationId: appId,
    status: { type: state.status, message: state.message ?? null },
    completedAt: "2026-01-02T03:04:05Z",
    ...state.metadata,
  });
}

function tenzai(outcome: TestState) {
  const tests = new Map<string, TestState>();
  const read = mock(readTest);
  const accept = ({ profileConfig }: { profileConfig: object }) => {
    const id = `00000000-0000-4000-8000-${String(tests.size + 1).padStart(12, "0")}`;
    tests.set(id, {
      ...outcome,
      metadata: {
        profileConfig: { ...profileConfig, ...outcome.profile },
        ...outcome.metadata,
      },
    });
    return Response.json({ id }, { status: 201 });
  };
  const post = mock(accept);
  const fetch = mock(async (url: URL, init: RequestInit) => {
    if (new Headers(init.headers).get("authorization") !== "Bearer synthetic")
      return new Response(null, { status: 401 });
    if (
      init.method === "POST" &&
      url.pathname === `/v1/applications/${appId}/tests`
    )
      return post(JSON.parse(String(init.body)));
    const [, id, resource] =
      /^\/v1\/tests\/([^/]+)(?:\/(leads|findings))?$/u.exec(url.pathname) ?? [];
    const state = id && tests.get(id);
    if (!state) return new Response(null, { status: 404 });
    if (!resource) return read(id, state);
    const leadId = "40000000-0000-4000-8000-000000000001";
    const isLead = resource === "leads";
    const item = isLead ? state.lead : state.finding;
    const ids = isLead
      ? { id: leadId }
      : { id: "10000000-0000-4000-8000-000000000001", appId, leadId };
    return Response.json({
      total: item ? 1 : 0,
      pages: isLead ? state.leadPages : state.findingPages,
      items: item ? [{ ...ids, testId: id, ...item }] : [],
    });
  });
  return { fetch, tests, read, post, accept };
}

type FixtureOptions = Partial<ValidationProviderSettings["tenzai"]> &
  Pick<TenzaiValidationOptions, "environment" | "stateDirectory">;

async function fixture(
  outcome: TestState = confirmed,
  options: FixtureOptions = {},
) {
  const service = tenzai(outcome);
  const state = await temporaryDirectory();
  let clock = Date.parse("2026-01-01T00:00:00Z");
  const checked: string[] = [];
  const context: TenzaiValidationContext = {
    repositoryPath: await temporaryDirectory(),
    checkOccurrence: async (_, id) => {
      checked.push(id);
    },
  };
  function open(changes?: FixtureOptions) {
    const {
      environment = token,
      stateDirectory,
      ...config
    } = { ...options, ...changes };
    return new TenzaiValidationProvider(
      { ...settings, ...config },
      {
        environment: { ...environment, CODEX_SECURITY_STATE_DIR: state },
        stateDirectory,
        fetch: service.fetch,
        now: () => new Date(clock),
        delay: async (ms) => {
          clock += ms;
        },
      },
    );
  }
  const provider = open();
  const validate = (overrides?: Partial<TenzaiValidationContext>) =>
    provider.validate(finding(), { ...context, ...overrides });
  const batch = (
    items: Parameters<typeof provider.validateBatch>[0],
    overrides?: Partial<TenzaiValidationContext>,
  ) => provider.validateBatch(items, { ...context, ...overrides });
  return { ...service, provider, open, context, checked, validate, batch };
}

test("a confirmed test is reportable and keeps the Codex severity", async () => {
  const { post, open, context, validate } = await fixture(confirmed, {
    application_id: consoleApp,
  });
  const assessment = await validate();

  expect(assessment.disposition).toBe("reportable");
  expect(assessment.record).toMatchObject({
    itemId: finding().occurrenceId,
    verdict: "CONFIRMED",
    terminalStatus: "SUCCESS",
    severityBefore: "high",
    severityAfter: "high",
    providerSeverity: "medium",
    issueId: "FIND-1",
    issueUrl: `https://app.tenzai.io/apps/${consoleApp}/findings/6ES1loAndtpN4sJpducnxm`,
    resultScope: "finding",
    claimMatch: "unknown",
  });
  expect(assessment.record?.reachableFromAttacker).toBeUndefined();
  const summary = validationSummary([assessment]);
  expect(summary).toContain("Verdict: CONFIRMED");
  expect(summary).not.toContain("Issue reachability");
  const other = open({ application_id: appId.toUpperCase() });
  expect((await other.validate(finding(), context)).disposition).toBe(
    "reportable",
  );
  expect(post).toHaveBeenCalledTimes(1);
  const [body] = post.mock.calls[0]!;
  // Check the original payload before Bun applies asymmetric matchers.
  expect(JSON.stringify(body)).not.toContain("Record.find");
  expect(body.profileConfig).toMatchObject({
    profile: "EXTERNAL_LEAD",
    alertId: "csf_000000000000000000000001",
    title: "Synthetic flaw 1",
    category: "broken access control",
    target,
    severity: "high",
    cwe: "CWE-639",
    description: expect.stringContaining("Entry point: GET /api/records/:id"),
    supportingEvidence: expect.stringContaining("app/records.rb:12-20"),
  });
});

test("free-text root cause and reachability survive lead conversion", () => {
  const lead = findingToTenzaiLead(
    {
      ...finding(),
      rootCause: "Missing check",
      attackPath: {
        reachability: "Public route",
        preconditions: ["Logged in"],
      },
    },
    target,
  );
  for (const value of ["Missing check", "Public route", "Logged in"])
    expect(lead.description).toContain(value);
});

test("truncation respects Tenzai field limits and preserves surrogate pairs", () => {
  const title = "a".repeat(198) + "🔐";
  expect(findingToTenzaiLead({ ...finding(), title }, target).title).toBe(
    title,
  );
  const lead = findingToTenzaiLead(
    { ...finding(), title: title + "!", summary: "s".repeat(9000) },
    target,
  );
  expect(lead.title).toBe("a".repeat(198) + "…");
  expect(lead.description).toHaveLength(4000);
});

test.each([
  ["INVALIDATED", "suppressed", "REFUTED"],
  ["UNCONFIRMED", "not_applicable", "NOT_EXPLOITED"],
] as const)(
  "a lead closed as %s is %s with Tenzai's reason",
  async (status, disposition, verdict) => {
    const closedReason = "Forged tokens were rejected with 401.";
    const { validate } = await fixture({
      status: "SUCCESS",
      lead: { status, closedReason },
    });
    const assessment = await validate();
    expect(assessment.disposition).toBe(disposition);
    expect(assessment.record).toMatchObject({
      verdict,
      reasons: [{ basis: "RUNTIME", reason: closedReason }],
      issueUrl: `https://app.tenzai.io/apps/${consoleApp}/tests/000000001VgEh72lXvTXkH`,
    });
    expect(retryableAssessment(assessment)).toBe(false);
  },
);

const api = "https://tenzai.example.test";
const consoleUrl = "https://console.example.test";
test.each([
  [api, consoleUrl, consoleUrl],
  [api, undefined, undefined],
  [
    "https://eu.api.tenzai.example.test",
    undefined,
    "https://eu.tenzai.example.test",
  ],
] as const)(
  "scope requests to the organization on %s with console override %s",
  async (api, console_base_url, expected) => {
    const { fetch, validate } = await fixture(confirmed, {
      console_base_url,
      environment: { ...token, TENZAI_API_URL: api, TENZAI_ORG_ID: org },
    });
    const { record } = await validate();
    for (const [url] of fetch.mock.calls) {
      expect(url.origin).toBe(api);
      expect(url.searchParams.get("org_id")).toBe(org);
    }
    expect(record?.verdict).toBe("CONFIRMED");
    expect(record?.issueUrl && new URL(record.issueUrl).origin).toBe(expected);
  },
);

test("a running test can resume after the deadline with an empty organization ID", async () => {
  const stateDirectory = await temporaryDirectory();
  const first = await fixture(
    { status: "INPROGRESS" },
    { wait_minutes: 5, stateDirectory },
  );
  const pending = await first.validate();

  expect(pending.disposition).toBe("deferred");
  expect(pending.record?.verdict).toBe("UNAVAILABLE");
  expect(pending.unavailable).toContain("still running");
  expect(retryableAssessment(pending)).toBe(true);
  expect(supplementalValidationStatus(first.provider, [pending])).toBe(
    "incomplete",
  );

  const id = pending.record!.findingId!;
  expect(id).toBe(pending.provenance.referenceId!);
  // Keep the original receipt key so upgrading never creates a second paid test.
  const repository = await realpath(first.context.repositoryPath);
  const lead = findingToTenzaiLead(finding(), target);
  const origin = "https://api.tenzai.io";
  const identity = [origin, appId, repository, finding().occurrenceId, lead];
  const key = hash("sha256", JSON.stringify(identity));
  const file = join(
    stateDirectory,
    "tenzai-submissions",
    key + ".receipt.json",
  );
  expect(await Bun.file(file).json()).toMatchObject({ testId: id });
  first.tests.set(id, confirmed);
  const second = first.open({ environment: { ...token, TENZAI_ORG_ID: "" } });
  const resumed = await second.validate(finding(), first.context);
  expect(resumed.disposition).toBe("reportable");
  expect(resumed.provenance.referenceId).toBe(id);
  expect(first.post).toHaveBeenCalledTimes(1);
});

test("a paused test keeps its receipt and is polled again", async () => {
  const { post, read, tests, validate } = await fixture(
    { status: "PAUSED" },
    { wait_minutes: 2 },
  );
  const paused = await validate();
  expect(paused.unavailable).toContain("still running");
  expect(read.mock.calls.length).toBeGreaterThan(1);
  tests.set(paused.provenance.referenceId!, confirmed);
  expect((await validate()).disposition).toBe("reportable");
  expect(post).toHaveBeenCalledTimes(1);
});

test("a terminated test can be replaced", async () => {
  const { post, validate } = await fixture({
    status: "TERMINATED",
    metadata: { completedAt: null },
  });
  const terminated = await validate();
  expect(terminated.record).toMatchObject({
    restartRequired: true,
    verdict: "INCONCLUSIVE",
    terminalStatus: "TERMINATED",
  });
  const id = terminated.provenance.referenceId!;
  expect((await validate()).provenance.referenceId).toBe(id);
  expect(post).toHaveBeenCalledTimes(1);
  await validate(selection(id));
  expect(post).toHaveBeenCalledTimes(2);
});

test.each([
  [[503, 502], "reportable", 3],
  [[503, 503, 503], "deferred", 3],
  [[403], "deferred", 1],
] as const)(
  "retries transient reads %j until the deadline",
  async (failures, disposition, reads) => {
    const { read, validate } = await fixture(confirmed, { wait_minutes: 3 });
    for (const status of failures)
      read.mockResolvedValueOnce(new Response(null, { status }));
    const assessment = await validate();
    expect(assessment.disposition).toBe(disposition);
    expect(assessment.record?.findingId).toBeDefined();
    if (disposition === "deferred")
      expect(assessment.unavailable).toContain(`HTTP ${failures[0]}`);
    expect(read).toHaveBeenCalledTimes(reads);
  },
);

test("a rejected test start is reported per finding with Tenzai's answer", async () => {
  const { tests, batch } = await fixture(confirmed, {
    environment: { TENZAI_SERVICE_ACCOUNT_TOKEN: "revoked" },
  });
  const items = [finding(1), finding(2)];
  const assessments = await batch(items);
  for (const [index, item] of assessments.entries()) {
    expect(item.record?.itemId).toBe(items[index]!.occurrenceId);
    expect(item.record?.unavailable).toContain("HTTP 401");
    expect(retryableAssessment(item)).toBe(true);
  }
  expect(tests.size).toBe(0);
});

test("a rate-limited POST with broken diagnostics retries only on the next invocation", async () => {
  const { post, validate } = await fixture();
  const body = new ReadableStream({
    start(controller) {
      controller.error(new Error("stream interrupted"));
    },
  });
  post.mockReturnValueOnce(
    new Response(body, {
      status: 429,
      headers: { "retry-after": "0" },
    }),
  );
  const first = await validate();
  expect(first.unavailable).toContain("HTTP 429");
  expect(first.unavailable).toContain("stream interrupted");
  expect(post).toHaveBeenCalledTimes(1);
  expect((await validate()).disposition).toBe("reportable");
  expect(post).toHaveBeenCalledTimes(2);
});

test("malformed location or preconditions never start a paid test", async () => {
  const { batch, post } = await fixture();
  const records = [
    { locations: [{ path: "file.ts" }] },
    { locations: [{ path: "file.ts", startLine: 3, endLine: 2 }] },
    { locations: [{ path: "  ", startLine: 1 }] },
    { attackPath: { preconditions: "login" } },
    { attackPath: { preconditions: null } },
    { attackPath: { reachability: { preconditions: null } } },
  ].map((fields) => ({ ...finding(), ...fields }));
  // @ts-expect-error JavaScript callers can supply malformed evidence.
  const results = await batch(records);
  expect(post).not.toHaveBeenCalled();
  expect(results).toHaveLength(records.length);
  for (const result of results) expect(result.record?.invalidInput).toBe(true);
});

test("a finding without an identity starts no test", async () => {
  const { batch, post } = await fixture();

  const [text, valid] = await batch(["Possible SQL injection", finding()]);

  expect(text).toMatchObject({
    disposition: "deferred",
    record: { invalidInput: true },
  });
  expect(retryableAssessment(text!)).toBe(false);
  expect(valid!.disposition).toBe("reportable");
  expect(post).toHaveBeenCalledTimes(1);
});

test("withdrawal after the first submission blocks the rest, but permits receipt polls", async () => {
  const { batch, post } = await fixture();
  const items = [
    finding(),
    { ...finding(), occurrenceId: finding(2).occurrenceId },
  ];
  const checked: Partial<TenzaiValidationContext> = {
    checkOccurrence: async (_, itemId) => {
      if (itemId !== items[0]!.occurrenceId || post.mock.calls.length)
        throw Error("grant withdrawn");
    },
  };
  for (let i = 0; i < 2; i++) {
    const [first, second] = await batch(items, checked);
    expect(first?.disposition).toBe("reportable");
    expect(second?.unavailable).toContain("grant withdrawn");
    expect(post).toHaveBeenCalledTimes(1);
  }
  await batch(items);
  expect(post).toHaveBeenCalledTimes(2);
});

test("a missing token is reported before any request", async () => {
  const { fetch, validate } = await fixture(confirmed, { environment: {} });
  const assessment = await validate();
  expect(assessment.record?.unavailable).toContain(
    "TENZAI_SERVICE_ACCOUNT_TOKEN",
  );
  expect(fetch).not.toHaveBeenCalled();
});

test("new tests require the host to authorize the selected occurrence", async () => {
  const { checked, fetch, validate } = await fixture({
    status: "FAILED",
    message: "Login failed",
    metadata: { completedAt: null },
  });
  const refused = await validate({
    checkOccurrence: undefined,
    checkSubmissionTarget: async () => {},
  });
  expect(refused.disposition).toBe("deferred");
  const unselected = await validate({ selectedOccurrences: new Map() });
  expect(unselected.disposition).toBe("deferred");
  expect(fetch).not.toHaveBeenCalled();
  const accepted = await validate(selection());
  expect(checked).toEqual([finding().occurrenceId]);
  expect(accepted.record?.restartRequired).toBe(true);
  expect(accepted.report).toContain("Login failed");
});

test.each([
  { token: "tza_secret" },
  { api_url: "https://tenzai.example.test" },
])("project settings cannot specify %j", (setting) => {
  const tenzai = { ...settings, ...setting };
  expect(() =>
    ValidationProviderSettingsSchema.parse({ provider: "tenzai", tenzai }),
  ).toThrow();
});

const invalidated = { status: "SUCCESS", lead: { status: "INVALIDATED" } };
const inconsistentEvidence: [string, TestState, boolean?][] = [
  ["zero lead pages", { ...confirmed, leadPages: 0 }],
  ["zero pages for a refutation", { ...invalidated, leadPages: 0 }],
  ["zero finding pages", { ...confirmed, findingPages: 0 }],
  ["different rule", { ...confirmed, profile: { ruleId: "unrelated.rule" } }],
  ["different title", { ...confirmed, profile: { title: "Other claim" } }],
  [
    "different path",
    { ...confirmed, profile: { supportingEvidence: "elsewhere.rb" } },
  ],
  ["different attack", { ...invalidated, profile: { description: "other" } }],
  ["unfinished lead", { status: "FAILED", lead: { status: "IN_PROGRESS" } }],
  ["invalid completion time", { ...blockedTest, metadata: { completedAt: 0 } }],
  [
    "other target",
    { ...blockedTest, profile: { target: "https://other.test" } },
  ],
  ["other test", { ...confirmed, metadata: { id: appId } }],
  ["other app", { ...confirmed, metadata: { applicationId: "other" } }],
  ["missing status", { ...confirmed, metadata: { status: null } }],
  ["missing completion", { ...confirmed, metadata: { completedAt: null } }],
  [
    "other alert",
    { ...confirmed, lead: { ...confirmed.lead, alertId: "other" } },
  ],
  [
    "stale completion",
    { ...confirmed, metadata: { completedAt: "2020-01-01T00:00:00Z" } },
    true,
  ],
  ["finding from another test", { ...confirmed, finding: { testId: appId } }],
  ["finding from another lead", { ...confirmed, finding: { leadId: appId } }],
  ["finding from another app", { ...confirmed, finding: { appId: "other" } }],
  ["missing finding", { ...confirmed, finding: undefined }],
  ["finding on refuted lead", { ...confirmed, ...invalidated }],
  [
    "refutation without test ID",
    { ...invalidated, lead: { ...invalidated.lead, testId: undefined } },
  ],
];
test.each(inconsistentEvidence)(
  "retain the receipt without a verdict for %s",
  async (_, state, stale = false) => {
    const { post, validate } = await fixture(state);
    const first = await validate();
    const id = first.provenance.referenceId!;
    expect(id).toBeDefined();
    const retried = await validate(selection(id));
    expect(retried.provenance.referenceId).toBe(id);
    for (const result of [first, retried]) {
      expect(result.disposition).toBe("deferred");
      expect(result.record?.verdict).toBe("UNAVAILABLE");
      expect(result.record?.restartRequired).toBeUndefined();
      expect(result.record!.freshness.stale).toBe(stale);
    }
    expect(post).toHaveBeenCalledTimes(1);
  },
);

test("a lost POST response blocks another paid submission", async () => {
  const { post, accept, validate } = await fixture();
  post.mockImplementationOnce((body) => {
    accept(body);
    throw new TypeError("connection lost");
  });
  const first = await validate();
  expect(first.unavailable).toContain("connection lost");
  expect(first.unavailable).toContain("may have accepted");
  const result = await validate();
  expect(result.unavailable).toContain("may have accepted");
  expect(post).toHaveBeenCalledTimes(1);
});

function selection(testId?: string) {
  return {
    selectedOccurrences: new Map<string, string | undefined>([
      [finding().occurrenceId, testId],
    ]),
  };
}

test("a blocked test explains the problem and only the exact approval permits replacement", async () => {
  const { checked, post, validate } = await fixture(blockedTest);
  const blocked = await validate();
  const id = blocked.provenance.referenceId!;
  expect(blocked.record).toMatchObject({
    restartRequired: true,
    verdict: "INCONCLUSIVE",
  });
  expect(blocked.report).toContain("Missing login credentials");
  expect(blocked.report).toContain(`${finding().occurrenceId}@${id}`);
  const { selectedOccurrences } = selection();
  const poll = validate({ selectedOccurrences });
  selectedOccurrences.set(finding().occurrenceId, id);
  expect((await poll).provenance.referenceId).toBe(id);
  expect(checked).toEqual([finding().occurrenceId]);
  await validate({ selectedOccurrences });
  expect(checked).toEqual([finding().occurrenceId, finding().occurrenceId]);
  expect(post).toHaveBeenCalledTimes(2);
});

test.each([
  ["suppressed", invalidated],
  ["deferred", { ...confirmed, finding: { leadId: appId } }],
] as const)(
  "refresh before restarting a test now marked %s",
  async (disposition, refreshed) => {
    const { post, tests, validate } = await fixture(blockedTest);
    const blocked = await validate();
    expect(blocked.record?.restartRequired).toBe(true);
    const id = blocked.provenance.referenceId!;
    tests.set(id, refreshed);
    const result = await validate(selection(id));
    expect(post).toHaveBeenCalledTimes(1);
    expect(result.disposition).toBe(disposition);
    expect(result.provenance.referenceId).toBe(id);
    expect(result.record?.restartRequired).toBeUndefined();
  },
);

test.each(["permission", "rejection"])(
  "retains the failed receipt after a replacement %s failure",
  async (cause) => {
    const { post, validate } = await fixture(blockedTest);
    const initial = await validate();
    if (cause === "rejection")
      post.mockReturnValueOnce(new Response("rejected", { status: 403 }));
    const replacement = await validate({
      ...selection(initial.provenance.referenceId!),
      checkOccurrence: async () => {
        if (cause === "permission") throw new Error("withdrawn");
      },
    });
    expect(replacement.unavailable).toContain(
      cause === "permission" ? "withdrawn" : "rejected",
    );
    const resumed = await validate();
    expect(resumed.record).toMatchObject({
      findingId: initial.record!.findingId,
      restartRequired: true,
    });
    expect(post).toHaveBeenCalledTimes(cause === "permission" ? 1 : 2);
  },
);

test.each([
  { console_base_url: target + "path" },
  { target_url: "" },
  { target_url: "https://user@example.test/" },
  { application_id: "TEST-MTFA" },
])("reject invalid destination %j before submission", (change) => {
  expect(
    () => new TenzaiValidationProvider({ ...settings, ...change }),
  ).toThrow();
});

test("an interrupted retry can resume, but the same approval cannot replace its successor", async () => {
  const { read, tests, validate } = await fixture(blockedTest);
  const original = await validate();
  const { selectedOccurrences } = selection(original.provenance.referenceId!);
  const controller = new AbortController();
  read.mockImplementationOnce(async () => {
    controller.abort(new Error("Retry canceled"));
    throw controller.signal.reason;
  });
  await expect(
    validate({ selectedOccurrences, signal: controller.signal }),
  ).rejects.toThrow("Retry canceled");
  expect(tests.size).toBe(1);

  const replacement = await validate({ selectedOccurrences });
  expect(replacement.record?.restartRequired).toBe(true);
  expect(replacement.provenance.referenceId).not.toBe(
    original.provenance.referenceId,
  );
  await validate({ selectedOccurrences });
  expect(tests.size).toBe(2);
  expect((await validate()).provenance.referenceId).toBe(
    replacement.provenance.referenceId,
  );
});

test.each(["organization", "state directory"])(
  "a retry after changing the %s cannot start or poll a test",
  async (change) => {
    const { fetch, open, context, validate } = await fixture(blockedTest);
    const original = await validate();
    expect(original.record?.restartRequired).toBe(true);
    fetch.mockClear();
    const provider = open(
      change === "organization"
        ? { environment: { ...token, TENZAI_ORG_ID: org } }
        : { stateDirectory: await temporaryDirectory() },
    );
    const result = await provider.validate(finding(), {
      ...context,
      ...selection(original.provenance.referenceId!),
    });
    expect(result.disposition).toBe("deferred");
    expect(fetch).not.toHaveBeenCalled();
  },
);

test("cancellation just before a POST leaves no uncertain receipt", async () => {
  const { fetch, validate } = await fixture();
  const controller = new AbortController();
  await expect(
    validate({
      signal: controller.signal,
      checkOccurrence: async () =>
        controller.abort(new Error("Stop before upload")),
    }),
  ).rejects.toThrow("Stop before upload");
  expect(fetch).not.toHaveBeenCalled();
  expect((await validate()).disposition).toBe("reportable");
});

test("canceling after acceptance preserves the receipt and skips untouched claims", async () => {
  const { post, accept, batch, validate, tests } = await fixture();
  const controller = new AbortController();
  post.mockImplementationOnce((body) => {
    const response = accept(body);
    controller.abort(new Error("Batch canceled"));
    return response;
  });
  await expect(
    batch([finding(), finding(2)], { signal: controller.signal }),
  ).rejects.toThrow("Batch canceled");
  expect((await validate()).disposition).toBe("reportable");
  expect(tests.size).toBe(1);
});

test("a paid batch keeps its selected claims and their identities during upload", async () => {
  const selected = [finding(1), finding(2)];
  const { batch, post } = await fixture();
  const results = await batch(selected, {
    checkOccurrence: async () => {
      Object.assign(selected[1]!, finding(3));
    },
  });
  expect(post.mock.calls[1]![0]).toMatchObject({
    profileConfig: { alertId: finding(2).findingId },
  });
  expect(results[1]).toMatchObject({
    record: { itemId: finding(2).occurrenceId },
    disposition: "reportable",
  });
});

test("a batch retry cannot replace a blocked test created by a concurrent retry", async () => {
  const { post, batch, validate } = await fixture(blockedTest);
  const approved = selection((await validate()).provenance.referenceId!);
  approved.selectedOccurrences.set(finding(2).occurrenceId, undefined);
  let replacement: string | undefined;
  const results = await batch([finding(2), finding()], {
    ...approved,
    async checkOccurrence() {
      if (!replacement)
        replacement = (await validate(approved)).provenance.referenceId;
    },
  });
  expect(results[1]?.provenance.referenceId).toBe(replacement);
  expect(post).toHaveBeenCalledTimes(3);
});

test.each(["poll", "refresh"])(
  "a later replacement invalidates the batch's earlier %s",
  async (mode) => {
    const { read, tests, batch, validate } = await fixture(blockedTest);
    const original = (await validate()).provenance.referenceId!;
    const approved = selection(original);
    approved.selectedOccurrences.set(finding(2).occurrenceId, undefined);
    tests.set(original, invalidated);
    // Replace the first receipt while the batch polls the second test.
    read.mockImplementation(async (id, state) => {
      if (id !== original && tests.size === 2) {
        tests.set(original, blockedTest);
        await validate(approved);
      }
      return readTest(id, state);
    });
    const [first, second] = await batch(
      [finding(), finding(2)],
      mode === "refresh" ? approved : undefined,
    );
    expect(first?.unavailable).toContain("replaced");
    expect(first?.record?.restartRequired).toBeUndefined();
    expect(second?.record?.restartRequired).toBe(true);
    expect(tests.size).toBe(3);
  },
);
