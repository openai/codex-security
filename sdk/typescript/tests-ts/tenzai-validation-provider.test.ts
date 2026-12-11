import { afterEach, expect, test } from "bun:test";
import { readdir } from "node:fs/promises";
import { join } from "node:path";
import { createApiTestFixtures } from "./support/temporary-directories.js";
import { assessPluginFindings } from "../src/plugin-validation.js";
import { ValidationProviderSettingsSchema } from "../src/scan-settings.js";
import {
  findingToTenzaiLead,
  TenzaiValidationProvider,
} from "../src/tenzai-validation-provider.js";
import {
  type ValidationProviderContext,
  retryableAssessment,
  supplementalValidationStatus,
} from "../src/validation-provider.js";
import { validationProviderFromConfiguration } from "../src/validation-providers.js";

const target = "https://staging.example.test/";
const appId = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const { temporaryDirectory, cleanup } = createApiTestFixtures("tenzai-");
afterEach(cleanup);

function finding(index = 1) {
  return {
    findingId: `csf_${String(index).padStart(24, "0")}`,
    occurrenceId: `occ_${String(index).padStart(24, "0")}`,
    title: `Synthetic flaw ${index}`,
    summary: "A caller can read another account's record.",
    severity: { level: "high" },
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
      { path: "app/records.rb", code: "Record.find(params[:id])" },
    ],
    remediationTests: ["Reject cross-account reads."],
  };
}

interface TestState {
  status: string;
  message?: string;
  metadata?: Record<string, unknown>;
  leadPages?: number;
  findingPages?: number;
  lead?: Record<string, unknown>;
  finding?: Record<string, unknown>;
}

/** A synthetic Tenzai API holding applications and the tests started in them. */
function tenzai(
  options: {
    outcome?: (lead: Record<string, unknown>) => TestState;
    /** HTTP statuses returned, in order, before a Test can be read. */
    readFailures?: number[];
  } = {},
) {
  const tests = new Map<
    string,
    TestState & { lead: Record<string, unknown> }
  >();
  const calls: { method: string; path: string; body?: unknown }[] = [];
  const outcome =
    options.outcome ??
    (() => ({
      status: "SUCCESS",
      lead: { status: "MATERIALIZED" },
      finding: {
        displayId: "FIND-1",
        severity: "MEDIUM",
        applicationFindingId: "cccccccc-bbbb-4ccc-8ddd-eeeeeeeeeeee",
      },
    }));
  const readFailures = [...(options.readFailures ?? [])];
  const fetch = async (url: URL, init: RequestInit) => {
    const method = init.method ?? "GET";
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, path: url.pathname + url.search, body });
    if (new Headers(init.headers).get("authorization") !== "Bearer synthetic")
      return new Response("{}", { status: 401 });
    const started = /^\/v1\/applications\/([^/]+)\/tests$/u.exec(url.pathname);
    if (method === "POST" && started) {
      const id = `00000000-0000-4000-8000-${String(tests.size + 1).padStart(12, "0")}`;
      const state = outcome(body.profileConfig);
      tests.set(id, { ...state, lead: { ...state.lead, request: body } });
      return Response.json({ id }, { status: 201 });
    }
    const read = /^\/v1\/tests\/([^/]+)(\/leads|\/findings)?$/u.exec(
      url.pathname,
    );
    const state = read && tests.get(read[1]!);
    if (!state) return new Response("{}", { status: 404 });
    if (!read![2] && readFailures.length)
      return new Response("{}", { status: readFailures.shift()! });
    const testId = read![1]!;
    const leadId = "40000000-0000-4000-8000-000000000001";
    if (read![2] === "/leads")
      return Response.json({
        total: 1,
        pages: state.leadPages,
        items: [{ id: leadId, testId, ...state.lead }],
      });
    if (read![2] === "/findings")
      return Response.json({
        total: state.finding ? 1 : 0,
        pages: state.findingPages,
        items: state.finding
          ? [
              {
                id: "10000000-0000-4000-8000-000000000001",
                appId,
                testId,
                leadId,
                ...state.finding,
              },
            ]
          : [],
      });
    return Response.json({
      id: testId,
      applicationId: appId,
      status: { type: state.status, message: state.message ?? null },
      completedAt: "2026-01-02T03:04:05Z",
      ...state.metadata,
    });
  };
  return { fetch, calls, tests };
}

async function fixture(
  service: ReturnType<typeof tenzai>,
  options: Partial<
    ConstructorParameters<typeof TenzaiValidationProvider>[0]
  > = {},
) {
  const stateDirectory = options.stateDirectory ?? (await temporaryDirectory());
  let clock = Date.parse("2026-01-01T00:00:00Z");
  const context = { repositoryPath: await temporaryDirectory() };
  const provider = new TenzaiValidationProvider({
    targetUrl: target,
    applicationId: appId,
    environment: { TENZAI_SERVICE_ACCOUNT_TOKEN: "synthetic" },
    fetch: service.fetch,
    stateDirectory,
    // Each wait advances the clock, so a running test reaches the deadline.
    now: () => new Date(clock),
    delay: async (milliseconds) => {
      clock += milliseconds;
    },
    ...options,
  });
  const validate = (overrides?: Partial<ValidationProviderContext>) =>
    provider.validate(finding(), { ...context, ...overrides });
  return { provider, stateDirectory, context, validate };
}

const started = (service: ReturnType<typeof tenzai>) =>
  service.calls.filter(
    ({ method, path }) => method === "POST" && path.endsWith("/tests"),
  );

test("a confirmed test is reportable and keeps the Codex severity", async () => {
  const service = tenzai();
  const { stateDirectory, context, validate } = await fixture(service, {
    environment: {},
    token: "synthetic",
    applicationId: "5C2goB0vVRsXMguFbVunOA",
  });

  const assessment = await validate();

  expect(assessment).toMatchObject({
    disposition: "reportable",
    provenance: { provider: "tenzai" },
    record: {
      itemId: "occ_000000000000000000000001",
      provider: "tenzai",
      verdict: "CONFIRMED",
      disposition: "reportable",
      terminalStatus: "SUCCESS",
      severityBefore: "high",
      severityAfter: "high",
      providerSeverity: "medium",
      issueId: "FIND-1",
      resultScope: "finding",
      claimMatch: "unknown",
    },
  });
  expect(assessment.record!.reachableFromAttacker).toBeUndefined();
  // The link opens the confirmed finding in the Tenzai console, beside the API.
  expect(assessment.record!.issueUrl).toMatch(
    /^https:\/\/app\.tenzai\.io\/apps\/[0-9A-Za-z]{22}\/findings\/[0-9A-Za-z]{22}$/u,
  );
  expect(assessment.unavailable).toBeUndefined();
  expect(started(service)[0]!.path).toBe(`/v1/applications/${appId}/tests`);
  const other = await fixture(service, {
    stateDirectory,
    applicationId: appId.toUpperCase(),
  });
  await other.validate(context);
  expect(started(service)).toHaveLength(1);
});

test("the request sends locations and omits codeEvidence", () => {
  const lead = findingToTenzaiLead(finding(), target);

  expect(lead).toMatchObject({
    profile: "EXTERNAL_LEAD",
    alertId: "csf_000000000000000000000001",
    title: "Synthetic flaw 1",
    category: "broken access control",
    target,
    severity: "high",
    cwe: "CWE-639",
  });
  expect(lead.description).toContain("Entry point: GET /api/records/:id");
  expect(lead.supportingEvidence).toContain("app/records.rb:12-20");
  expect(JSON.stringify(lead)).not.toContain("Record.find");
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

test("long finding text is truncated to Tenzai's field limits", () => {
  const lead = findingToTenzaiLead(
    { ...finding(), title: "t".repeat(500), summary: "s".repeat(9000) },
    target,
  );

  expect(lead.title).toHaveLength(200);
  expect(lead.description).toHaveLength(4000);

  const title = "a".repeat(198) + "🔐";
  expect(findingToTenzaiLead({ ...finding(), title }, target).title).toBe(
    title,
  );
  expect(
    findingToTenzaiLead({ ...finding(), title: title + "!" }, target).title,
  ).toBe("a".repeat(198) + "…");
});

test.each([
  ["INVALIDATED", "suppressed", "REFUTED"],
  ["UNCONFIRMED", "not_applicable", "NOT_EXPLOITED"],
] as const)(
  "a lead closed as %s is %s with Tenzai's reason",
  async (status, disposition, verdict) => {
    const service = tenzai({
      outcome: () => ({
        status: "SUCCESS",
        lead: { status, closedReason: "Forged tokens were rejected with 401." },
      }),
    });
    const { validate } = await fixture(service);

    const assessment = await validate();

    expect(assessment).toMatchObject({
      disposition,
      record: {
        verdict,
        reasons: [
          { basis: "RUNTIME", reason: "Forged tokens were rejected with 401." },
        ],
      },
    });
    expect(assessment.record!.reachableFromAttacker).toBeUndefined();
    // Without a recorded finding, the link opens the test.
    expect(assessment.record!.issueUrl).toMatch(
      /^https:\/\/app\.tenzai\.io\/apps\/[0-9A-Za-z]{22}\/tests\/[0-9A-Za-z]{22}$/u,
    );
    expect(retryableAssessment(assessment)).toBe(false);
  },
);

test.each([
  [
    "https://tenzai.example.test",
    "https://console.example.test",
    "https://console.example.test",
  ],
  ["https://tenzai.example.test", undefined, undefined],
  [
    "https://eu.api.tenzai.example.test",
    undefined,
    "https://eu.tenzai.example.test",
  ],
] as const)(
  "derives or overrides the console for %s",
  async (api, consoleBaseUrl, expected) => {
    const service = tenzai();
    const { validate } = await fixture(service, {
      consoleBaseUrl,
      environment: {
        TENZAI_SERVICE_ACCOUNT_TOKEN: "synthetic",
        TENZAI_API_URL: api,
      },
      fetch: (url, init) => {
        expect(url.origin).toBe(api);
        return service.fetch(url, init);
      },
    });
    const { record } = await validate();
    expect(record?.verdict).toBe("CONFIRMED");
    expect(record?.issueUrl && new URL(record.issueUrl).origin).toBe(expected);
  },
);

test("a test still running at the deadline is deferred and polled again later", async () => {
  const service = tenzai({
    outcome: () => ({ status: "INPROGRESS", lead: { status: "IN_PROGRESS" } }),
  });
  const first = await fixture(service, { waitMinutes: 5 });

  const pending = await first.validate();

  expect(pending).toMatchObject({
    disposition: "deferred",
    record: { verdict: "UNAVAILABLE", findingId: expect.any(String) },
  });
  expect(pending.unavailable).toContain("still running");
  expect(retryableAssessment(pending)).toBe(true);
  expect(supplementalValidationStatus(first.provider, [pending])).toBe(
    "incomplete",
  );

  // The test finishes; a later run reads it from the saved receipt.
  for (const state of service.tests.values()) {
    state.status = "SUCCESS";
    state.lead = { status: "MATERIALIZED" };
    state.finding = { displayId: "FIND-7", severity: "HIGH" };
  }
  const second = await fixture(service, {
    stateDirectory: first.stateDirectory,
  });
  const resumed = await second.validate(first.context);

  expect(resumed).toMatchObject({
    disposition: "reportable",
    record: { issueId: "FIND-7", findingId: pending.record!.findingId },
  });
  expect(started(service)).toHaveLength(1);
});

test("routes submissions and evidence reads to the selected organization", async () => {
  const orgId = "50000000-0000-4000-8000-000000000001";
  const service = tenzai();
  const { validate } = await fixture(service, {
    environment: {
      TENZAI_SERVICE_ACCOUNT_TOKEN: "synthetic",
      TENZAI_ORG_ID: orgId,
    },
    fetch: (url, init) => {
      if (url.searchParams.get("org_id") !== orgId)
        return Promise.resolve(
          new Response("Organization required", { status: 400 }),
        );
      return service.fetch(url, init);
    },
  });
  expect((await validate()).disposition).toBe("reportable");
});

test.each([
  [[503, 502], "reportable", 3],
  [[503, 503, 503], "deferred", 3],
  [[403], "deferred", 1],
] as const)(
  "retries transient reads %j until the deadline",
  async (failures, disposition, reads) => {
    const service = tenzai({ readFailures: [...failures] });
    const { validate } = await fixture(service, {
      waitMinutes: 3,
    });
    const assessment = await validate();
    expect(assessment.disposition).toBe(disposition);
    expect(assessment.record?.findingId).toBeDefined();
    if (disposition === "deferred")
      expect(assessment.unavailable).toContain(`HTTP ${failures[0]}`);
    expect(
      service.calls.filter(({ path }) => /^\/v1\/tests\/[^/]+$/u.test(path)),
    ).toHaveLength(reads);
  },
);

test("a rejected test start is reported per finding with Tenzai's answer", async () => {
  const service = tenzai();
  const { provider, context } = await fixture(service, {
    environment: { TENZAI_SERVICE_ACCOUNT_TOKEN: "revoked" },
  });

  const assessments = await provider.validateBatch(
    [finding(1), finding(2)],
    context,
  );

  expect(assessments.map((item) => item.record?.itemId)).toEqual([
    "occ_000000000000000000000001",
    "occ_000000000000000000000002",
  ]);
  for (const item of assessments) {
    expect(item.record!.unavailable).toContain("HTTP 401");
    expect(retryableAssessment(item)).toBe(true);
  }
  expect(service.tests.size).toBe(0);
});

test("a rate-limited POST with broken diagnostics retries only on the next invocation", async () => {
  const service = tenzai();
  let reject = true;
  const { validate } = await fixture(service, {
    fetch: async (url, init) => {
      if (reject && init.method === "POST") {
        reject = false;
        const body = new ReadableStream({
          start(controller) {
            controller.error(new Error("stream interrupted"));
          },
        });
        return new Response(body, {
          status: 429,
          headers: { "retry-after": "0" },
        });
      }
      return service.fetch(url, init);
    },
  });
  const first = await validate();
  const second = await validate();
  expect(second.disposition).toBe("reportable");
  expect(first.unavailable).toContain("HTTP 429");
  expect(first.unavailable).toContain("stream interrupted");
  expect(started(service)).toHaveLength(1);
});

test("a finding without an identity starts no test", async () => {
  const service = tenzai();
  const { provider, context } = await fixture(service);

  const [text, valid] = await provider.validateBatch(
    ["Possible SQL injection", finding()],
    context,
  );

  expect(text).toMatchObject({
    disposition: "deferred",
    record: { invalidInput: true },
  });
  expect(retryableAssessment(text!)).toBe(false);
  expect(valid!.disposition).toBe("reportable");
  expect(started(service)).toHaveLength(1);
});

test("withdrawal after the first submission blocks the rest, but permits receipt polls", async () => {
  const service = tenzai();
  const { provider, context } = await fixture(service);
  const items = [
    finding(),
    { ...finding(), occurrenceId: finding(2).occurrenceId },
  ];
  const checked = {
    ...context,
    checkSubmissionTarget: async () => {
      if (started(service).length) throw Error("grant withdrawn");
    },
  };
  for (let i = 0; i < 2; i++) {
    const [first, second] = await provider.validateBatch(items, checked);
    expect(first?.disposition).toBe("reportable");
    expect(second?.unavailable).toContain("grant withdrawn");
    expect(started(service)).toHaveLength(1);
  }
  await provider.validateBatch(items, context);
  expect(started(service)).toHaveLength(2);
});

test("a missing token or target is reported before any request", async () => {
  const service = tenzai();
  const { validate } = await fixture(service, {
    environment: {},
  });

  const assessment = await validate();

  expect(assessment.unavailable).toContain("TENZAI_SERVICE_ACCOUNT_TOKEN");
  // The reason travels in the record, which is what validate --scan prints.
  expect(assessment.record).toMatchObject({
    itemId: "occ_000000000000000000000001",
    verdict: "UNAVAILABLE",
    disposition: "deferred",
    unavailable: expect.stringContaining("TENZAI_SERVICE_ACCOUNT_TOKEN"),
  });
  expect(service.calls).toEqual([]);
  expect(
    () => new TenzaiValidationProvider({ targetUrl: "", applicationId: appId }),
  ).toThrow("target_url");
});

test("project settings select the Tenzai provider", () => {
  const settings = ValidationProviderSettingsSchema.parse({
    provider: "tenzai",
    tenzai: {
      target_url: target,
      application_id: appId,
      wait_minutes: 90,
      console_base_url: "https://console.example.test",
    },
  });

  expect(validationProviderFromConfiguration(settings).name).toBe("tenzai");
  // Neither the token nor where it is sent can come from a project file.
  for (const setting of [
    { token: "tza_secret" },
    { api_url: "https://tenzai.example.test" },
  ])
    expect(() =>
      ValidationProviderSettingsSchema.parse({
        provider: "tenzai",
        tenzai: { application_id: appId, target_url: target, ...setting },
      }),
    ).toThrow();
});

const profile = findingToTenzaiLead(finding(), target);
test.each([
  { leadPages: 0 },
  { leadPages: 0, lead: { status: "INVALIDATED" }, finding: undefined },
  { findingPages: 0 },
  { metadata: { profileConfig: { ...profile, ruleId: "unrelated.rule" } } },
  { metadata: { profileConfig: { ...profile, title: "Other claim" } } },
  { metadata: { id: appId } },
  { metadata: { applicationId: "other" } },
  { metadata: { status: null } },
  { metadata: { completedAt: null } },
  { lead: { status: "MATERIALIZED", alertId: "other" } },
  { metadata: { completedAt: "2020-01-01T00:00:00Z" } },
  { finding: { testId: appId } },
  { finding: { leadId: appId } },
  { finding: { appId: "other" } },
  { finding: undefined },
  { lead: { status: "INVALIDATED" } },
  { lead: { status: "INVALIDATED", testId: undefined }, finding: undefined },
])("uncertain evidence retains the accepted test %j", async (change) => {
  const service = tenzai({
    outcome: () => ({
      status: "SUCCESS",
      lead: { status: "MATERIALIZED" },
      finding: {},
      ...change,
    }),
  });
  const { validate } = await fixture(service);
  for (let i = 0; i < 2; i++) {
    const result = await validate();
    expect(result.disposition).toBe("deferred");
    if ("metadata" in change && change.metadata?.completedAt)
      expect(result.record!.freshness.stale).toBe(true);
  }
  expect(started(service)).toHaveLength(1);
});

test("a lost POST response blocks another paid submission", async () => {
  const service = tenzai();
  const { validate } = await fixture(service, {
    fetch: async (url, init) => {
      await service.fetch(url, init);
      throw new TypeError("connection lost");
    },
  });
  const first = await validate();
  expect(first.unavailable).toContain("connection lost");
  expect(first.unavailable).toContain("may have accepted");
  const result = await validate();
  expect(result.unavailable).toContain("may have accepted");
  expect(started(service)).toHaveLength(1);
});

const blockedOutcome = () => ({ status: "ERROR", lead: { status: "BLOCKED" } });
function retry(testId: string) {
  return {
    restartFailedOccurrences: new Map([[finding().occurrenceId, testId]]),
  };
}

test("only an explicit retry can replace a paid blocked test, even with concurrent polls", async () => {
  let blocked = true;
  const service = tenzai({
    outcome: () =>
      blocked
        ? blockedOutcome()
        : { status: "SUCCESS", lead: { status: "MATERIALIZED" }, finding: {} },
  });
  const entered = Promise.withResolvers<void>(),
    release = Promise.withResolvers<void>();
  const { provider, context, validate } = await fixture(service, {
    fetch: async (url, init) => {
      if (blocked && url.pathname.endsWith("/findings")) {
        blocked = false;
        entered.resolve();
        await release.promise;
      }
      return service.fetch(url, init);
    },
  });
  const reader = validate();
  await Promise.race([
    entered.promise,
    reader.then((r) => {
      throw Error(r.report);
    }),
  ]);
  try {
    const plugin = await assessPluginFindings(
      { provider: "tenzai" },
      [finding()],
      context,
      () => provider,
    );
    expect(plugin.retry).toHaveLength(1);
    expect(plugin.records.items[0]).toMatchObject({
      restartRequired: true,
      terminalStatus: "ERROR",
      unavailable: expect.stringContaining("paid"),
    });
    const rejoin = await assessPluginFindings(
      { provider: "tenzai" },
      [finding()],
      context,
      () => provider,
      plugin.retry!,
    );
    expect(rejoin.records.items[0]).toMatchObject({ restartRequired: true });
    const restartFailedOccurrences = new Map<string, string>();
    const poll = validate({ restartFailedOccurrences });
    restartFailedOccurrences.set(
      finding().occurrenceId,
      plugin.records.items[0]!.findingId!,
    );
    await poll;
    expect(started(service)).toHaveLength(1);
    const explicit = await validate({ restartFailedOccurrences });
    expect(explicit.disposition).toBe("reportable");
  } finally {
    release.resolve();
  }
  const stale = await reader;
  expect(stale.disposition).toBe("deferred");
  expect(stale.record?.restartRequired).toBeUndefined();
  expect(stale.unavailable).toContain("replaced");
  const after = await validate();
  expect(after.disposition).toBe("reportable");
  expect(started(service)).toHaveLength(2);
});

test.each([
  ["INVALIDATED", "suppressed"],
  ["MATERIALIZED", "deferred"],
] as const)(
  "a paid restart refreshes the original test and handles %s as %s",
  async (status, disposition) => {
    const service = tenzai({ outcome: blockedOutcome });
    const { validate } = await fixture(service);
    const blocked = await validate();
    expect(blocked.record?.restartRequired).toBe(true);
    for (const state of service.tests.values()) {
      state.status = "SUCCESS";
      state.lead = { status };
      if (status === "MATERIALIZED") state.finding = { leadId: appId };
    }
    const result = await validate(retry(blocked.provenance.referenceId!));
    expect(started(service)).toHaveLength(1);
    expect(result.disposition).toBe(disposition);
    expect(result.provenance.referenceId).toBe(blocked.provenance.referenceId);
    expect(result.record?.restartRequired).toBeUndefined();
  },
);

test.each(["permission", "rejection"])(
  "retains the failed receipt after a replacement %s failure",
  async (cause) => {
    const service = tenzai({ outcome: blockedOutcome });
    let reject = false;
    const { validate } = await fixture(service, {
      fetch: (url, init) => {
        if (reject && init.method === "POST")
          return Promise.resolve(new Response("rejected", { status: 403 }));
        return service.fetch(url, init);
      },
    });
    const initial = await validate();
    reject = cause === "rejection";
    const replacement = await validate({
      ...retry(initial.provenance.referenceId!),
      checkSubmissionTarget: async () => {
        if (cause === "permission") throw new Error("withdrawn");
      },
    });
    expect(replacement.unavailable).toContain(
      cause === "permission" ? "withdrawn" : "rejected",
    );
    reject = false;
    const resumed = await validate();
    expect(resumed.record).toMatchObject({
      findingId: initial.record!.findingId,
      restartRequired: true,
    });
    expect(started(service)).toHaveLength(1);
  },
);

test("rejects an invalid console origin or application before submission", () => {
  for (const settings of [
    { consoleBaseUrl: target + "path" },
    { applicationId: "" },
    { applicationId: "TEST-MTFA" },
  ])
    expect(
      () =>
        new TenzaiValidationProvider({
          applicationId: appId,
          targetUrl: target,
          ...settings,
        }),
    ).toThrow();
});

test("an interrupted retry can resume, but the same approval cannot replace its successor", async () => {
  const service = tenzai({ outcome: blockedOutcome });
  const controller = new AbortController();
  let interrupt = false;
  const { validate } = await fixture(service, {
    fetch(url, init) {
      if (interrupt && init.method === "GET") {
        interrupt = false;
        controller.abort(new Error("Retry canceled"));
        controller.signal.throwIfAborted();
      }
      return service.fetch(url, init);
    },
  });
  const original = await validate();
  const { restartFailedOccurrences } = retry(original.provenance.referenceId!);
  interrupt = true;
  await expect(
    validate({ restartFailedOccurrences, signal: controller.signal }),
  ).rejects.toThrow("Retry canceled");
  expect(service.tests.size).toBe(1);

  const replacement = await validate({ restartFailedOccurrences });
  expect(replacement.record?.restartRequired).toBe(true);
  expect(replacement.provenance.referenceId).not.toBe(
    original.provenance.referenceId,
  );
  await validate({ restartFailedOccurrences });
  expect(service.tests.size).toBe(2);
  expect((await validate()).provenance.referenceId).toBe(
    replacement.provenance.referenceId,
  );
});

test.each(["organization", "state directory"])(
  "a retry after changing the %s cannot start or poll a test",
  async (change) => {
    const service = tenzai({ outcome: blockedOutcome });
    const { context, stateDirectory, validate } = await fixture(service);
    const original = await validate();
    const before = service.calls.length;
    const { provider } = await fixture(
      service,
      change === "organization"
        ? {
            stateDirectory,
            environment: {
              TENZAI_SERVICE_ACCOUNT_TOKEN: "synthetic",
              TENZAI_ORG_ID: "50000000-0000-4000-8000-000000000001",
            },
          }
        : {},
    );
    const result = await provider.validate(finding(), {
      ...context,
      ...retry(original.provenance.referenceId!),
    });
    expect(result.disposition).toBe("deferred");
    expect(service.calls).toHaveLength(before);
  },
);

test("cancellation just before a POST leaves no uncertain receipt", async () => {
  const service = tenzai();
  const { validate } = await fixture(service);
  const controller = new AbortController();
  await expect(
    validate({
      signal: controller.signal,
      checkSubmissionTarget: async () =>
        controller.abort(new Error("Stop before upload")),
    }),
  ).rejects.toThrow("Stop before upload");
  expect(service.calls).toHaveLength(0);
  expect((await validate()).disposition).toBe("reportable");
});

test("canceling after acceptance preserves the receipt and skips untouched claims", async () => {
  const service = tenzai();
  const controller = new AbortController();
  const stateDirectory = await temporaryDirectory();
  const { provider, context, validate } = await fixture(service, {
    stateDirectory,
    async fetch(url, init) {
      const response = await service.fetch(url, init);
      if (init.method === "POST") controller.abort(new Error("Batch canceled"));
      return response;
    },
  });
  await expect(
    provider.validateBatch([finding(), finding(2)], {
      ...context,
      signal: controller.signal,
    }),
  ).rejects.toThrow("Batch canceled");
  const files = await readdir(join(stateDirectory, "tenzai-submissions"));
  expect(files.filter((name) => name.endsWith(".lock.sqlite"))).toHaveLength(1);
  expect((await validate()).disposition).toBe("reportable");
  expect(service.tests.size).toBe(1);
});

test("a paid batch keeps its selected claims and their identities during upload", async () => {
  const selected = [finding(1), finding(2)];
  const service = tenzai();
  const { provider, context } = await fixture(service);
  const results = await provider.validateBatch(selected, {
    ...context,
    checkSubmissionTarget: async () => {
      Object.assign(selected[1]!, finding(3));
    },
  });
  expect(started(service)[1]!.body).toMatchObject({
    profileConfig: { alertId: finding(2).findingId },
  });
  expect(results[1]).toMatchObject({
    record: { itemId: finding(2).occurrenceId },
    disposition: "reportable",
  });
});

test("a batch retry cannot replace a blocked test created by a concurrent retry", async () => {
  const service = tenzai({ outcome: blockedOutcome });
  const { provider, context, validate } = await fixture(service);
  const approved = retry((await validate()).provenance.referenceId!);
  let replacement: string | undefined;
  const results = await provider.validateBatch([finding(2), finding()], {
    ...context,
    ...approved,
    async checkSubmissionTarget() {
      if (!replacement)
        replacement = (await validate(approved)).provenance.referenceId;
    },
  });
  expect(results[1]?.provenance.referenceId).toBe(replacement);
  expect(started(service)).toHaveLength(3);
});

test.each(["poll", "refresh"])(
  "a later replacement invalidates the batch's earlier %s",
  async (mode) => {
    const service = tenzai({ outcome: blockedOutcome });
    let replace: (() => Promise<unknown>) | undefined;
    const { provider, context, validate } = await fixture(service, {
      async fetch(url, init) {
        if (url.pathname.endsWith("002/leads")) await replace?.();
        return service.fetch(url, init);
      },
    });
    const original = (await validate()).provenance.referenceId!;
    const approved = retry(original);
    const state = service.tests.get(original)!;
    Object.assign(state, {
      status: "SUCCESS",
      lead: { status: "INVALIDATED" },
    });
    replace = () => {
      Object.assign(state, blockedOutcome());
      return validate(approved);
    };
    const [first, second] = await provider.validateBatch(
      [finding(), finding(2)],
      mode === "refresh" ? { ...context, ...approved } : context,
    );
    expect(first?.unavailable).toContain("replaced");
    expect(first?.record?.restartRequired).toBeUndefined();
    expect(second?.record?.restartRequired).toBe(true);
    expect(service.tests.size).toBe(3);
  },
);
