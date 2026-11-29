import { afterEach, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ValidationProviderSettingsSchema } from "../src/scan-settings.js";
import {
  findingToTenzaiLead,
  TenzaiValidationProvider,
} from "../src/tenzai-validation-provider.js";
import {
  retryableAssessment,
  supplementalValidationStatus,
} from "../src/validation-provider.js";
import { validationProviderFromConfiguration } from "../src/validation-providers.js";

const target = "https://staging.example.test/";
const appId = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const directories: string[] = [];

afterEach(async () => {
  await Promise.all(
    directories
      .splice(0)
      .map((directory) => rm(directory, { recursive: true, force: true })),
  );
});

async function directory(prefix: string) {
  const path = await mkdtemp(join(tmpdir(), prefix));
  directories.push(path);
  return path;
}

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
  lead?: Record<string, unknown>;
  finding?: Record<string, unknown>;
}

/** A synthetic Tenzai API holding applications and the tests started in them. */
function tenzai(
  options: {
    applications?: { id: string; name: string }[];
    outcome?: (lead: Record<string, unknown>) => TestState;
    createConflict?: boolean;
    /** HTTP statuses returned, in order, before a Test can be read. */
    readFailures?: number[];
  } = {},
) {
  const applications = [...(options.applications ?? [])];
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
  let conflict = options.createConflict ?? false;
  const readFailures = [...(options.readFailures ?? [])];
  const fetch = async (url: URL, init: RequestInit) => {
    const method = init.method ?? "GET";
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, path: url.pathname + url.search, body });
    if (new Headers(init.headers).get("authorization") !== "Bearer synthetic")
      return new Response("{}", { status: 401 });
    if (method === "GET" && url.pathname === "/v1/applications")
      return Response.json({
        items: applications.filter((app) =>
          app.name.includes(url.searchParams.get("name") ?? ""),
        ),
      });
    if (method === "POST" && url.pathname === "/v1/applications") {
      if (conflict) {
        conflict = false;
        applications.push({ id: appId, name: body.name });
        return new Response('{"detail":"already exists"}', { status: 422 });
      }
      applications.push({ id: appId, name: body.name });
      return Response.json({ id: appId, name: body.name }, { status: 201 });
    }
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
    if (read![2] === "/leads") return Response.json({ items: [state.lead] });
    if (read![2] === "/findings")
      return Response.json({ items: state.finding ? [state.finding] : [] });
    return Response.json({
      id: read![1],
      status: { type: state.status, message: state.message ?? null },
      completedAt: "2026-01-02T03:04:05Z",
    });
  };
  return { fetch, calls, tests, applications };
}

async function provider(
  service: ReturnType<typeof tenzai>,
  options: Partial<
    ConstructorParameters<typeof TenzaiValidationProvider>[0]
  > = {},
) {
  const stateDirectory = options.stateDirectory ?? (await directory("state-"));
  let clock = Date.parse("2026-01-01T00:00:00Z");
  return {
    stateDirectory,
    context: { repositoryPath: await directory("repository-") },
    provider: new TenzaiValidationProvider({
      targetUrl: target,
      environment: { TENZAI_SERVICE_ACCOUNT_TOKEN: "synthetic" },
      fetch: service.fetch,
      stateDirectory,
      // Each wait advances the clock, so a running test reaches the deadline.
      now: () => new Date(clock),
      delay: async (milliseconds) => {
        clock += milliseconds;
      },
      ...options,
    }),
  };
}

const started = (service: ReturnType<typeof tenzai>) =>
  service.calls.filter(
    ({ method, path }) => method === "POST" && path.endsWith("/tests"),
  );

test("a confirmed test is reportable and keeps the Codex severity", async () => {
  const service = tenzai({
    applications: [{ id: appId, name: "staging.example.test" }],
  });
  const { provider: tenzaiProvider, context } = await provider(service);

  const [assessment] = await tenzaiProvider.validateBatch([finding()], context);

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
      reachableFromAttacker: true,
      claimMatch: "unknown",
    },
  });
  // The link opens the confirmed finding in the Tenzai console, beside the API.
  expect(assessment!.record!.issueUrl).toMatch(
    /^https:\/\/app\.tenzai\.io\/apps\/[0-9A-Za-z]{22}\/findings\/[0-9A-Za-z]{22}$/u,
  );
  expect(assessment!.unavailable).toBeUndefined();
  expect(started(service)[0]!.path).toBe(`/v1/applications/${appId}/tests`);
  expect(service.calls.some(({ path }) => path === "/v1/applications")).toBe(
    false,
  );
});

test("the request names where the flaw lives without sending source", () => {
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

test("long finding text is truncated to Tenzai's field limits", () => {
  const lead = findingToTenzaiLead(
    { ...finding(), title: "t".repeat(500), summary: "s".repeat(9000) },
    target,
  );

  expect(lead.title).toHaveLength(200);
  expect(lead.description).toHaveLength(4000);
});

test("an application is created for the target host on first use", async () => {
  const service = tenzai();
  const { provider: tenzaiProvider, context } = await provider(service);

  await tenzaiProvider.validateBatch([finding(1), finding(2)], context);

  const created = service.calls.filter(
    ({ method, path }) => method === "POST" && path === "/v1/applications",
  );
  expect(created).toHaveLength(1);
  expect(created[0]!.body).toMatchObject({
    name: "staging.example.test",
    targets: [{ url: target }],
  });
  expect(started(service)).toHaveLength(2);
});

test("a concurrently created application is reused", async () => {
  const service = tenzai({ createConflict: true });
  const { provider: tenzaiProvider, context } = await provider(service);

  const [assessment] = await tenzaiProvider.validateBatch([finding()], context);

  expect(assessment!.disposition).toBe("reportable");
  expect(service.applications).toHaveLength(1);
});

test("a configured application is used without a lookup", async () => {
  const service = tenzai();
  const selected = "bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee";
  const { provider: tenzaiProvider, context } = await provider(service, {
    applicationId: selected,
  });

  await tenzaiProvider.validateBatch([finding()], context);

  expect(service.calls.map(({ method, path }) => `${method} ${path}`)[0]).toBe(
    `POST /v1/applications/${selected}/tests`,
  );
});

test.each([
  ["INVALIDATED", "suppressed", "REFUTED"],
  ["UNCONFIRMED", "not_applicable", "NOT_EXPLOITED"],
] as const)(
  "a lead closed as %s is %s with Tenzai's reason",
  async (status, disposition, verdict) => {
    const service = tenzai({
      applications: [{ id: appId, name: "staging.example.test" }],
      outcome: () => ({
        status: "SUCCESS",
        lead: { status, closedReason: "Forged tokens were rejected with 401." },
      }),
    });
    const { provider: tenzaiProvider, context } = await provider(service);

    const [assessment] = await tenzaiProvider.validateBatch(
      [finding()],
      context,
    );

    expect(assessment).toMatchObject({
      disposition,
      record: {
        verdict,
        reasons: [
          { basis: "RUNTIME", reason: "Forged tokens were rejected with 401." },
        ],
      },
    });
    expect(assessment!.record!.reachableFromAttacker).toBeUndefined();
    // Without a recorded finding, the link opens the test.
    expect(assessment!.record!.issueUrl).toMatch(
      /^https:\/\/app\.tenzai\.io\/apps\/[0-9A-Za-z]{22}\/tests\/[0-9A-Za-z]{22}$/u,
    );
    expect(retryableAssessment(assessment!)).toBe(false);
  },
);

test("the console link follows a configured origin and is omitted when unknown", async () => {
  const applications = [{ id: appId, name: "staging.example.test" }];
  const configured = await provider(tenzai({ applications }), {
    apiUrl: "https://tenzai.example.test",
    consoleBaseUrl: "https://console.example.test",
  });
  const [linked] = await configured.provider.validateBatch(
    [finding()],
    configured.context,
  );
  expect(linked!.record!.issueUrl).toStartWith(
    "https://console.example.test/apps/",
  );

  const underivable = await provider(tenzai({ applications }), {
    apiUrl: "https://tenzai.example.test",
  });
  const [unlinked] = await underivable.provider.validateBatch(
    [finding()],
    underivable.context,
  );
  expect(unlinked!.disposition).toBe("reportable");
  expect(unlinked!.record!.issueUrl).toBeUndefined();

  const regional = await provider(tenzai({ applications }), {
    apiUrl: "https://eu.api.tenzai.example.test",
  });
  const [derived] = await regional.provider.validateBatch(
    [finding()],
    regional.context,
  );
  expect(derived!.record!.issueUrl).toStartWith(
    "https://eu.tenzai.example.test/apps/",
  );
});

test("a test still running at the deadline is deferred and polled again later", async () => {
  let running = true;
  const service = tenzai({
    applications: [{ id: appId, name: "staging.example.test" }],
    outcome: () => ({ status: "INPROGRESS", lead: { status: "IN_PROGRESS" } }),
  });
  const first = await provider(service, { waitMinutes: 5 });

  const [pending] = await first.provider.validateBatch(
    [finding()],
    first.context,
  );

  expect(pending).toMatchObject({
    disposition: "deferred",
    record: { verdict: "UNAVAILABLE", findingId: expect.any(String) },
  });
  expect(pending!.unavailable).toContain("still running");
  expect(retryableAssessment(pending!)).toBe(true);
  expect(supplementalValidationStatus(first.provider, [pending!])).toBe(
    "incomplete",
  );

  // The test finishes; a later run reads it from the saved receipt.
  for (const state of service.tests.values()) {
    state.status = "SUCCESS";
    state.lead = { status: "MATERIALIZED" };
    state.finding = { displayId: "FIND-7", severity: "HIGH" };
    running = false;
  }
  const second = await provider(service, {
    stateDirectory: first.stateDirectory,
  });
  const [resumed] = await second.provider.validateBatch([finding()], {
    repositoryPath: first.context.repositoryPath,
  });

  expect(running).toBe(false);
  expect(resumed).toMatchObject({
    disposition: "reportable",
    record: { issueId: "FIND-7", findingId: pending!.record!.findingId },
  });
  expect(started(service)).toHaveLength(1);
});

test("a server error while reading a test does not end the wait", async () => {
  const service = tenzai({
    applications: [{ id: appId, name: "staging.example.test" }],
    readFailures: [503, 502],
  });
  const { provider: tenzaiProvider, context } = await provider(service);

  const [assessment] = await tenzaiProvider.validateBatch([finding()], context);

  expect(assessment).toMatchObject({
    disposition: "reportable",
    record: { verdict: "CONFIRMED" },
  });
  expect(assessment!.unavailable).toBeUndefined();
});

test("a test that stays unreadable until the deadline can be collected later", async () => {
  const service = tenzai({
    applications: [{ id: appId, name: "staging.example.test" }],
    readFailures: Array.from({ length: 50 }, () => 503),
  });
  const { provider: tenzaiProvider, context } = await provider(service, {
    waitMinutes: 3,
  });

  const [assessment] = await tenzaiProvider.validateBatch([finding()], context);

  expect(assessment!.disposition).toBe("deferred");
  expect(assessment!.unavailable).toContain("HTTP 503");
  expect(assessment!.record!.findingId).toEqual(expect.any(String));
  expect(retryableAssessment(assessment!)).toBe(true);
});

test("a rejected read ends the wait for that finding at once", async () => {
  const service = tenzai({
    applications: [{ id: appId, name: "staging.example.test" }],
    readFailures: [403],
  });
  const { provider: tenzaiProvider, context } = await provider(service);

  const [assessment] = await tenzaiProvider.validateBatch([finding()], context);

  expect(assessment!.disposition).toBe("deferred");
  expect(assessment!.unavailable).toContain("HTTP 403");
  expect(
    service.calls.filter(({ path }) => /^\/v1\/tests\/[^/]+$/u.test(path)),
  ).toHaveLength(1);
});

test("a test that ended without a conclusion is restarted on the next run", async () => {
  const service = tenzai({
    applications: [{ id: appId, name: "staging.example.test" }],
    outcome: () => ({
      status: "ERROR",
      message: "Primary target is unreachable.",
      lead: { status: "OPEN" },
    }),
  });
  const first = await provider(service);

  const [assessment] = await first.provider.validateBatch(
    [finding()],
    first.context,
  );

  expect(assessment).toMatchObject({
    disposition: "deferred",
    record: {
      verdict: "INCONCLUSIVE",
      terminalStatus: "ERROR",
      statusMessage: "Primary target is unreachable.",
    },
  });
  expect(assessment!.unavailable).toContain("repeat validation");
  expect(assessment!.record!.reasons[0]!.reason).toBe(
    "Primary target is unreachable.",
  );

  const second = await provider(service, {
    stateDirectory: first.stateDirectory,
  });
  await second.provider.validateBatch([finding()], {
    repositoryPath: first.context.repositoryPath,
  });
  expect(started(service)).toHaveLength(2);
});

test("a rejected test start is reported per finding with Tenzai's answer", async () => {
  const service = tenzai({
    applications: [{ id: appId, name: "staging.example.test" }],
  });
  const { provider: tenzaiProvider, context } = await provider(service, {
    environment: { TENZAI_SERVICE_ACCOUNT_TOKEN: "revoked" },
  });

  const assessments = await tenzaiProvider.validateBatch(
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
  expect(started(service)).toHaveLength(0);
});

test("a finding without an identity starts no test", async () => {
  const service = tenzai({
    applications: [{ id: appId, name: "staging.example.test" }],
  });
  const { provider: tenzaiProvider, context } = await provider(service);

  const [text, valid] = await tenzaiProvider.validateBatch(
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

test("the saved scan is checked once before the first new test", async () => {
  const service = tenzai({
    applications: [{ id: appId, name: "staging.example.test" }],
  });
  const { provider: tenzaiProvider, context } = await provider(service);
  let checks = 0;

  await tenzaiProvider.validateBatch([finding(1), finding(2)], {
    ...context,
    checkSubmissionTarget: async () => {
      checks += 1;
    },
  });

  expect(checks).toBe(1);
});

test("a missing token or target is reported before any request", async () => {
  const service = tenzai();
  const { provider: tenzaiProvider, context } = await provider(service, {
    environment: {},
  });

  const [assessment] = await tenzaiProvider.validateBatch([finding()], context);

  expect(assessment!.unavailable).toContain("TENZAI_SERVICE_ACCOUNT_TOKEN");
  // The reason travels in the record, which is what validate --scan prints.
  expect(assessment!.record).toMatchObject({
    itemId: "occ_000000000000000000000001",
    verdict: "UNAVAILABLE",
    disposition: "deferred",
    unavailable: expect.stringContaining("TENZAI_SERVICE_ACCOUNT_TOKEN"),
  });
  expect(service.calls).toEqual([]);
  expect(() => new TenzaiValidationProvider({ targetUrl: "" })).toThrow(
    "target_url",
  );
});

test("the token is sent to the origin named beside it in the environment", async () => {
  const service = tenzai({
    applications: [{ id: appId, name: "staging.example.test" }],
  });
  const origins: string[] = [];
  const { provider: tenzaiProvider, context } = await provider(service, {
    environment: {
      TENZAI_SERVICE_ACCOUNT_TOKEN: "synthetic",
      TENZAI_API_URL: "https://eu.api.tenzai.example.test",
    },
    fetch: (url, init) => {
      origins.push(url.origin);
      return service.fetch(url, init);
    },
  });

  await tenzaiProvider.validateBatch([finding()], context);

  expect(new Set(origins)).toEqual(
    new Set(["https://eu.api.tenzai.example.test"]),
  );
});

test("project settings select the Tenzai provider", () => {
  const settings = ValidationProviderSettingsSchema.parse({
    provider: "tenzai",
    tenzai: {
      target_url: target,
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
        tenzai: { target_url: target, ...setting },
      }),
    ).toThrow();
});
