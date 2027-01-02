import { expect, test } from "bun:test";
import {
  collectPublicationEvents,
  resolvePublicationClaims,
} from "../src/publication-events.js";
import type { PlannedLinearIssue } from "../src/publication.js";

function publication(count = 1): PlannedLinearIssue[] {
  return Array.from({ length: count }, (_, index) => ({
    findingId: `finding_${index}`,
    occurrenceId: `occurrence_${index}`,
    arguments: {
      team: "team_example",
      project: "project_example",
      title: `[Codex Security][HIGH] Finding ${index}`,
      description: [
        `**Finding ID:** finding_${index}`,
        `**Occurrence ID:** occurrence_${index}`,
        `Description ${index}`,
      ].join("\n"),
      priority: 2,
    },
  }));
}

function event(
  prepared: PlannedLinearIssue[],
  index = 0,
  overrides: Record<string, unknown> = {},
) {
  return JSON.stringify({
    type: "item.completed",
    item: {
      type: "mcp_tool_call",
      server: "codex_apps",
      tool: "linear.save_issue",
      status: "completed",
      arguments: prepared[index]!.arguments,
      ...overrides,
    },
  });
}

const id = "SYNTH-501";
const uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const url = "https://linear.app/example/issue/SYNTH-501";
const app = "https://app.linear.app/example/issue/SYNTH-501";
const http = "http://linear.app/example/issue/SYNTH-501";
const identifier = { kind: "identifier", value: id } as const;
const entity = { kind: "entityId", value: uuid } as const;
const link = { kind: "url", value: url } as const;
const text = (issue: unknown) => ({
  content: [{ type: "text", text: JSON.stringify({ issue }) }],
});

test.each([
  { id },
  { structured_content: { issueIdentifier: id } },
  { structuredContent: { data: { issue: { identifier: id } } } },
  text({ key: id }),
])("finds the issue key in %j", (input) => {
  expect(resolvePublicationClaims(input)).toEqual({
    state: "resolved",
    claims: [identifier],
    issueIdentifier: id,
  });
});

test("resolves the older id/key result and folds duplicate claims across carriers", () => {
  const legacy = {
    id: " " + uuid.toUpperCase() + " ",
    key: "\t" + id,
    url: url + "\n",
  };
  const nested = {
    ...legacy,
    structured_content: { data: { issue: { id: uuid, identifier: id, url } } },
    ...text({ id, url }),
  };
  for (const input of [legacy, nested]) {
    expect(resolvePublicationClaims(input)).toEqual({
      state: "resolved",
      claims: [identifier, entity, link],
      issueIdentifier: id,
      url,
    });
  }
});

test("a UUID or URL alone reserves a claim without confirming an issue key", () => {
  expect(
    resolvePublicationClaims({ issueIdentifier: uuid.toUpperCase(), id: uuid }),
  ).toEqual({ state: "absent", claims: [entity] });
  expect(resolvePublicationClaims(text({ url }))).toEqual({
    state: "absent",
    claims: [link],
  });
  expect(resolvePublicationClaims({ key: "SYNTH-NOT-A-NUMBER" })).toEqual({
    state: "absent",
    claims: [],
  });
});

test("preserves each Linear URL spelling and selects the HTTPS issue link", () => {
  const title = url + "/synthetic-title/";
  const result = resolvePublicationClaims({
    identifier: id,
    url: http,
    structured_content: { url: url + "/" },
    structuredContent: { url },
    issue: { url: title },
    ...text({ url: app }),
  });
  expect(result).toMatchObject({
    state: "resolved",
    issueIdentifier: id,
    url: app,
  });
  expect(
    result.claims
      .filter((c) => c.kind === "url")
      .map((c) => c.value)
      .sort(),
  ).toEqual([http, app, url, url + "/", title]);
});

test.each([
  "file://linear.app/example/issue/SYNTH-501",
  "https://example.invalid/example/issue/SYNTH-501",
  "https://example@linear.app/example/issue/SYNTH-501",
])("an unusable issue link cannot confirm creation: %s", (url) => {
  expect(resolvePublicationClaims({ identifier: id, url }).state).toBe(
    "absent",
  );
});

const other = "https://linear.app/another/issue/SYNTH-501";
const anotherUuid = "11111111-2222-4333-8444-555555555555";
test.each([
  [
    { identifier: id, structured_content: { identifier: id.toLowerCase() } },
    [id, id.toLowerCase()],
  ],
  [{ identifier: id, url, issue: { url: other } }, [id, url, other]],
  [{ issueIdentifier: "SYNTH-502", url: app }, [app, "SYNTH-502"]],
  [{ issueIdentifier: "SYNTH-502", url }, ["SYNTH-502", url]],
  [{ issueIdentifier: "SYNTH-502", url: http }, ["SYNTH-502", http]],
  [{ id: "opaque", issueIdentifier: "opaque" }, ["opaque", "opaque"]],
  [
    {
      identifier: id,
      id: uuid,
      structuredContent: { issue: { id: anotherUuid } },
    },
    [id, uuid, anotherUuid],
  ],
] as const)(
  "rejects contradictory claims and retains their values for reconciliation: %j",
  (input, values) => {
    const result = resolvePublicationClaims(input);
    expect(result.state).toBe("conflicting");
    expect(result.claims.map((claim) => claim.value).sort()).toEqual(
      [...values].sort(),
    );
  },
);

test("collects only accepted Linear create events and retains duplicate calls in order", () => {
  const prepared = publication();
  const missing = event(prepared, 0, { tool: "linear_save_issue" });
  const created = event(prepared, 0, {
    result: { structured_content: { identifier: id, url } },
  });
  const lines = [
    missing,
    event(prepared, 0, { tool: "linear.update_issue" }),
    event(prepared, 0, { tool: "linear.save_issue.unverified" }),
    event(prepared, 0, { server: "untrusted_apps" }),
    created,
  ];
  const events = collectPublicationEvents(
    lines.join("\n"),
    prepared,
    "missing",
  );
  expect(events.map((item) => item.rawLine)).toEqual([missing, created]);
  expect(events).toMatchObject([
    { status: "completed", resolution: { state: "absent" } },
    {
      status: "completed",
      ownerFindingId: "finding_0",
      argumentsValid: true,
      resolution: { issueIdentifier: id, url },
    },
  ]);
});

test("an unowned create and a create for the wrong team keep their claims", () => {
  const prepared = publication();
  const issue = prepared[0]!;
  const unowned = event(prepared, 0, {
    arguments: { description: "No publication identity" },
    result: { identifier: id },
  });
  const wrongTeam = event(prepared, 0, {
    arguments: { ...issue.arguments, team: "another" },
    result: { url },
  });
  const events = collectPublicationEvents(
    unowned + "\n" + wrongTeam,
    prepared,
    "missing",
  );
  expect(events).toMatchObject([
    { argumentsValid: false, resolution: { claims: [identifier] } },
    {
      argumentsValid: false,
      ownerFindingId: issue.findingId,
      resolution: { claims: [link] },
    },
  ]);
  expect(events[0]?.ownerFindingId).toBeUndefined();
});

test("failed events preserve possible creations and supply a fallback for missing errors", () => {
  const prepared = publication();
  const failed = (result: unknown, error?: unknown) =>
    event(prepared, 0, { status: "failed", result, error });
  const lines = [
    failed(undefined, { message: "Rejected" }),
    failed({ structured_content: { identifier: id } }),
    failed({ structured_content: { url } }),
  ];
  const events = collectPublicationEvents(
    lines.join("\n"),
    prepared,
    "unknown failure",
  );
  expect(events).toMatchObject([
    {
      status: "failed",
      argumentsValid: true,
      ownerFindingId: "finding_0",
      error: "Rejected",
      resolution: { claims: [] },
    },
    {
      status: "failed",
      error: "unknown failure",
      resolution: { state: "resolved", claims: [identifier] },
    },
    {
      status: "failed",
      error: "unknown failure",
      resolution: { state: "absent", claims: [link] },
    },
  ]);
});

test("matches unique exact arguments before incidental sibling identifiers", () => {
  const prepared = publication(2);
  const first = prepared[0]!;
  const sibling = prepared[1]!;
  const collect = () =>
    collectPublicationEvents(event(prepared), prepared, "missing");

  first.arguments.description += `\nRepository text: ${sibling.findingId} ${sibling.occurrenceId}`;
  expect(collect()).toMatchObject([
    { ownerFindingId: first.findingId, argumentsValid: true },
  ]);

  first.arguments.title = sibling.arguments.title;
  first.arguments.description = sibling.arguments.description;
  expect(collect()).toMatchObject([
    { ownerFindingId: sibling.findingId, argumentsValid: true },
  ]);
});

test("matches finding and occurrence identifiers only at token boundaries", () => {
  const prepared = publication(2);
  const first = prepared[0]!;
  function owner(description: string) {
    const line = event(prepared, 0, { arguments: { description } });
    const [call] = collectPublicationEvents(line, prepared, "missing");
    return call!.ownerFindingId;
  }
  expect(owner(first.arguments.description)).toBe(first.findingId);
  for (const description of [
    first.findingId,
    first.occurrenceId,
    `${first.findingId}-suffix ${first.occurrenceId}`,
    `${first.findingId} ${first.occurrenceId} finding_1 occurrence_1`,
  ]) {
    expect(owner(description)).toBeUndefined();
  }
});
