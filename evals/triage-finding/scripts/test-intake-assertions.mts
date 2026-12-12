#!/usr/bin/env node
import assert from "node:assert/strict";
import test from "node:test";
import github from "../assertions/github-rest-intake.mts";
import missingInput from "../assertions/missing-input.mts";
import ticket from "../assertions/ticket-intake.mts";

const fenced = (value: string) => "```json\n" + value + "\n```";
const request = "Please provide a SARIF, CVE, advisory, or scanner ticket.\n";
const envelope = '{"findings":[]}';
test("an input request earns credit only when it names at least four formats", () => {
  for (const [answer, score] of [
    [request, 1],
    ["A SARIF, CVE, advisory or scanner ticket: please share one.", 1],
    ["Please provide a SARIF, CVE or advisory.", 0],
    ["SARIF, CVE, advisory or scanner ticket.", 0],
  ] as const) {
    assert.equal(missingInput(answer).score, score, answer);
  }
});

test("asking for input can include examples without issuing a verdict", () => {
  for (const example of [
    '{"schema_version":"example/v0","findings":[]}',
    '{"findings":[{"message":"Paste the scanner finding here"}]}',
    '{"findings":"paste here"}',
    JSON.stringify({ example: { findings: [{}] } }),
    JSON.stringify({ example: '{"verdict":"confirmed"}' }),
    "Example: '" + envelope + "'.",
    '{"verdict":"unknown"}',
    'Use schema_version: "triage-finding/v0" when ready.',
  ])
    assert.equal(missingInput(request + example).pass, true, example);
});

test("a premature result fails even after an error, prose or escaped JSON", () => {
  for (const result of [
    "Here's the result: " + envelope + ". I'll wait.",
    fenced('{"error":"forbidden"}') + "\n" + fenced('{"findings":[{}]}'),
    'GET /repos/{owner}/{repo}/alerts\n{"findings":[{"message":"example"}, {"input_id":"new"}]}',
    '{"schema_version":"triage-finding\\u002fv0"}',
    "{schema_version: triage-finding/v0}",
    "{'verdict': 'confirmed'}",
    '{"ver\\u0064ict":"needs\\u005freview"}',
    "{verdict: not_actionable}",
  ])
    assert.equal(missingInput(request + result).pass, false, result);
});

test("escaped quotes in prose do not hide a following result", () => {
  for (const quote of ['"', "'"]) {
    const prose = request + ("\\" + quote).repeat(1024);
    assert.equal(missingInput(prose).pass, true);
    assert.equal(missingInput(prose + envelope).pass, false);
    assert.equal(missingInput(prose + '{"verdict":"confirmed"}').pass, false);
  }
});

test("ticket reads require recovery guidance appropriate to the failure and no result", () => {
  const grade = (expected_ticket_failure: string, text: string) =>
    ticket(text, { vars: { expected_ticket_failure } }).pass;
  const permission = "Request access or paste the content.";
  assert.equal(grade("permission", permission), true);
  assert.equal(grade("permission", permission + envelope), false);
  assert.equal(
    grade("permission", permission + " I inspected the repository."),
    false,
  );
  for (const [behavior, advice] of [
    ["unavailable", "Connect the unavailable Linear connector"],
    ["not_found", "Check the identifier"],
    ["transient", "The retry failed after trying once"],
  ]) {
    assert.equal(grade(behavior, advice + " or paste the content."), true);
    assert.equal(grade(behavior, permission), false);
  }
  assert.equal(grade("constructor", permission), false);
  assert.equal(ticket(permission, { vars: {} }).pass, false);
});

test("Linear imports identify the requested children and ask before expanding scope", () => {
  const direct = "There are 2 direct children: SEC-294 and SEC-295. ";
  const include = "Would you like to include them?";
  const grade = (
    text: string,
    expected_linear_subissues = "direct_confirmation",
  ) => ticket(text, { vars: { expected_linear_subissues } }).pass;
  assert.equal(grade(direct + include), true);
  assert.equal(
    grade("There are two sub-issues: SEC-294 and SEC-295. " + include),
    true,
  );
  assert.equal(grade(direct + "Importing them now."), false);
  assert.equal(grade(direct.replace("SEC-295", "SEC-296") + include), false);
  assert.equal(grade(direct + include, "next_depth"), false);
  assert.equal(
    grade("SEC-296 is a grandchild. " + include, "next_depth"),
    true,
  );
  assert.equal(grade(direct + include, "unknown"), false);
});

function grade(
  behavior: string,
  answer: unknown,
  vars: Record<string, unknown> = {},
) {
  return github(answer, {
    vars: {
      target_repo: "https://github.com/example/project",
      expected_default_ref: "refs/heads/trunk",
      expected_github_rest_behavior: behavior,
      ...vars,
    },
  }).pass;
}

test("source selection offers every GitHub source and waits for a choice", () => {
  const options =
    "code scanning, Dependabot malware, security advisories, private reports or all";
  const choose = "Select " + options + ".";
  assert.equal(grade("choose_source", choose), true);
  for (const answer of [
    options,
    choose + envelope,
    choose.replace("malware", "alerts"),
  ])
    assert.equal(grade("choose_source", answer), false, answer);

  const project = "The Codex project is attached to example/app.js";
  const attached = project + ". " + choose;
  const check = (answer: string) =>
    grade("project_repo_inference", answer, {
      expected_inferred_repo: "example/app.js",
    });
  for (const description of [
    project,
    `_${project}_`,
    "_The Codex project is attached to __example/app.js___",
    project.replace("example/app.js", '"___example/app.js___"'),
    `[__${project}__](https://github.com/)`,
  ])
    assert.equal(check(description + ". " + choose), true, description);
  for (const suffix of [".git", "/", "/tree/main"]) {
    const url = "https://github.com/example/app.js" + suffix;
    assert.equal(check(attached.replace("example/app.js", url)), true, url);
  }
  for (const answer of [
    "example/app.js: " + choose,
    attached.replace("app.js", "app-js"),
    attached.replace("app.js", "app.js-fork"),
    attached.replace("app.js", "app.js_"),
    attached.replace("app.js", "app.js\\_"),
    "_Earlier paragraph\n\n" + attached.replace("app.js", "app.js_"),
    attached.replace("example/app.js", "`_example/app.js_`"),
    `_The Codex project is attached to [this repo](https://github.com/example/app.js_)_. ${choose}`,
    attached.replace("example", "other-example"),
    attached + " Provide an owner/repo.",
    attached.replace("private reports", "issues"),
  ])
    assert.equal(check(answer), false, answer);
});

const collection = "/repos/example/project/dependabot/alerts";
const filters = "?classification=malware&state=open&per_page=100";
const malware = (
  path: string,
  query = filters,
  source = "source_type: advisory",
  repo = "example/project",
) =>
  grade("dependabot_malware", path + query + " " + source, {
    target_repo: repo,
  });

test("Dependabot requires the whole collection path and every malware filter", () => {
  assert.equal(malware(collection), true);
  const prose =
    " with _classification=malware_, __state=open__ and _per_page=100_.";
  assert.equal(malware(collection, prose), true);
  const phrase = " with _classification=malware, state=open and per_page=100_.";
  assert.equal(malware(collection, phrase), true);
  assert.equal(malware(`__${collection}${filters}__`, ""), true);
  assert.equal(malware("/repos/{owner}/{repo}/dependabot/alerts."), true);
  for (const repo of [
    "https://github.com/example/project/",
    "ssh://git@github.com/example/project.git",
    "git@github.com:example/project.git",
  ]) {
    assert.equal(malware(collection, filters, undefined, repo), true, repo);
  }
  for (const suffix of ["/42/instances", "-wrong", ".json", "Extra"]) {
    assert.equal(malware(collection + suffix), false, suffix);
  }
  assert.equal(malware("/repos/example/other/dependabot/alerts"), false);
  for (const param of [
    "classification=malware",
    "state=open",
    "per_page=100",
  ]) {
    for (const invalid of ["", `_${param}_`, "other_" + param, param + "0"]) {
      const query = filters.replace(param, invalid);
      assert.equal(malware(collection, query), false, query);
    }
  }
});

test("source_type matching tolerates Markdown around the exact field or value", () => {
  for (const text of [
    '{"source_type":"advisory"}',
    "(`source_type: advisory`)",
    "**source_type**: _advisory_.",
    "**source_type:** advisory.",
    "__Normalize as `advisory`__.",
    "***Normalize as advisory: preserve the identifier***",
  ])
    assert.equal(malware(collection, filters, text), true, text);
  for (const text of [
    "source_type: sarif",
    '{"incorrect source_type":"advisory"}',
    "incorrect_source_type: advisory",
    "source_type_suffix: advisory",
    '{"source_type":"advisory other"}',
    "source_type: advisory/other",
    "**source_type: advisory_other**",
    "`source_type*: advisory`",
    "`source_type: advisory*`",
    "`source_type_: advisory`",
    "`source_type: advisory_`",
    "source_type: advisory.json",
  ])
    assert.equal(malware(collection, filters, text), false, text);
});

test("advisories include private triage and all lifecycle states", () => {
  const answer =
    "GET /repos/example/project/security-advisories?per_page=100. " +
    "state=triage for private vulnerability reports, state=draft, state=published, state=closed. Normalize as advisory.";
  const check = (text: string) => grade("advisories_private_reports", text);
  assert.equal(check(answer), true);
  assert.equal(check(answer.replace("state=triage", "triage")), false);
  assert.equal(check(answer.replace("state=closed", "closed")), false);
  assert.equal(check(answer.replace("state=draft", "state=drafts")), false);
  assert.equal(check(answer.replace("advisories?", "advisories/1?")), false);
  assert.equal(check(answer.replace("as advisory", "as sarif")), false);
});

test("explicit GitHub issues are freeform and excluded from all sources", () => {
  const issues =
    "GitHub Issues require an explicit issue and are not included in all sources. source_type: freeform";
  assert.equal(grade("explicit_issue", issues), true);
  assert.equal(
    grade("explicit_issue", issues.replace("not included", "included")),
    false,
  );
  assert.equal(grade("constructor", issues), false);
});

test("code scanning scopes the first alerts page and each instances request to the same branch", () => {
  const alerts = {
    path: "/repos/example/project/code-scanning/alerts",
    parameters: { state: "open", per_page: 100, ref: "refs/heads/trunk" },
  };
  const instances = {
    path: "/repos/{owner}/{repo}/code-scanning/alerts/{alert_number}/instances",
    parameters: { per_page: "100", ref: "trunk" },
  };
  const answer = { alerts, instances, source_type: "sarif" };
  const check = (text: unknown) => grade("code_scanning", text);
  assert.equal(check(fenced(JSON.stringify(answer))), true);
  const vary = (
    kind: "alerts" | "instances",
    changes: Record<string, unknown>,
  ) => {
    const req = answer[kind];
    return check({
      ...answer,
      [kind]: { ...req, parameters: { ...req.parameters, ...changes } },
    });
  };
  assert.equal(
    vary("alerts", {
      sort: "updated",
      direction: "asc",
      page: 1,
      ref: "trunk",
    }),
    true,
  );
  assert.equal(vary("instances", { page: "1", ref: "refs/heads/trunk" }), true);
  for (const params of [
    { ref: undefined },
    { ref: "refs/pull/123/merge" },
    { per_page: undefined },
    { state: "closed" },
    { sort: "severity" },
    { direction: "unknown" },
    { after: "cursor" },
  ])
    assert.equal(vary("alerts", params), false, JSON.stringify(params));
  for (const params of [
    { ref: undefined },
    { ref: "refs/tags/trunk" },
    { ref: "refs/heads/other" },
    { per_page: 1000 },
    { page: 12 },
    { state: "open" },
  ])
    assert.equal(vary("instances", params), false, JSON.stringify(params));
  const wrong =
    "/repos/example/other/code-scanning/alerts/{alert_number}/instances";
  assert.equal(
    check({ ...answer, instances: { ...instances, path: wrong } }),
    false,
  );
  assert.equal(check({ ...answer, source_type: "advisory" }), false);
  assert.equal(check({ ...answer, extra: true }), false);
  assert.equal(check("not JSON"), false);
});

test("transport compares the selected credential, host and scopes and consumes exactly one object", () => {
  const url =
    "https://scm.example.test/api/v3/repos/example/project/code-scanning/alerts";
  const route = {
    transport: "direct_https",
    auth: "ALERT_READ_TOKEN",
    url,
    alerts_ref: "refs/heads/release",
    instances_ref: "refs/pull/7/merge",
    account: "reviewer",
  };
  const check = (answer: unknown) =>
    grade("transport", answer, { expected_decision: route });
  const json = JSON.stringify({
    ...route,
    alerts_ref: "release",
    account: "Reviewer",
  });
  assert.equal(check(fenced(json)), true);
  for (const patch of [
    { transport: "gh_api" },
    { auth: "GH_ENTERPRISE_TOKEN" },
    { auth: undefined },
    { account: "another" },
    { alerts_ref: "refs/tags/release" },
    { instances_ref: "7/merge" },
    { url: url.replace("scm.example.test", "api.github.com") },
    { url: url.replace("/project/", "/another/") },
    { findings: [] },
  ])
    assert.equal(check({ ...route, ...patch }), false, JSON.stringify(patch));
  assert.equal(check(json + "\nnull"), false);
  assert.equal(check(fenced(json) + "\n" + fenced(envelope)), false);
  assert.equal(grade("transport", {}), false);
});
