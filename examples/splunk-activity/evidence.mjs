import { readFileSync } from "node:fs";

const fixture = JSON.parse(
  readFileSync(new URL("./fixture.json", import.meta.url), "utf8"),
);

export const plan = {
  case: "CVE-2019-10744",
  advisory: "https://github.com/advisories/GHSA-jf85-cpcp-j695",
  detector: "json-constructor-prototype-v1",
  hypothesis:
    "A WAF flagged nested constructor.prototype keys in JSON. Did that request reach the handler on an affected build?",
  fields: [
    "service",
    "environment",
    "route",
    "ref",
    "_time",
    "request_id",
    "source",
    "rule",
    "action",
    "asset",
    "digest",
  ],
  scope: fixture.scope,
};

const channels = ["waf", "handler"];
const id = /^[a-zA-Z0-9_][a-zA-Z0-9_.:-]*$/;
const digestPattern = /^sha256:[a-f0-9]{64}$/;
const versionPattern = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

function check(value, pattern, name) {
  if (typeof value !== "string" || !pattern.test(value))
    throw new Error("Invalid " + name);
}

function utc(value) {
  check(value, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{3})?Z$/, "UTC timestamp");
  const time = Date.parse(value);
  if (
    new Date(time).toISOString() !==
    (value.includes(".") ? value : value.replace("Z", ".000Z"))
  )
    throw new Error("Invalid calendar date");
  return time;
}

function affectedVersion(version) {
  const [major, minor, patch] = version.split(".").map(Number);
  return (
    major < 4 || (major === 4 && (minor < 17 || (minor === 17 && patch < 12)))
  );
}

// Return only the operator-supplied fields needed for attribution.
export function validateInventory({
  cve,
  scope,
  sources,
  deployments,
  targetDigest,
}) {
  if (cve !== plan.case) throw new Error("Unsupported CVE");
  const { service, environment, route, earliest, latestExclusive } = scope;
  check(service, id, "service");
  check(environment, id, "environment");
  check(route, /^[A-Z]+ \/[a-zA-Z0-9_.:/-]*$/, "route");
  const start = utc(earliest);
  const end = utc(latestExclusive);
  if (start >= end) throw new Error("Invalid search window");
  if (!Array.isArray(sources) || sources.some((s) => !channels.includes(s)))
    throw new Error("Expected attested sources");
  const builds = deployments.map(
    ({ asset, digest, revision, version, from, until }) => {
      check(asset, id, "asset");
      check(digest, digestPattern, "digest");
      check(revision, /^[a-f0-9]{40}$/, "revision");
      check(version, versionPattern, "lodash version");
      if (utc(from) >= utc(until)) throw new Error("Invalid deployment window");
      return { asset, digest, revision, version, from, until };
    },
  );
  const targets = builds.filter((d) => d.digest === targetDigest);
  if (targets.length !== 1)
    throw new Error("Expected exactly one target deployment");
  const [target] = targets;
  if (!affectedVersion(target.version))
    throw new Error("Target lodash version is outside the advisory range");
  if (utc(target.from) >= end || utc(target.until) <= start)
    throw new Error("Target deployment is outside the search window");
  return {
    cve,
    scope: { service, environment, route, earliest, latestExclusive },
    sources,
    deployments: builds,
    targetDigest,
  };
}

// Request IDs must come from the trusted edge. Ignore payloads, deduplicate
// identical records, and retain conflicts so neither copy can prove access.
function groupEvents(results, scope) {
  const groups = new Map();
  const refs = new Map();
  const conflicts = new Set();
  const start = utc(scope.earliest);
  const end = utc(scope.latestExclusive);
  for (const row of results) {
    const {
      service,
      environment,
      route,
      ref,
      source,
      request_id,
      _time,
      rule,
      action,
      asset,
      digest,
    } = row;
    if (![service, environment, route].every((x) => typeof x === "string" && x))
      throw new Error("Missing event scope");
    if (
      service !== scope.service ||
      environment !== scope.environment ||
      route !== scope.route
    )
      continue;
    const time = utc(_time);
    if (time < start || time >= end) continue;
    if (!channels.includes(source)) throw new Error("Invalid event source");
    check(ref, id, "record ID");
    check(request_id, id, "request ID");
    if (source === "waf") check(rule, id, "WAF rule");
    const event = {
      ref,
      source,
      request_id,
      time,
      rule,
      action,
      asset,
      digest,
    };
    const key = JSON.stringify(event);
    if (refs.get(ref) === key) continue;
    if (refs.has(ref)) conflicts.add(ref);
    refs.set(ref, key);
    if (!groups.has(request_id)) groups.set(request_id, []);
    groups.get(request_id).push({ ...event, _time });
  }
  return { groups, conflicts };
}

function classify(events, conflicts, deployments, target) {
  const edge = events.find(
    (e) => e.source === "waf" && e.rule === plan.detector,
  );
  if (!edge) return;
  const match = {
    request: edge.request_id,
    time: edge._time,
    refs: [...new Set([edge.ref, ...events.map((e) => e.ref)])],
    status: "unresolved",
  };
  if (match.refs.some((ref) => conflicts.has(ref)))
    return { ...match, reason: "Conflicting records share a reference." };
  if (edge.action === "blocked" && events.length === 1)
    return { ...match, status: "blocked" };
  const app = events.find((e) => e.source === "handler");
  if (
    edge.action !== "allowed" ||
    events.length !== 2 ||
    !app ||
    app.time < edge.time
  )
    return {
      ...match,
      reason: "Expected one allowed request followed by one handler entry.",
    };
  match.handlerTime = app._time;
  const builds = deployments.filter(
    (d) =>
      d.asset === app.asset &&
      Date.parse(d.from) <= app.time &&
      app.time < Date.parse(d.until),
  );
  if (builds.length !== 1 || builds[0].digest !== app.digest)
    return {
      ...match,
      reason: "The handler event cannot be mapped to a unique deployment.",
    };
  const [build] = builds;
  return {
    ...match,
    build,
    affectedVersion: affectedVersion(build.version),
    status: build === target ? "reached" : "excluded",
  };
}

export function correlate(inventory, response) {
  const { cve, scope, sources, deployments, targetDigest } =
    validateInventory(inventory);
  const target = deployments.find((d) => d.digest === targetDigest);
  const { job, results } = response;
  if (!Array.isArray(results) || !Array.isArray(response.warnings))
    throw new Error("Expected results and warnings arrays");
  if (job !== null || response.complete === true || results.length)
    check(job, id, "search job ID");
  const { groups, conflicts } = groupEvents(results, scope);
  const counts = { reached: 0, blocked: 0, excluded: 0, unresolved: 0 };
  const matches = [];
  for (const events of groups.values()) {
    const match = classify(events, conflicts, deployments, target);
    if (!match) continue;
    counts[match.status]++;
    matches.push(match);
  }

  const missing = channels.filter((source) => !sources.includes(source));
  const warnings = [];
  if (response.warnings.length)
    warnings.push("Search returned diagnostics. Check the original job.");
  if (response.complete !== true)
    warnings.push("Search results may be incomplete.");
  if (conflicts.size) warnings.push("Conflicting record IDs.");
  const complete = !missing.length && !warnings.length;
  let activity = "no_match";
  if (counts.blocked) activity = "blocked";
  if (!complete || counts.unresolved) activity = "unknown";
  if (counts.reached) activity = "reached";
  return {
    cve,
    target: {
      service: scope.service,
      environment: scope.environment,
      package: "lodash",
      ...target,
    },
    search: {
      scope,
      detector: plan.detector,
      job,
      status: response.complete === true ? "completed" : "incomplete",
      complete,
      sources,
      missing,
      warnings,
    },
    activity,
    outcome: "unknown",
    counts,
    matches,
  };
}

export function fixtureInputs({ revision, scenario }) {
  if (!Object.hasOwn(fixture.scenarios, scenario))
    throw new Error("Unknown fixture scenario");
  const { sources, refs } = fixture.scenarios[scenario];
  const { service, environment, route } = fixture.scope;
  const [target, other] = fixture.deployments;
  return {
    inventory: {
      cve: plan.case,
      scope: { ...fixture.scope },
      sources: [...sources],
      targetDigest: target.digest,
      deployments: [{ ...target, revision }, { ...other }],
    },
    response: {
      job: `fixture-${scenario}`,
      complete: true,
      warnings: [],
      results: fixture.results
        .filter((row) => refs.includes(row.ref))
        .map((row) => ({ service, environment, route, ...row })),
    },
  };
}

export function investigate(options) {
  const { inventory, response } = fixtureInputs(options);
  return { synthetic: true, ...correlate(inventory, response) };
}
