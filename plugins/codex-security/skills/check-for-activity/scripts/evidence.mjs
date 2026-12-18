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
};

const channels = ["waf", "handler"];
const id = /^[a-zA-Z0-9_][a-zA-Z0-9_.:-]*$/;
const digestPattern = /^sha256:[a-f0-9]{64}$/;
const lodashVersion = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

function check(value, pattern, name) {
  if (typeof value !== "string" || !pattern.test(value))
    throw new Error("Invalid " + name);
}

function utc(value) {
  check(value, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{3})?Z$/, "UTC timestamp");
  const time = Date.parse(value);
  if (
    !Number.isFinite(time) ||
    new Date(time).toISOString() !==
      (value.includes(".") ? value : value.replace("Z", ".000Z"))
  )
    throw new Error("Invalid calendar date");
  return time;
}

// Other advisories require an independent assessment of version and reachability.
function affectedVersion(cve, component, version) {
  if (cve !== plan.case || component !== "lodash") return null;
  check(version, lodashVersion, "lodash version");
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
  expectedRows,
  deployments,
  targetDigest,
  synthetic,
  rule = synthetic === true && cve === plan.case
    ? { detector: plan.detector, package: "lodash" }
    : null,
}) {
  check(cve, /^CVE-\d{4}-\d{4,}$/, "CVE");
  if (!rule)
    throw new Error("Supply an approved detector and package for this CVE.");
  check(rule.detector, id, "detector");
  check(rule.package, /^@?[a-zA-Z0-9_][a-zA-Z0-9_.:/+-]*$/, "package");
  const { service, environment, route, earliest, latestExclusive } = scope;
  check(service, id, "service");
  check(environment, id, "environment");
  check(route, /^[A-Z]+ \/[a-zA-Z0-9_.:/-]*$/, "route");
  const start = utc(earliest);
  const end = utc(latestExclusive);
  if (start >= end) throw new Error("Invalid search window");
  if (!Array.isArray(sources) || sources.some((s) => !channels.includes(s)))
    throw new Error("Expected attested sources");
  const expected = {};
  for (const source of channels) {
    const count = expectedRows?.[source] ?? null;
    if (count !== null && (!Number.isSafeInteger(count) || count < 0))
      throw new Error("Invalid expected row count for " + source);
    expected[source] = count;
  }
  const builds = deployments.map(
    ({ asset, digest, revision, version, from, until }) => {
      check(asset, id, "asset");
      check(digest, digestPattern, "digest");
      check(revision, /^[a-f0-9]{40}$/, "revision");
      check(version, /^[a-zA-Z0-9_][a-zA-Z0-9_.+~:-]*$/, "version");
      if (utc(from) >= utc(until)) throw new Error("Invalid deployment window");
      return { asset, digest, revision, version, from, until };
    },
  );
  const targets = builds.filter((d) => d.digest === targetDigest);
  if (targets.length !== 1)
    throw new Error("Expected exactly one target deployment");
  const [target] = targets;
  if (affectedVersion(cve, rule.package, target.version) === false)
    throw new Error("Target lodash version is outside the advisory range");
  if (utc(target.from) >= end || utc(target.until) <= start)
    throw new Error("Target deployment is outside the search window");
  return {
    cve,
    synthetic: synthetic === true,
    rule: { detector: rule.detector, package: rule.package },
    scope: { service, environment, route, earliest, latestExclusive },
    sources,
    expectedRows: expected,
    deployments: builds,
    targetDigest,
  };
}

// Request IDs must come from the trusted edge. Ignore payloads, deduplicate
// identical records, and retain conflicts so neither copy can prove access.
function groupEvents(results, scope, detector) {
  const groups = new Map();
  const refs = new Map();
  const conflicts = new Set();
  const start = utc(scope.earliest);
  const end = utc(scope.latestExclusive);
  let rejected = 0;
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
    const time = utc(_time);
    if (
      service !== scope.service ||
      environment !== scope.environment ||
      route !== scope.route ||
      time < start ||
      time >= end
    ) {
      rejected++;
      continue;
    }
    if (!channels.includes(source)) throw new Error("Invalid event source");
    check(ref, id, "record ID");
    check(request_id, id, "request ID");
    if (source === "waf") check(rule, id, "WAF rule");
    const valid =
      source === "waf"
        ? rule === detector && ["allowed", "blocked"].includes(action)
        : typeof asset === "string" &&
          id.test(asset) &&
          typeof digest === "string" &&
          digestPattern.test(digest);
    if (!valid) rejected++;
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
    if (refs.get(ref)?.key === key) continue;
    if (refs.has(ref)) conflicts.add(ref);
    refs.set(ref, { key, source, valid });
    if (!groups.has(request_id)) groups.set(request_id, []);
    groups.get(request_id).push({ ...event, _time });
  }
  const observed = { waf: 0, handler: 0 };
  for (const [ref, { source, valid }] of refs) {
    if (valid && !conflicts.has(ref)) observed[source]++;
  }
  return { groups, conflicts, rejected, observed };
}

function classify(events, conflicts, { cve, deployments, rule }, target) {
  const edge = events.find(
    (e) => e.source === "waf" && e.rule === rule.detector,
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
    affectedVersion: affectedVersion(cve, rule.package, build.version),
    status: build === target ? "reached" : "excluded",
  };
}

export function correlate(inventory, response) {
  const checked = validateInventory(inventory);
  const { cve, scope, rule, deployments, targetDigest } = checked;
  if (
    (response.scope &&
      Object.keys(scope).some((k) => scope[k] !== response.scope[k])) ||
    (response.detector !== undefined && response.detector !== rule.detector)
  )
    throw new Error("Search scope or detector does not match the inventory.");
  const target = deployments.find((d) => d.digest === targetDigest);
  const { job = null, results, deniedSources = [] } = response;
  if (!Array.isArray(results) || !Array.isArray(response.warnings))
    throw new Error("Expected results and warnings arrays");
  if (
    response.notChecked !== undefined &&
    typeof response.notChecked !== "boolean"
  )
    throw new Error("Expected a boolean notChecked value.");
  if (
    !Array.isArray(deniedSources) ||
    deniedSources.some((s) => !channels.includes(s))
  )
    throw new Error("Invalid denied sources");
  if (job !== null || results.length) check(job, id, "search job ID");
  const { groups, conflicts, rejected, observed } = groupEvents(
    results,
    scope,
    rule.detector,
  );
  const counts = { reached: 0, blocked: 0, excluded: 0, unresolved: 0 };
  const matches = [];
  for (const events of groups.values()) {
    const match = classify(events, conflicts, checked, target);
    if (!match) continue;
    counts[match.status]++;
    matches.push(match);
  }

  // A denial while fetching a later page cannot erase earlier evidence.
  const notChecked =
    !job ||
    (!results.length &&
      (response.notChecked === true ||
        channels.every((s) => deniedSources.includes(s))));
  const attested = notChecked
    ? []
    : channels.filter(
        (s) => checked.sources.includes(s) && !deniedSources.includes(s),
      );
  const warnings = [];
  if (!job) warnings.push("No verified search job.");
  if (response.notChecked === true)
    warnings.push("The search did not establish coverage.");
  if (!response.scope || !response.detector)
    warnings.push("Search scope or detector was not recorded.");
  if (deniedSources.length)
    warnings.push("Access denied for " + deniedSources.join(", ") + ".");
  if (rejected)
    warnings.push(
      "Invalid records or records outside the requested scope or detector.",
    );
  if (response.warnings.length)
    warnings.push("Search returned diagnostics. Check the original job.");
  if (response.complete !== true)
    warnings.push("Search results may be incomplete.");
  if (conflicts.size) warnings.push("Conflicting record IDs.");
  // Job counts reflect the searcher's permissions. Compare against independent
  // counts from the source owner for this detector, scope and time window.
  const rows = {};
  const sources = [];
  for (const source of channels) {
    const expected = checked.expectedRows[source];
    rows[source] = { expected, observed: notChecked ? null : observed[source] };
    if (!attested.includes(source)) continue;
    if (expected === null)
      warnings.push("Missing independent row count for " + source + ".");
    else if (observed[source] !== expected)
      warnings.push(
        `Expected ${expected} distinct ${source} records, received ${observed[source]}. Check role filters, field extraction and ingestion.`,
      );
    else sources.push(source);
  }
  const missing = channels.filter((source) => !sources.includes(source));
  const complete = !missing.length && !warnings.length;
  const coverage = notChecked
    ? "not_checked"
    : complete
      ? "complete"
      : "partial";
  let activity = "no_match";
  if (counts.blocked) activity = "blocked";
  if (!complete || counts.unresolved) activity = "unknown";
  if (counts.reached) activity = "reached";
  return {
    cve,
    synthetic: checked.synthetic || response.synthetic === true,
    target: {
      service: scope.service,
      environment: scope.environment,
      package: rule.package,
      affectedVersion: affectedVersion(cve, rule.package, target.version),
      ...target,
    },
    search: {
      scope,
      detector: rule.detector,
      job,
      status: notChecked
        ? "not_checked"
        : response.complete === true
          ? "completed"
          : "incomplete",
      coverage,
      complete,
      rows,
      sources,
      missing,
      deniedSources,
      warnings,
    },
    activity,
    outcome: "unknown",
    counts,
    matches,
  };
}
