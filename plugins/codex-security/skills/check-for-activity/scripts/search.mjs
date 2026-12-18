import { request } from "node:https";
import { setTimeout as sleep } from "node:timers/promises";

import { plan as defaults } from "./evidence.mjs";

const fields =
  "event_epoch service environment route signal_source ref request_id rule action asset digest";
const id = (x) =>
  typeof x === "string" && /^[a-zA-Z0-9_][a-zA-Z0-9_.:-]*$/.test(x);

function epoch(utc) {
  const ms = Date.parse(utc);
  if (
    !Number.isFinite(ms) ||
    ms < 0 ||
    ![utc, String(utc).replace(/Z$/, ".000Z")].includes(
      new Date(ms).toISOString(),
    )
  )
    throw new Error("Use absolute ISO UTC times.");
  return ms / 1000;
}

export function prepareSearch(profile, scope) {
  const { origin, index, sourcetype, detector = defaults.detector } = profile;
  const { service, environment, route, earliest, latestExclusive } = scope;
  const url = URL.parse(origin);
  if (
    url?.protocol !== "https:" ||
    ![url.origin, url.origin + "/"].includes(origin)
  )
    throw new Error(
      "Specify a canonical HTTPS origin without credentials or a path.",
    );
  if (
    ![index, sourcetype, service, environment, detector].every(id) ||
    typeof route !== "string" ||
    !/^[A-Z]+ \/[a-zA-Z0-9_.:/-]*$/.test(route)
  )
    throw new Error(
      "Expected literal Splunk selectors and a method/path route.",
    );
  const earliest_time = epoch(earliest);
  const latest_time = epoch(latestExclusive);
  if (latest_time <= earliest_time || latest_time - earliest_time > 86400)
    throw new Error("Choose a positive search window of at most 24 hours.");
  return {
    origin: url.origin,
    detector,
    spl: [
      `search index="${index}" sourcetype="${sourcetype}"`,
      `service="${service}" environment="${environment}" route="${route}"`,
      `((signal_source="waf" rule="${detector}") OR signal_source="handler")`,
      `| eval event_epoch=_time | fields ${fields} | fields - _*`,
    ].join(" "),
    earliest_time,
    latest_time,
    max_count: 1000,
    max_time: 30,
  };
}

class Incomplete extends Error {}
const yes = (x) => [true, 1, "1", "true"].includes(x);
const no = (x) => [false, 0, "0", "false"].includes(x);
const countOf = (x) =>
  ["string", "number"].includes(typeof x) &&
  /^(0|[1-9]\d*)$/.test(String(x)) &&
  Number.isSafeInteger(Number(x))
    ? Number(x)
    : NaN;

function project(row, scope, plan) {
  const {
    service,
    environment,
    route,
    event_epoch,
    ref,
    request_id,
    signal_source: source,
  } = row ?? {};
  const time = ["number", "string"].includes(typeof event_epoch)
    ? Number(event_epoch)
    : NaN;
  if (
    service !== scope.service ||
    environment !== scope.environment ||
    route !== scope.route ||
    !id(ref) ||
    !id(request_id) ||
    !/^\d+(\.\d+)?$/.test(String(event_epoch)) ||
    !(time >= plan.earliest_time && time < plan.latest_time)
  )
    return;
  const event = {
    service,
    environment,
    route,
    ref,
    request_id,
    source,
    _time: new Date(time * 1000).toISOString(),
  };
  if (
    source === "waf" &&
    row.rule === plan.detector &&
    ["allowed", "blocked"].includes(row.action)
  )
    return { ...event, rule: row.rule, action: row.action };
  if (
    source === "handler" &&
    id(row.asset) &&
    typeof row.digest === "string" &&
    /^sha256:[a-f0-9]{64}$/.test(row.digest)
  )
    return { ...event, asset: row.asset, digest: row.digest };
}

// The caller supplies the token from its environment after reviewing prepareSearch.
// Never take a query, endpoint path, credential, or CA from a case file.
export async function runSearch(profile, scope, token, { ca } = {}) {
  const plan = prepareSearch(profile, scope);
  if (typeof token !== "string" || !/^[!-~]+$/.test(token))
    throw new Error("Set SPLUNK_TOKEN to a Splunk REST bearer token.");
  const signal = AbortSignal.timeout(45000);
  const warnings = new Set();
  const results = [];
  let job = null;
  let notChecked = false;
  const deniedSources = [];

  function checkMessages(obj) {
    if (obj.messages && Object.keys(obj.messages).length)
      warnings.add("Splunk returned diagnostics. Inspect the job in Splunk.");
  }

  async function api(path, form) {
    const req = request(plan.origin + path, {
      method: form ? "POST" : "GET",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      signal,
      ca,
      rejectUnauthorized: true,
    });
    const res = await new Promise((resolve, reject) => {
      req.once("error", reject);
      req.once("response", resolve);
      req.end(form ? new URLSearchParams(form).toString() : undefined);
    });
    if (res.statusCode < 200 || res.statusCode >= 300) {
      if ([401, 403].includes(res.statusCode))
        deniedSources.push("waf", "handler");
      res.destroy();
      throw new Incomplete(`Splunk returned HTTP ${res.statusCode}.`);
    }
    const chunks = [];
    let size = 0;
    for await (const chunk of res) {
      size += chunk.length;
      if (size > 2 * 1024 * 1024)
        throw new Incomplete("Oversized Splunk response.");
      chunks.push(chunk);
    }
    const obj = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    checkMessages(obj);
    return obj;
  }

  try {
    const { origin, detector, spl, ...limits } = plan;
    const { sid } = await api("/services/search/jobs", {
      output_mode: "json",
      search: spl,
      ...limits,
      allow_partial_results: "false",
      auto_cancel: 60,
    });
    if (!id(sid)) throw new Incomplete("Invalid Splunk job ID.");
    job = sid;
    const path = `jobs/${encodeURIComponent(job)}`;
    let status;
    while (true) {
      const data = await api(`/services/search/${path}?output_mode=json`);
      status = data.entry?.[0]?.content;
      if (
        !status ||
        !no(status.isFailed) ||
        yes(status.isZombie) ||
        !["DONE", "QUEUED", "PARSING", "RUNNING", "FINALIZING"].includes(
          status.dispatchState,
        )
      )
        throw new Incomplete(
          "Splunk job failed or returned unexpected status.",
        );
      checkMessages(status);
      if (status.dispatchState === "DONE") break;
      await sleep(500, undefined, { signal });
    }
    if (
      !yes(status.isDone) ||
      !no(status.isFinalized) ||
      !no(status.eventIsTruncated) ||
      yes(status.isPartial)
    )
      warnings.add("Splunk did not establish full completion.");
    if (
      (status.earliestTime !== undefined &&
        Date.parse(status.earliestTime) / 1000 !== plan.earliest_time) ||
      (status.latestTime !== undefined &&
        Date.parse(status.latestTime) / 1000 !== plan.latest_time)
    )
      warnings.add("Reported search bounds differ from the requested window.");
    const total = countOf(status.resultCount);
    if (!Number.isFinite(total))
      throw new Incomplete("Missing Splunk result count.");
    if (total >= plan.max_count || countOf(status.eventCount) !== total)
      warnings.add("Result cap reached or counts disagree.");

    const end = Math.min(total, plan.max_count);
    for (let offset = 0; offset < end;) {
      const count = Math.min(100, end - offset);
      const params = new URLSearchParams({
        output_mode: "json",
        offset,
        count,
      });
      for (const field of fields.split(" ")) params.append("f", field);
      const page = await api(`/services/search/v2/${path}/results?${params}`);
      if (
        !no(page.preview) ||
        countOf(page.init_offset) !== offset ||
        !Array.isArray(page.results) ||
        page.results.length > count
      )
        throw new Incomplete("Invalid Splunk result page.");
      for (const row of page.results) {
        const event = project(row, scope, plan);
        if (event) results.push(event);
        else warnings.add("Skipped invalid or out-of-scope results.");
      }
      if (page.results.length < count)
        throw new Incomplete("Incomplete Splunk result page.");
      offset += count;
    }
    if (new Set(results.map((row) => row.ref)).size !== results.length)
      warnings.add("Duplicate event references.");
  } catch (error) {
    notChecked = results.length === 0;
    warnings.add(
      error instanceof Incomplete
        ? error.message
        : signal.aborted
          ? "Search timed out."
          : "HTTPS request or JSON response failed.",
    );
  }
  const { service, environment, route, earliest, latestExclusive } = scope;
  return {
    scope: { service, environment, route, earliest, latestExclusive },
    detector: plan.detector,
    deniedSources,
    notChecked,
    job,
    results,
    complete: warnings.size === 0,
    warnings: [...warnings],
  };
}
