// Benchmark independent updates from one frozen deployment. Keep the CLI's
// verdict for each release, without assuming a production release frequency.
import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import { basename, join, resolve } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { readPlan } from "../../sdk/typescript/bin/optimize-container/run.mjs";
import { resolveDocker } from "../../sdk/typescript/bin/optimize-container/scripts/compare.mjs";
import { hasUnpricedTie } from "../../sdk/typescript/bin/optimize-container/scripts/layers.mjs";
import { runPlan } from "./run-plan.mjs";

function baseline(plan) {
  const snapshot = structuredClone(plan);
  for (const service of snapshot.services ?? [snapshot]) {
    assert(
      service.updatedSource &&
        service.updateValidation &&
        service.candidates?.length &&
        service.candidates.every((pair) => pair.updatedApp),
      "Every release needs measured rebuilds and updateValidation for each service",
    );
    delete service.updatedSource;
    delete service.updateValidation;
    for (const pair of service.candidates) delete pair.updatedApp;
  }
  return snapshot;
}

function costs(pair) {
  const key = pair.indexes
    ? { indexes: pair.indexes }
    : { app: pair.id, dev: pair.dev };
  if (!pair.compatible) return { ...key, error: pair.error };
  const { fleet, update } = pair.layerCosts;
  return {
    ...key,
    appBytes: pair.bytes,
    savedBytes: pair.savedBytes,
    pairBytes: pair.pairBytes ?? pair.layerCosts.pairBytes,
    updateBytes: update ? update.appBytes : pair.updateBytes,
    gzipUpdateBytes: pair.transfer?.updateBytes,
    ...pair.savings,
    fleet,
  };
}

function summarize(name, report) {
  const services = report.services ?? [report];
  const error =
    report.error ?? services.find((s) => s.source.error)?.source.error;
  if (error) return { name, error };

  for (const service of services) {
    assert.equal(service.updateMode, "measured");
    assert.equal(service.source.updateValidation?.verified, true);
    for (const pair of service.candidates)
      if (pair.compatible) assert.equal(pair.updateValidation?.verified, true);
  }
  const options = report.configurations ?? report.candidates;
  const selected =
    report.selected === null
      ? null
      : options.findIndex((pair) => isDeepStrictEqual(pair, report.selected));
  assert.notEqual(selected, -1, "Selected option missing from CLI report");
  const incomplete = options.some((pair) =>
    pair.indexes
      ? pair.indexes.some(
          (index, i) => services[i].candidates[index]?.incomplete,
        )
      : pair.incomplete,
  );
  // Never count a missing price as evidence that keeping the original wins.
  const unknown = options.some((pair) => {
    if (!pair.compatible) return false;
    // A fleet with cached peers can be priced even when the standalone
    // production images cannot. Both savings are required by the CLI.
    if (pair.savedBytes == null) return true;
    const { fleet } = pair.layerCosts;
    return fleet
      ? fleet.savedBytes == null || fleet.afterOneUpdateSavedBytes == null
      : pair.savings.minimumSavedBytes == null;
  });
  return {
    name,
    selected,
    error: incomplete
      ? "Incomplete candidate evaluation"
      : unknown || hasUnpricedTie(options, options[selected], services)
        ? "Missing costs for a compatible option"
        : undefined,
    sourceUpdateBytes: report.configurations
      ? report.sourceUpdateBytes
      : options.find((p) => p.layerCosts?.update)?.layerCosts.update
          .sourceBytes,
    sourceGzipUpdateBytes: report.transfer?.sourceUpdateBytes,
    transferWarnings: report.transfer?.warnings,
    options: options.map(costs),
  };
}

export async function compareReleases(entries, compare) {
  assert(entries.length >= 2, "Supply at least two independent releases");
  const original = baseline(entries[0].plan);
  const sources = new Set();
  for (const { plan } of entries) {
    assert.deepEqual(
      baseline(plan),
      original,
      "Only the rebuilt IDs and updateValidation may differ between releases",
    );
    const key = JSON.stringify(
      (plan.services ?? [plan]).map((s) => s.updatedSource),
    );
    assert(!sources.has(key), "Repeated source rebuild across releases");
    sources.add(key);
  }
  const releases = [];
  for (const [index, { name, plan }] of entries.entries()) {
    const report = await compare(name, plan, index);
    releases.push(summarize(name, report));
    if (report.cleanupFailed) break;
  }

  const choices = new Set(releases.map(({ selected }) => selected));
  const status = releases.some((release) => release.error)
    ? "inconclusive"
    : choices.size === 1
      ? "stable"
      : "changed";
  return { status, releases };
}

async function main(display, output, ...paths) {
  assert(
    output && paths.length >= 2,
    "Usage: node evals/optimize-container/releases.mjs NEW_DIRECTORY PLAN PLAN [...]",
  );
  const entries = paths.map((path) => ({
    name: basename(path),
    plan: readPlan(path),
  }));
  const dir = resolve(output);
  await mkdir(dir, { mode: 0o700 });
  // Preserve relative Docker settings and exclude every original plan from
  // executable lookup. The child CLI also protects its snapshot directory.
  const { environment } = await resolveDocker(paths);
  const summary = await compareReleases(entries, (name, plan, i) => {
    console.log(i + 1, display(name));
    return runPlan(dir, String(i + 1), plan, environment);
  });
  await writeFile(
    join(dir, "summary.json"),
    JSON.stringify(summary, null, 2) + "\n",
  );
  for (const [i, { name, selected, error }] of summary.releases.entries())
    console.log(
      i + 1,
      display(name),
      display(
        error ?? (selected === null ? "keep original" : "option " + selected),
      ),
    );
  console.log(summary.status);
  if (summary.status === "inconclusive") process.exitCode = 1;
}

if (import.meta.main) {
  const { formatSecurityPolicyText: display } =
    await import("../../sdk/typescript/dist/security-policy.js");
  await main(display, ...process.argv.slice(2)).catch((error) => {
    console.error(display(error.message));
    process.exitCode = 1;
  });
}
