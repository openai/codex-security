import check from "node:assert/strict";
import { readFile, stat, writeFile } from "node:fs/promises";
import { join, posix, resolve, win32 } from "node:path";
import { pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";
import {
  hashText,
  validateExperiment,
  type ExperimentConfig,
  type RunRecord,
  type Variant,
} from "./experiment.mts";
import type { Fixture, SourceCase } from "./fixtures.mts";
import {
  sumKnown,
  summarizeAttempts,
  usageFields,
  variants,
} from "./summary.mts";

function mapFields<K extends string, V>(
  fields: readonly K[],
  value: (field: K) => V,
) {
  return Object.fromEntries(fields.map((key) => [key, value(key)])) as Record<
    K,
    V
  >;
}

function rate(numerator: number | null, denominator: number) {
  return numerator === null || denominator === 0
    ? null
    : numerator / denominator;
}

function delta(base: number | null, cand: number | null) {
  return base === null || cand === null ? null : cand - base;
}

const BASELINE_SCHEMA_VERSION = 1;
type Snapshot = Record<string, string>;
interface SavedExperiment extends ExperimentConfig {
  reasoningEffort?: string | null;
  evaluator: Snapshot;
  source: Snapshot;
  plugin?: Snapshot;
  sdk?: Snapshot;
  packageVersions?: Record<string, string>;
  codexExecutable?: {
    command?: string;
    files: { path?: string; sha256: string }[];
  };
}

function digest(value: string) {
  check(
    typeof value === "string" && /^[\da-f]{64}$/u.test(value),
    "Expected SHA-256 hex digest.",
  );
  return value;
}

function snapshotEntries(files: Snapshot) {
  return Object.keys(files)
    .sort()
    .map((path) => [path, digest(files[path]!)] as const);
}

export function hashSnapshotMap(files: Snapshot) {
  return hashText(JSON.stringify(snapshotEntries(files)));
}

function stringMap(values: Snapshot): Snapshot {
  check(
    !!values && typeof values === "object" && !Array.isArray(values),
    "Expected a snapshot map.",
  );
  for (const [key, value] of Object.entries(values))
    check(
      !!key.trim() && !win32.isAbsolute(key) && typeof value === "string",
      "Invalid snapshot entry.",
    );
  return values;
}

type BaselineCase = SourceCase & { fileSha256: string };
function corpusCases(entries: BaselineCase[], source: Snapshot) {
  const ids = new Set<string>();
  return entries.map(({ id, path, line, endLine = line, cwes, fileSha256 }) => {
    check(!!id.trim() && !ids.has(id), `Invalid or duplicate case ID: ${id}`);
    ids.add(id);
    check(
      typeof path === "string" &&
        Object.hasOwn(source, path) &&
        source[path] === fileSha256,
      `Case ${id} source mismatch.`,
    );
    check(
      Number.isSafeInteger(line) &&
        line > 0 &&
        Number.isSafeInteger(endLine) &&
        endLine >= line,
      `Invalid case span: ${id}`,
    );
    check(
      cwes.length > 0 && cwes.every((cwe) => !!cwe.trim()),
      `Missing CWE: ${id}`,
    );
    return {
      id,
      path,
      line,
      ...(endLine > line ? { endLine } : {}),
      cwes: [...new Set(cwes)].sort(),
      fileSha256,
    };
  });
}

function projectRun(run: RunRecord) {
  if (run.status === "failed") return run;
  const { safeControlDetails, unmatchedFindings, evidenceErrors, ...scores } =
    run.report;
  check(
    Array.isArray(unmatchedFindings) && Array.isArray(evidenceErrors),
    "Invalid grading observations.",
  );
  return {
    ...run,
    report: {
      ...scores,
      safeControlAccusations: safeControlDetails.map(
        (entry) => entry.controlIds,
      ),
      unmatchedFindingsCount: unmatchedFindings.length,
      evidenceErrorsCount: evidenceErrors.length,
    },
  };
}

type ProjectedRun = ReturnType<typeof projectRun>;
type Score = Extract<ProjectedRun, { status: "completed" }>["report"];

function count(value: number) {
  check(
    Number.isSafeInteger(value) && value >= 0,
    "Expected a nonnegative integer count.",
  );
  return value;
}

function verifyFields(
  declared: Record<string, unknown>,
  measured: Record<string, unknown>,
  message: string,
) {
  for (const [key, value] of Object.entries(measured))
    check.deepEqual(declared[key], value, `${message}: ${key}`);
}

function checkedReport(
  report: Score,
  positives: BaselineCase[],
  controls: Set<string>,
) {
  const { passed, needsAdjudication, safeControlAccusations } = report;
  const cases = report.cases.map(({ id, found }) => ({ id, found }));
  check(
    cases.length === positives.length &&
      cases.every(
        ({ id, found }, i) =>
          id === positives[i]!.id && typeof found === "boolean",
      ),
    "Run cases do not match corpus positives.",
  );
  check(
    Array.isArray(safeControlAccusations),
    "Invalid safe-control accusations.",
  );
  for (const ids of safeControlAccusations)
    check(
      Array.isArray(ids) && ids.length && ids.every((id) => controls.has(id)),
      "Invalid safe-control accusations.",
    );

  const matchedIds = cases.filter((c) => c.found).map((c) => c.id);
  const measured = {
    matchedIds,
    foundCount: matchedIds.length,
    expectedCount: cases.length,
    recall: matchedIds.length / cases.length,
    safeControlFindings: safeControlAccusations.length,
  };
  verifyFields(report, measured, "Run metric mismatch");
  const unmatchedFindingsCount = count(report.unmatchedFindingsCount);
  check(
    typeof passed === "boolean" &&
      typeof needsAdjudication === "boolean" &&
      (needsAdjudication ||
        !(measured.safeControlFindings || unmatchedFindingsCount)),
    "Invalid grading status.",
  );
  const evidenceErrorsCount = count(report.evidenceErrorsCount);
  check(
    !passed ||
      (measured.foundCount === measured.expectedCount &&
        !needsAdjudication &&
        !evidenceErrorsCount),
    "Passing run has missing cases or grading issues.",
  );
  return {
    passed,
    needsAdjudication,
    cases,
    ...measured,
    duplicateFindings: count(report.duplicateFindings),
    safeControlAccusations,
    unmatchedFindingsCount,
    evidenceErrorsCount,
  };
}

function runUsage(usage: unknown) {
  if (usage == null) return null;
  check(
    typeof usage === "object" && !Array.isArray(usage),
    "Invalid token usage.",
  );
  return mapFields(usageFields, (field) => {
    const value = (usage as Record<string, number | null>)[field];
    return value == null ? null : count(value);
  });
}

function checkedRuns(
  runs: ProjectedRun[],
  { pairs, budgetMinutes }: ExperimentConfig,
  positives: BaselineCase[],
  controls: BaselineCase[],
) {
  const controlIds = new Set(controls.map((entry) => entry.id));
  const seen = new Set<string>();
  const checked = runs.map((run) => {
    const {
      pair,
      variant,
      startedAt,
      elapsedMs,
      advisoryBudgetMinutes = null,
      promptSha256,
    } = run;
    const key = `${pair}/${variant}`;
    check(
      variants.includes(variant) &&
        Number.isSafeInteger(pair) &&
        pair > 0 &&
        pair <= pairs,
      `Invalid pair/variant: ${key}`,
    );
    check(!seen.has(key), `Duplicate run for pair ${key}`);
    seen.add(key);
    check(
      !!startedAt.trim() &&
        Number.isFinite(elapsedMs) &&
        elapsedMs >= 0 &&
        (advisoryBudgetMinutes === null ||
          (variant === "time-aware" &&
            advisoryBudgetMinutes === budgetMinutes)),
      `Invalid timing: ${key}`,
    );
    const metadata = {
      pair,
      variant,
      startedAt,
      elapsedMs,
      advisoryBudgetMinutes,
      promptSha256: promptSha256 === null ? null : digest(promptSha256),
      usage: runUsage(run.usage),
    };
    if (run.status === "failed") {
      check(typeof run.error === "string", "Missing failure diagnostic.");
      return { ...metadata, status: run.status, error: run.error };
    }
    check(run.status === "completed", "Invalid run status.");
    return {
      ...metadata,
      status: run.status,
      report: checkedReport(run.report, positives, controlIds),
    };
  });
  return checked.sort(
    (a, b) =>
      a.pair - b.pair ||
      variants.indexOf(a.variant) - variants.indexOf(b.variant),
  );
}

function projectExperiment(experiment: SavedExperiment) {
  const { plugin, sdk, codexExecutable } = experiment;
  return {
    ...experiment,
    reasoningEffort: experiment.reasoningEffort ?? null,
    packageVersions: experiment.packageVersions ?? {},
    digests: {
      pluginSha256: plugin ? hashSnapshotMap(plugin) : null,
      sdkSha256: sdk ? hashSnapshotMap(sdk) : null,
      codexExecutableSha256:
        codexExecutable?.files.map((file) => file.sha256) ?? [],
    },
  };
}

export function createReleaseBaseline({
  experiment,
  fixture,
  runs,
}: {
  experiment: SavedExperiment;
  fixture: Fixture;
  runs: RunRecord[];
}) {
  const files = Object.fromEntries(
    Object.entries(fixture.files).map(([path, text]) => [path, hashText(text)]),
  );
  check.deepEqual(
    files,
    experiment.source,
    "Experiment hashes do not match fixture.files.",
  );
  const cases = (entries: SourceCase[]) =>
    entries.map((entry) => ({ ...entry, fileSha256: files[entry.path] }));
  return prepareBaseline({
    schemaVersion: BASELINE_SCHEMA_VERSION,
    experiment: projectExperiment(experiment),
    corpus: {
      positives: cases(fixture.positives),
      controls: cases(fixture.controls),
    },
    runs: runs.map(projectRun),
  });
}

function prepareBaseline(input: unknown) {
  const value = input as {
    schemaVersion: number;
    experiment: ReturnType<typeof projectExperiment>;
    corpus: { positives: BaselineCase[]; controls: BaselineCase[] };
    runs: ProjectedRun[];
  };
  check(
    value?.schemaVersion === BASELINE_SCHEMA_VERSION,
    "Unsupported ReleaseBaseline schemaVersion.",
  );
  const config = validateExperiment(value.experiment);
  const { digests, reasoningEffort, packageVersions } = value.experiment;
  check(
    reasoningEffort === null || typeof reasoningEffort === "string",
    "Invalid reasoning effort.",
  );
  const source = stringMap(value.experiment.source);
  for (const path of Object.keys(source))
    check(
      path !== "." &&
        path !== ".." &&
        !path.startsWith("../") &&
        posix.normalize(path) === path,
      "Invalid fixture file path.",
    );
  const evaluator = stringMap(value.experiment.evaluator);
  const positives = corpusCases(value.corpus.positives, source);
  const controls = corpusCases(value.corpus.controls, source);
  check(positives.length > 0, "Missing positive cases.");
  return {
    schemaVersion: BASELINE_SCHEMA_VERSION,
    experiment: {
      ...config,
      source,
      evaluator,
      reasoningEffort,
      packageVersions: stringMap(packageVersions),
      digests: {
        evaluatorSha256: hashSnapshotMap(evaluator),
        fixturesModuleSha256: evaluator["fixtures.mts"] ?? null,
        sourceSha256: hashSnapshotMap(source),
        pluginSha256:
          digests.pluginSha256 === null ? null : digest(digests.pluginSha256),
        sdkSha256:
          digests.sdkSha256 === null ? null : digest(digests.sdkSha256),
        codexExecutableSha256: digests.codexExecutableSha256.map(digest),
      },
    },
    corpus: { positives, controls },
    runs: checkedRuns(value.runs, config, positives, controls),
  };
}

type ReleaseBaseline = ReturnType<typeof prepareBaseline>;

export function validateReleaseBaseline(input: unknown) {
  const baseline = prepareBaseline(input);
  verifyFields(
    (input as ReleaseBaseline).experiment.digests,
    baseline.experiment.digests,
    "Baseline snapshot digest mismatch",
  );
  return baseline;
}

export async function loadBaseline(path: string) {
  const json = async (file: string) => JSON.parse(await readFile(file, "utf8"));
  if (!(await stat(path)).isDirectory())
    return validateReleaseBaseline(await json(path));
  return createReleaseBaseline({
    experiment: await json(join(path, "experiment.json")),
    fixture: await json(join(path, "fixture.json")),
    runs: await json(join(path, "runs.json")),
  });
}

function diffEntries<T>(before: Map<string, T>, after: Map<string, T>) {
  const comparable: string[] = [];
  const changed: string[] = [];
  const removed: string[] = [];
  for (const [id, value] of before) {
    if (!after.has(id)) removed.push(id);
    else if (isDeepStrictEqual(value, after.get(id))) comparable.push(id);
    else changed.push(id);
  }
  const added = [...after.keys()].filter((id) => !before.has(id));
  return { comparable, added, removed, changed };
}

function diffCorpus(base: ReleaseBaseline, cand: ReleaseBaseline) {
  const byId = (cases: BaselineCase[]) => new Map(cases.map((c) => [c.id, c]));
  const { comparable, ...changes } = diffEntries(
    new Map(snapshotEntries(base.experiment.source)),
    new Map(snapshotEntries(cand.experiment.source)),
  );
  return {
    positives: diffEntries(
      byId(base.corpus.positives),
      byId(cand.corpus.positives),
    ),
    controls: diffEntries(
      byId(base.corpus.controls),
      byId(cand.corpus.controls),
    ),
    sourceFiles: { unchanged: comparable, ...changes },
  };
}

function summarizeArm(
  baseline: ReleaseBaseline,
  variant: Variant,
  corpus: ReturnType<typeof diffCorpus>,
) {
  const attempts = baseline.runs.filter((run) => run.variant === variant);
  const reports = attempts
    .filter((r) => r.status === "completed")
    .map((r) => r.report);
  const failures = attempts
    .filter((r) => r.status === "failed")
    .map(({ pair, error }) => ({ pair, error }));
  const shared = corpus.positives.comparable;
  const controls = new Set(corpus.controls.comparable);
  const hits = reports.map((report) => new Set(report.matchedIds));
  const sharedHits = hits.map(
    (ids) => shared.filter((id) => ids.has(id)).length,
  );
  const sum = (select: (report: (typeof reports)[number]) => number) =>
    sumKnown(reports.map(select));
  const foundCount = sum((r) => r.foundCount);
  return {
    caseRecall(id: string) {
      return rate(hits.filter((ids) => ids.has(id)).length, reports.length);
    },
    metrics: {
      ...summarizeAttempts(attempts, reports.length),
      missing: baseline.experiment.pairs - attempts.length,
      failures,
      foundCount,
      rawRecall: rate(
        foundCount,
        reports.length * baseline.corpus.positives.length,
      ),
      comparableRecall: rate(
        sumKnown(sharedHits),
        reports.length * shared.length,
      ),
      comparableHitsPerRun: sharedHits,
      duplicateFindings: sum((r) => r.duplicateFindings),
      safeControlFindings: sum((r) => r.safeControlFindings),
      comparableSafeControlFindings: controls.size
        ? sum(
            (r) =>
              r.safeControlAccusations.filter((ids) =>
                ids.some((id) => controls.has(id)),
              ).length,
          )
        : null,
      unmatchedFindings: sum((r) => r.unmatchedFindingsCount),
      evidenceErrors: sum((r) => r.evidenceErrorsCount),
      adjudicationRequiredRuns: reports.filter((r) => r.needsAdjudication)
        .length,
    },
  };
}

export function compareBaselines(
  baseline: ReleaseBaseline,
  candidate: ReleaseBaseline,
) {
  const corpus = diffCorpus(baseline, candidate);
  const before = baseline.experiment;
  const after = candidate.experiment;
  const grader = before.evaluator["grade.mts"];
  const nextGrader = after.evaluator["grade.mts"];
  return {
    graderChanged: grader && nextGrader ? grader !== nextGrader : null,
    changedExperiment: (Object.keys(before) as (keyof typeof before)[]).filter(
      (key) => !isDeepStrictEqual(before[key], after[key]),
    ),
    corpus,
    arms: mapFields(variants, (variant) => {
      const { caseRecall: baselineRecall, metrics: b } = summarizeArm(
        baseline,
        variant,
        corpus,
      );
      const { caseRecall: candidateRecall, metrics: c } = summarizeArm(
        candidate,
        variant,
        corpus,
      );
      return {
        baseline: b,
        candidate: c,
        delta: {
          comparableRecall: delta(b.comparableRecall, c.comparableRecall),
          meanUsage: mapFields(
            [...usageFields, "total_tokens"] as const,
            (field) =>
              delta(
                rate(b.usage[field], b.attempted),
                rate(c.usage[field], c.attempted),
              ),
          ),
        },
        cases: corpus.positives.comparable.map((id) => ({
          id,
          baseline: baselineRecall(id),
          candidate: candidateRecall(id),
        })),
      };
    }),
  };
}

async function main([command, ...args]: string[]) {
  const inputs = command === "export" ? 1 : command === "compare" ? 2 : 0;
  if (!inputs || args.length < inputs || args.length > inputs + 1) {
    process.stderr.write(
      "Usage:\n  baseline.mts export <run-dir> [output.json]\n  baseline.mts compare <baseline-path> <candidate-path> [output.json]\n",
    );
    process.exitCode = 1;
    return;
  }
  const baseline = await loadBaseline(args[0]!);
  const result =
    inputs === 1
      ? baseline
      : compareBaselines(baseline, await loadBaseline(args[1]!));
  const text = JSON.stringify(result, null, 2) + "\n";
  const output = args[inputs];
  if (output === undefined) process.stdout.write(text);
  else await writeFile(output, text, { flag: "wx", mode: 0o600 });
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(resolve(process.argv[1])).href
) {
  await main(process.argv.slice(2));
}
