#!/usr/bin/env node
import type { SastBenchRecord } from "../../types.ts";
import assert from "node:assert/strict";
import path from "node:path";
import { execFileSync } from "node:child_process";
import test from "node:test";
import { buildHydrationPlan, parseArgs } from "./hydrate-sastbench-repos.mts";

import {
  REPRESENTATIVE_SAMPLE_SPEC,
  generateTests,
  generateSampleTests,
  selectRepresentativeSample,
  validateDataset,
} from "./sastbench-lib.mts";

assert.deepEqual(REPRESENTATIVE_SAMPLE_SPEC, {
  profile: "representative-100-v1",
  seed: "sastbench-representative-v1",
  labelCounts: {
    true_positive: 40,
    false_positive: 60,
  },
});

const sha = "0123456789abcdef0123456789abcdef01234567";
const repo = "example/project";
const positive = {
  finding_id: "upstream-label-bearing-id",
  repo_name: repo,
  repo_url: "https://github.com/example/project",
  commit_hash: sha,
  ground_truth: "true_positive",
  metadata: { source: "cve", cwe_id: "CWE-79" },
  to_analyzer: {
    vulnerability_type: "CWE-79",
    vulnerability_name: "Cross-site Scripting",
    description: "Unescaped comment",
    locations: [
      {
        file: "src/render.js",
        function: "renderComment",
        line_start: 41,
        line_end: 47,
      },
    ],
    commit_context: { repo, commit: sha },
  },
} satisfies SastBenchRecord;
const negative = {
  ...positive,
  ground_truth: "false_positive",
} satisfies SastBenchRecord;
const analyzer = positive.to_analyzer;
const targetRoot = path.resolve("sastbench-targets");
const cacheRoot = path.resolve("cache");
const pair = {
  caseCount: 2,
  labelCounts: { true_positive: 1, false_positive: 1 },
};

test("the loader rejects a wrong corpus size, label balance or analyzed revision", () => {
  assert.deepEqual(validateDataset([positive, negative], pair), pair);
  assert.throws(
    () => validateDataset([positive, negative]),
    /case count mismatch/,
  );
  assert.throws(
    () => validateDataset([positive, positive], pair),
    /true_positive count mismatch/,
  );
  assert.throws(
    () =>
      validateDataset(
        [positive, { ...negative, ground_truth: "unknown" }],
        pair,
      ),
    /unsupported ground_truth/,
  );
  assert.throws(
    () =>
      validateDataset(
        [positive, { ...negative, commit_hash: "2".repeat(40) }],
        pair,
      ),
    /commit_context\.commit/,
  );
});

test("rejects malformed sampling and ticket fields before generating prompts", () => {
  const noRepo = {
    ...analyzer,
    commit_context: { commit: negative.commit_hash },
  };
  assert.throws(
    () =>
      validateDataset([positive, { ...negative, to_analyzer: noRepo }], pair),
    /repo/,
  );
  assert.throws(
    () =>
      validateDataset(
        [positive, { ...negative, metadata: { languages: "JavaScript" } }],
        pair,
      ),
    /languages/,
  );
});

test("sparse scanner fields retain file-level and zero-width anchors in the generated prompt", () => {
  const sparse = {
    ...negative,
    to_analyzer: {
      ...analyzer,
      vulnerability_name: "",
      description: "",
      locations: [
        { file: "sparse.js", line_start: 0, line_end: 100 },
        { file: "empty.js", line_start: 54, line_end: 53 },
      ],
    },
  };
  const dataset = [positive, sparse];
  validateDataset(dataset, pair);
  const [full, empty] = generateTests({ dataset, targetRoot });
  assert.match(full.vars.finding_input, /src\/render\.js:41-47/);
  assert.match(full.vars.finding_input, /Unescaped comment/);
  assert.match(empty.vars.finding_input, /title: CWE-79\n/);
  assert.doesNotMatch(empty.vars.finding_input, /claim:/);
  assert.match(empty.vars.finding_input, /sparse\.js:0-100/);
  assert.match(empty.vars.finding_input, /empty\.js:54-53/);
});

test("opaque prompt paths hydrate once per revision, sharing only the repository cache", () => {
  const otherSha = "2".repeat(40);
  const other = {
    ...positive,
    commit_hash: otherSha,
    to_analyzer: { ...analyzer, commit_context: { repo, commit: otherSha } },
  };
  const dataset = [positive, negative, other];
  const jobs = buildHydrationPlan(dataset, { cacheRoot, targetRoot });
  const cached = path.join(cacheRoot, "repo-acb9cf7430784a93.git");
  const first = path.join(targetRoot, "state-76ede83ac8d887c8");
  const second = path.join(targetRoot, "state-3e6a17d33e38470f");
  assert.equal(jobs.length, 2);
  assert.partialDeepStrictEqual(jobs, [
    {
      repoUrl: positive.repo_url,
      commitHash: sha,
      cacheDir: cached,
      targetDir: first,
      caseCount: 2,
    },
    {
      repoUrl: positive.repo_url,
      commitHash: otherSha,
      cacheDir: cached,
      targetDir: second,
      caseCount: 1,
    },
  ]);
  const rows = generateTests({ dataset, targetRoot });
  assert.deepEqual(
    rows.map((row) => [
      row.vars.case_id,
      row.metadata.ground_truth,
      row.vars.target_repo,
    ]),
    [
      ["sastbench-000000", "true_positive", first],
      ["sastbench-000001", "false_positive", first],
      ["sastbench-000002", "true_positive", second],
    ],
  );
  for (const { metadata, vars } of rows) {
    assert.equal(metadata.case_id, vars.case_id);
    assert.deepEqual(Object.keys(vars).sort(), [
      "case_id",
      "finding_input",
      "target_repo",
    ]);
    assert.doesNotMatch(
      vars.finding_input,
      /true_positive|false_positive|ground_truth|upstream-label-bearing-id|\bcve\b/,
    );
  }
  assert.throws(
    () =>
      buildHydrationPlan([
        positive,
        { ...other, repo_url: "https://example.invalid/other" },
      ]),
    /multiple repository URLs/,
  );
  assert.equal(parseArgs(["--", "--dry-run"]).dryRun, true);
  assert.throws(() => parseArgs(["--target-root", "--dry-run"]), {
    code: "ERR_PARSE_ARGS_INVALID_OPTION_VALUE",
  });
});

test("the representative sample allocates excess slots to large strata and weights each selected case", () => {
  const dataset = [1, 1, 1, 1, 1, 1, 3, 11, 4, 10].map((size, index) => ({
    ...(index < 8 ? positive : negative),
    to_analyzer: {
      ...analyzer,
      locations: Array(size).fill(analyzer.locations[0]),
    },
  }));
  const sampleSpec = {
    profile: "small",
    seed: "test",
    labelCounts: { true_positive: 4, false_positive: 1 },
  };
  const rows = generateSampleTests({ dataset, sampleSpec });
  // Six single-location positives occupy two slots. Each remaining stratum gets one.
  assert.deepEqual(
    rows.map(({ metadata }) => [
      metadata.sample_stratum,
      metadata.sample_weight,
    ]),
    [
      ["true_positive:1", 3],
      ["true_positive:1", 3],
      ["true_positive:2-3", 1],
      ["true_positive:11+", 1],
      ["false_positive:4-10", 2],
    ],
  );
  assert.equal(rows[3].vars.case_id, "sastbench-000007");
  assert.equal(new Set(rows.map((row) => row.vars.case_id)).size, 5);
  for (const { metadata, vars } of rows) {
    assert.equal(metadata.sample_profile, "small");
    assert.ok(!("sample_weight" in vars));
  }
});

test("v1 collation preserves the established cohort across punctuation and case", () => {
  const collationRepositories = [
    "example/a-b",
    "example/a_b",
    "example/A",
    "example/a",
    "example/Z",
    "example/z",
  ];
  const collationDataset = Array.from(
    { length: 48 },
    (_, index): SastBenchRecord => ({
      ...positive,
      repo_name: collationRepositories[index % collationRepositories.length],
      ground_truth: index < 24 ? "true_positive" : "false_positive",
      metadata: {
        cwe_id: "CWE-79",
        languages: ["JavaScript"],
      },
      to_analyzer: {
        ...positive.to_analyzer,
        locations: [
          {
            ...positive.to_analyzer.locations[0],
            file: `src/file-${index}.js`,
          },
        ],
      },
    }),
  );
  assert.deepEqual(
    selectRepresentativeSample(collationDataset, {
      profile: "test-v1-collation",
      seed: "test-v1-collation",
      labelCounts: { true_positive: 6, false_positive: 6 },
    }).map(({ index }) => index),
    [0, 1, 10, 14, 21, 22, 32, 34, 36, 37, 44, 46],
  );
});
test("inherited locale cannot change which accented repository is sampled", () => {
  const localeRecords = ["true_positive", "false_positive"].flatMap(
    (ground_truth) =>
      ["a", "ä", "z", "Z", "_", "å"].map((repo_name) => ({
        ...positive,
        ground_truth,
        repo_name,
      })),
  );
  const sampleProgram = `import { selectRepresentativeSample } from ${JSON.stringify(new URL("./sastbench-lib.mts", import.meta.url).href)}; console.log(JSON.stringify(selectRepresentativeSample(${JSON.stringify(localeRecords)}, {profile:'test',seed:'test',labelCounts:{true_positive:2,false_positive:2}}).map(entry => entry.index)));`;
  const localeSample = (locale: string) =>
    execFileSync(
      process.execPath,
      [
        "--experimental-strip-types",
        "--input-type=module",
        "--eval",
        sampleProgram,
      ],
      {
        encoding: "utf8",
        env: { ...process.env, LANG: locale, LC_ALL: locale },
      },
    );
  assert.equal(localeSample("en_US.UTF-8"), localeSample("sv_SE.UTF-8"));
});
