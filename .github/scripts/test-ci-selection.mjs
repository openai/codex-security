import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import * as fs from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { selectChecks, selectLockfileAudits } from "./select-ci-checks.mjs";
import { failedChecks } from "./check-ci-results.mjs";

const select = (paths, options = {}) =>
  selectChecks(paths, { event: "pull_request", ...options });

const build = ["package", "compatibility"];
const sdkJobs = [...build, "test", "windows-test"];
const pluginJobs = ["mcp", "plugin-host", "plugin-source"];
const sourceJobs = [...sdkJobs, "container-validate", ...pluginJobs];
const optionalJobs = [
  ...sourceJobs,
  "workflow-quality",
  "action-ci",
  "eval-contracts",
  "wolfi-build",
];

function required(...selected) {
  const jobs = { "static-checks": true };
  for (const name of optionalJobs) jobs[name] = selected.includes(name);
  return jobs;
}

function resultsFor({ required }) {
  const needs = {
    "classify-changes": {
      result: "success",
      outputs: { required: JSON.stringify(required) },
    },
  };
  for (const [name, selected] of Object.entries(required))
    needs[name] = { result: selected ? "success" : "skipped" };
  needs["action-ci"].outputs = { passed: "true" };
  return needs;
}

const matrix = (...include) => ({ include });
const ubuntuNode = (node) => ({ os: "ubuntu-latest", node });
const ubuntuPython = (python) => ({ os: "ubuntu-latest", python, markers: "" });
const ubuntuNode24Install = matrix(ubuntuNode("24"));
const baselineNode = ["22.13.0", "24.0.0", "24", "26.0.0"].map(ubuntuNode);
const macNode = { os: "macos-latest", node: "22.13.0" };
const windowsNode = { os: "windows-latest", node: "22.13.0" };
const nativePython = [
  {
    os: "macos-latest",
    python: "3.12",
    markers: "cross_platform or native_macos",
  },
  {
    os: "windows-latest",
    python: "3.12",
    markers: "cross_platform or native_windows",
  },
];

const regularSource = {
  required: required(...sourceJobs, "eval-contracts"),
  "compatibility-matrix": matrix(...baselineNode, macNode, windowsNode),
  "python-matrix": matrix(ubuntuPython("3.12"), ...nativePython),
};
const fullQualification = {
  required: { ...required(...optionalJobs), "wolfi-build": false },
  "compatibility-matrix": matrix(
    ...baselineNode,
    ubuntuNode("26"),
    macNode,
    windowsNode,
    { ...windowsNode, node: "24" },
  ),
  "python-matrix": matrix(
    ...["3.10", "3.12", "3.14"].map(ubuntuPython),
    ...nativePython,
  ),
};

const withWolfi = {
  ...fullQualification,
  required: { ...fullQualification.required, "wolfi-build": true },
};

test("Wolfi and shared release inputs require the PR image smoke test", () => {
  for (const path of [
    "Dockerfile",
    "docker/wolfi/builder.yaml",
    "docker/wolfi/tools.json",
    "docker/wolfi/payload/package-lock.json",
    ".github/workflows/wolfi-update.yml",
    "docker/entrypoint.sh",
    "docker/verify-container-compose.sh",
    "sdk/typescript/scripts/package-provenance.mjs",
  ]) {
    assert.deepEqual(select([path]), withWolfi, path);
    assert.deepEqual(select([path], { event: "push" }), fullQualification);
  }
  assert.equal(
    select(["sdk/typescript/src/record.ts"]).required["wolfi-build"],
    true,
  );
  const needs = resultsFor(select(["docker/wolfi/build-inputs.json"]));
  delete needs["wolfi-build"];
  assert.deepEqual(failedChecks(needs), ["wolfi-build"]);
});

const docs = { ...regularSource, required: required() };

test("the Docker context excludes the test modules skipped by container CI", () => {
  const ignore = ["Dockerfile.dockerignore", ".dockerignore"]
    .map((file) => new URL(`../../${file}`, import.meta.url))
    .find((file) => fs.existsSync(file));
  const rules = fs.readFileSync(ignore, "utf8");
  assert.match(rules, /^plugins\/codex-security\/tests\r?$/m);
  assert.match(rules, /^sdk\/typescript\/tests-ts\/\*\*\/\*\.ts\r?$/m);
  assert.match(rules, /^sdk\/typescript\/tests-ts\/\*\*\/\*\.mts\r?$/m);
  assert.doesNotMatch(rules, /^\s*!/m);
});

test("only edits to existing direct Python contract tests skip independent jobs", (t) => {
  const cwd = fs.mkdtempSync(resolve(tmpdir(), "ci-pytest-"));
  t.after(() => fs.rmSync(cwd, { recursive: true, force: true }));
  const files = join(cwd, "plugins/codex-security/tests");
  const output = join(cwd, "output");
  const script = join(import.meta.dirname, "select-ci-checks.mjs");
  const env = {
    ...process.env,
    EVENT_NAME: "pull_request",
    BASE_CHANGED: "false",
    GITHUB_OUTPUT: output,
  };
  // A Git hook may export its own repository and index into this process.
  for (const name of Object.keys(env))
    if (/^GIT_/iu.test(name)) delete env[name];
  env.GIT_CONFIG_GLOBAL = join(cwd, "empty.gitconfig");
  env.GIT_CONFIG_NOSYSTEM = "1";
  const git = (...args) => execFileSync("git", args, { cwd, env });
  git("init", "-q");
  git("config", "user.name", "CI Fixture");
  git("config", "user.email", "fixture@example.com");
  fs.mkdirSync(files, { recursive: true });
  let revision = 0;
  function commit(...names) {
    for (const name of names)
      fs.writeFileSync(join(files, name), String(revision++));
    git("add", "--force", "plugins");
    git("commit", "-qm", "fixture");
  }
  const native = "../mcp-app/tests/test_upgrade_python_native.ts";
  fs.mkdirSync(join(files, "../mcp-app/tests"), { recursive: true });
  commit("test_2fa.py", native, "conftest.py");
  const reduced = {
    ...fullQualification,
    "compatibility-matrix": matrix(...baselineNode, ubuntuNode("26"), macNode),
    required: required(...build, ...pluginJobs, "workflow-quality"),
  };
  for (const [names, expected] of [
    [["test_2fa.py"], reduced],
    [[native], reduced],
    [["../mcp-app/tests/test_added_python_native.ts"], fullQualification],
    [["test_2fa.py", "test_added.py"], fullQualification],
    [["test_2fa.py", "conftest.py"], fullQualification],
  ]) {
    commit(...names);
    fs.writeFileSync(output, "");
    execFileSync(process.execPath, [script], { cwd, env });
    const lines = fs.readFileSync(output, "utf8").trim().split("\n");
    assert.deepEqual(Object.fromEntries(lines.map((line) => line.split("="))), {
      ...Object.fromEntries(
        Object.entries(expected).map(([key, value]) => [
          key,
          JSON.stringify(value),
        ]),
      ),
      "audit-lockfiles": "",
    });
  }
});

const packaged = {
  ...docs,
  required: required(...build),
  "compatibility-matrix": ubuntuNode24Install,
};

test("documentation selects extra jobs for the guides distributed with each package", () => {
  assert.deepEqual(
    select(["README.md", "docs/bedrock.md", "RELEASING.md"]),
    docs,
  );
  assert.deepEqual(select(["docs/ci.md", "github-action/README.md"]), {
    ...docs,
    required: required("action-ci"),
  });
  assert.deepEqual(select(["sdk/typescript/README.md"]), packaged);
  assert.deepEqual(
    select(["RELEASING.md", "sdk/typescript/docs/cli.md"]),
    packaged,
  );
  // --no-renames returns both paths.
  assert.deepEqual(
    select(["sdk/typescript/docs/hosted-scans.md", "docs/hosted-scans.md"]),
    packaged,
  );
});

test("Action inputs require integration against the built package", () => {
  const paths = [
    "action.yml",
    "github-action/README.md",
    "github-action/src/results.ts",
    "github-action/dist/index.cjs",
    "github-action/dist/post.cjs",
    "github-action/package.json",
    "github-action/package-lock.json",
    "github-action/runtime/package.json",
    "github-action/runtime/package-lock.json",
    "github-action/tests/release.test.mjs",
    "github-action/scripts/release.mjs",
  ];
  const expected = { ...packaged, required: required(...build, "action-ci") };
  for (const path of paths.filter((path) => !path.endsWith(".md")))
    assert.deepEqual(select([path]), expected, path);
  assert.deepEqual(select(paths), expected);
  for (const shared of [
    ["sdk/typescript/src/git-remote.ts"],
    ["sdk/typescript/src/cost.ts", "github-action/README.md"],
  ])
    assert.deepEqual(select(shared), {
      ...regularSource,
      required: required(...sourceJobs, "eval-contracts", "action-ci"),
    });
});

test("each supported eval family selects deterministic contracts", () => {
  const paths = [
    "evals/dependency-reachability/fixtures/mixed-services/notes/package-lock.json",
    "evals/dependency-reachability/grade.mjs",
    "evals/package-application-mapping/run.mjs",
    "evals/standard-time-budget/fixtures.mts",
    "evals/standard-time-budget/experiment.json",
    "evals/standard-time-budget/README.md",
    "evals/triage-finding/package.json",
    "evals/triage-finding/pnpm-lock.yaml",
    "evals/triage-finding/assertions/output.mts",
    "evals/triage-finding/scripts/test-triage-io.mts",
  ];
  const expected = { ...docs, required: required("eval-contracts") };
  for (const path of paths) assert.deepEqual(select([path]), expected, path);
  assert.deepEqual(select(paths), expected);
});

test("ordinary source and helper changes retain the reduced version matrices", () => {
  for (const path of [
    "sdk/typescript/src/index.ts",
    "plugins/codex-security/mcp-app/src/stdio-transport.ts",
    "plugins/codex-security/mcp-app/tests/test_deep_scan_executor.ts",
    "plugins/codex-security/mcp-app/tests/support/fixture.ts",
  ])
    assert.deepEqual(select([path]), regularSource, path);
  assert.deepEqual(
    select(["plugins/codex-security/mcp-app/tests/test_workbench_python.ts"]),
    { ...regularSource, "python-matrix": fullQualification["python-matrix"] },
  );
  assert.deepEqual(
    select([
      "README.md",
      "sdk/typescript/docs/cli.md",
      "sdk/typescript/src/cost.ts",
    ]),
    regularSource,
  );
});

test("Python contracts select all Python versions even alongside SDK test helpers", () => {
  const contract =
    "plugins/codex-security/mcp-app/tests/test_deep_scan_request_identity_python.ts";
  const expected = {
    ...regularSource,
    "python-matrix": fullQualification["python-matrix"],
  };
  assert.deepEqual(select([contract]), expected);
  assert.deepEqual(
    select(["sdk/typescript/tests-ts/support/cli-logs-large.mts", contract]),
    expected,
  );
});

test("SDK test-only PRs skip independent suites and retain any changed eval input", () => {
  const paths = [
    "sdk/typescript/tests-ts/skeleton.test.ts",
    "sdk/typescript/tests-ts/support/test-subprocess.ts",
    "sdk/typescript/tests-ts/support/cli-logs-large.mts",
  ];
  const sdk = {
    ...regularSource,
    required: required(...sdkJobs, "eval-contracts"),
    "compatibility-matrix": ubuntuNode24Install,
  };
  assert.deepEqual(select(paths), { ...sdk, required: required(...sdkJobs) });
  assert.deepEqual(
    select([...paths, "sdk/typescript/tests-ts/codex-dependency-pins.test.ts"]),
    sdk,
  );
  const native =
    "plugins/codex-security/mcp-app/tests/test_upgrade_python_native.ts";
  assert.deepEqual(
    select([...paths, native], { modifiedOnly: true }),
    fullQualification,
  );
  for (const other of ["README.md", "sdk/typescript/src/api.ts"]) {
    assert.deepEqual(select([...paths, other]), regularSource, other);
  }
  assert.deepEqual(
    select([
      ...paths,
      "plugins/codex-security/mcp-app/tests/test_workbench_embedding_python.ts",
    ]),
    { ...regularSource, "python-matrix": fullQualification["python-matrix"] },
  );
  for (const options of [
    { event: "push" },
    { event: "schedule" },
    { event: "workflow_dispatch" },
  ]) {
    assert.deepEqual(select(paths, options), fullQualification);
  }
  assert.deepEqual(select(paths, { baseChanged: true }), withWolfi);
});

test("unknown paths and dependency configuration receive full qualification", () => {
  for (const paths of [
    ["new-runtime/file"],
    ["sdk/typescript/src/new-runtime.json"],
    ["sdk/typescript/src/runtime.mjs"],
    ["sdk/typescript/tests-ts/support/host-cli.mjs"],
    ["sdk/typescript/src/runtime.mts"],
    ["sdk/typescript/src-extra/runtime.ts"],
    ["plugins/codex-security/mcp-app/src/runtime.yaml"],
    ["plugins/codex-security/mcp-app/main.ts"],
    ["other/sdk/typescript/src/runtime.ts"],
    [".npmrc"],
    ["sdk/typescript/.npmrc"],
    ["sdk/typescript/docs/unlisted.md"],
    ["RELEASING.md", "sdk/typescript/src/api.ts"],
    ["sdk/typescript/docs/cli.md", "sdk/typescript/docs/unlisted.md"],
    ["plugins/codex-security/mcp-app/src/.npmrc"],
    ["pnpm-workspace.yaml"],
    ["sdk/typescript/pnpm-workspace.yaml"],
    ["plugins/codex-security/mcp-app/pnpm-workspace.yaml"],
    ["evals/triage-finding/pnpm-workspace.yaml"],
    ["evals/standard-time-budget/fixtures.mts", "sdk/typescript/src/cost.ts"],
    ["evals/triage-finding/fixtures/repo/package.json"],
    [
      "evals/triage-finding/pnpm-lock.yaml",
      "github-action/runtime/package-lock.json",
    ],
    ["github-action/src/main.ts", "sdk/typescript/src/git-remote.ts"],
    ["github-action/src/main.ts", "github-action/src/nested/unknown.ts"],
    ["github-action/tsconfig.json"],
    ["github-action/package.json", "github-action/.npmrc"],
    ["plugins/codex-security/examples/completed-scan/findings.jsonl"],
    ["README.md", "new-runtime/file"],
    ["sdk/typescript/src/cost.ts", "new-runtime/file"],
    // --no-renames reports both sides when source becomes an unknown input.
    ["sdk/typescript/src/runtime.ts", "new-runtime/runtime.ts"],
    ["sdk/typescript/src/runtime.ts", "sdk/typescript/.npmrc"],
  ]) {
    assert.deepEqual(select(paths), fullQualification, paths.join(", "));
  }
});

test("tooling and plugin runtime inputs require full qualification", () => {
  for (const path of [
    ".github/workflows/node-ci.yml",
    ".github/actions/setup-tools/action.yml",
    "sdk/typescript/scripts/release-pr.mjs",
    "sdk/typescript/pnpm-lock.yaml",
    "plugins/codex-security/scripts/workbench_db.py",
    "plugins/codex-security/tests/test_database.py",
    "plugins/codex-security/requirements-test.txt",
    "plugins/codex-security/schemas/finding.schema.json",
    "plugins/codex-security/skills/security-scan/SKILL.md",
    "AGENTS.md",
  ])
    assert.deepEqual(select([path]), fullQualification, path);
});

test("main, scheduled, manual, empty and retargeted changes receive full qualification", () => {
  for (const options of [
    { event: "push" },
    { event: "schedule" },
    { event: "workflow_dispatch" },
  ]) {
    assert.deepEqual(select(["README.md"], options), fullQualification);
  }
  assert.deepEqual(select(["README.md"], { baseChanged: true }), withWolfi);
  assert.deepEqual(select([]), withWolfi);
});

test("the final gate rejects every missing or unsuccessful selected check", () => {
  const needs = resultsFor(select([]));
  assert.deepEqual(failedChecks(needs), []);
  for (const name of Object.keys(needs)) {
    for (const result of ["failure", "cancelled", "skipped", undefined]) {
      assert.deepEqual(
        failedChecks({ ...needs, [name]: { ...needs[name], result } }),
        [name],
      );
    }
  }
  for (const passed of ["false", undefined]) {
    needs["action-ci"].outputs.passed = passed;
    assert.deepEqual(failedChecks(needs), ["action-ci"]);
  }
});

test("the final gate distinguishes a failed check from a skipped dependent job", () => {
  const run = (needs) =>
    spawnSync(process.execPath, ["check-ci-results.mjs"], {
      cwd: new URL(".", import.meta.url),
      env: { ...process.env, CI_RESULTS: JSON.stringify(needs) },
      encoding: "utf8",
    });
  const needs = resultsFor(select([]));
  const pythonTests = select(
    ["plugins/codex-security/tests/test_workbench.py"],
    {
      modifiedOnly: true,
    },
  );
  const passed = run({
    ...resultsFor(pythonTests),
    test: { result: "failure" },
    "windows-test": { result: "cancelled" },
    "container-validate": { result: "skipped" },
  });
  assert.equal(passed.status, 0, passed.stderr);
  assert.equal(passed.stdout.trim(), "All selected required CI checks passed.");

  needs["static-checks"].result = "failure";
  needs["container-validate"].result = "skipped";
  const failed = run(needs);
  assert.equal(failed.status, 1, failed.stderr);
  assert.match(
    failed.stderr,
    /^Required CI checks did not pass: static-checks \(failure\), container-validate \(skipped\)$/m,
  );
});

test("documentation requires static checks and explicit selection, without skipped source failures", () => {
  const selection = select(["README.md"]);
  const needs = resultsFor(selection);
  assert.deepEqual(failedChecks(needs), []);
  assert.deepEqual(
    failedChecks({ ...needs, "static-checks": { result: "failure" } }),
    ["static-checks"],
  );
  for (const payload of [
    undefined,
    "",
    "invalid",
    "null",
    "{}",
    '{"static-checks":false}',
  ]) {
    needs["classify-changes"].outputs.required = payload;
    assert.deepEqual(failedChecks(needs), ["required classification"]);
  }
  for (const name of optionalJobs) {
    for (const invalid of [undefined, "false"]) {
      const required = { ...selection.required, [name]: invalid };
      assert.deepEqual(failedChecks(resultsFor({ required })), [
        `${name} classification`,
      ]);
    }
  }
});

test("only an authenticated, successful classifier can propagate a source result", () => {
  const classification = {
    result: "success",
    outputs: { "source-run": "123" },
  };
  assert.deepEqual(failedChecks({ "classify-changes": classification }), []);
  for (const result of ["failure", "cancelled", "skipped"]) {
    assert.deepEqual(
      failedChecks({ "classify-changes": { ...classification, result } }),
      ["classify-changes"],
    );
  }
});

test("audits changed dependency inputs and checks every inventory on full event runs", () => {
  const pr = { event: "pull_request" };
  const mcp = "plugins/codex-security/mcp-app/pnpm-lock.yaml";
  const evals = "evals/triage-finding/pnpm-lock.yaml";
  const mutation = "sdk/mutation/pnpm-lock.yaml";
  assert.equal(selectLockfileAudits([mutation], pr), "mutation");
  assert.equal(selectLockfileAudits([mcp], pr), "mcp");
  assert.equal(selectLockfileAudits([evals], pr), "evals");
  assert.equal(selectLockfileAudits([mcp, evals], pr), "mcp evals");
  for (const input of [
    "sdk/typescript/pnpm-lock.yaml",
    "sdk/typescript/scripts/build-embedding-tokenizer.mjs",
    "sdk/typescript/src/server/embedding-tokenizer.ts",
  ])
    assert.equal(selectLockfileAudits([input], pr), "tokenizer");
  assert.equal(selectLockfileAudits(["README.md"], pr), "");
  for (const event of ["schedule", "workflow_dispatch", "push"])
    assert.equal(
      selectLockfileAudits([], { event }),
      "mcp evals mutation tokenizer",
    );
  assert.equal(
    selectLockfileAudits([], { ...pr, baseChanged: true }),
    "mcp evals mutation tokenizer",
  );
  assert.equal(
    selectLockfileAudits(
      [".github/actions/audit-pnpm-lockfiles/action.yml"],
      pr,
    ),
    "mcp evals mutation tokenizer",
  );
});
