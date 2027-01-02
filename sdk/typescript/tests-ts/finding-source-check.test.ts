import { afterEach, expect, spyOn, test } from "bun:test";
import { existsSync } from "node:fs";
import { mkdir, readFile, unlink, utimes, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { main } from "../src/cli.js";
import * as targets from "../src/targets.js";
import { dependencies, type OnCodex } from "./cli-fixtures.js";
import { git, initGitFixture } from "./git-fixture.js";
import { createCliTest } from "./support/cli-run.js";
import { writeJson } from "./support/json.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach, "finding-source-");

const path = "src/api.ts";
const service = "services/payments";
const evidence = {
  path,
  startLine: 1,
  endLine: 1,
  reason: "The caller forwards the ID.",
};
const assessment = {
  index: 0,
  verdict: "potentially_exploitable",
  reason: "The handler does not check the owner.",
  questions: [],
  coverage: ["Traced the caller."],
  evidence: [evidence],
};

async function fixture(count = 1) {
  const repo = await temporaryDirectory();
  const root = join(repo, service);
  initGitFixture(repo, {
    [path]: "checkOwner(id);\nlookup(id);\n",
    [`${service}/${path}`]: "lookup(id);\n",
    [`${service}/router.ts`]: "route(api);\n",
    [`${service}/other route.ts`]: "route(other);\n",
  });
  await writeJson(
    join(root, "findings.json"),
    Array.from({ length: count }, (_, i) => ({
      id: `claim-${i}`,
      title: "Missing ownership check",
      path,
    })),
  );
  async function validate(onCodex: OnCodex, ...flags: string[]) {
    const cli = createCliTest(main);
    const status = await cli.runCli(
      ["validate", "findings.json", "--json", ...flags],
      dependencies({ currentDirectory: root, onCodex }),
    );
    return { status, stdout: cli.stdout.text(), stderr: cli.stderr.text() };
  }
  return { repo, root, validate };
}

test("nested findings use the caller's source root and share one Git blob across the batch", async () => {
  const { repo, root, validate } = await fixture(20);
  // A stat-only change to an ordinary file must not refresh the live index.
  await utimes(join(root, path), 1, 1);
  const assumed = [`${service}/router.ts`, `${service}/other route.ts`];
  git(repo, "update-index", "--assume-unchanged", path, ...assumed);
  const indexBytes = await readFile(join(repo, ".git", "index"));
  // A different service's changes are outside this search.
  await writeFile(join(repo, path), "unrelated();\n");
  const assessments = Array.from({ length: 20 }, (_, index) => ({
    ...assessment,
    index,
  }));
  using calls = spyOn(targets, "gitOutput");
  using checks = spyOn(targets, "trackedFilesMismatch");
  const result = await validate((_, output, _env, prompt) => {
    expect(output?.directory).toBe(root);
    expect(prompt).toContain(service);
    output!.stdout.write(JSON.stringify({ assessments }));
    return 0;
  });
  expect(result.status, result.stderr + result.stdout).toBe(0);
  expect(await readFile(join(repo, ".git", "index"))).toEqual(indexBytes);
  const report = JSON.parse(result.stdout);
  expect(report.target.sha).toBe(git(repo, "rev-parse", "HEAD"));
  expect(report.vulnerabilities).toHaveLength(20);
  for (const item of report.vulnerabilities)
    expect(item.evidence).toEqual([
      { ...evidence, path: `${service}/${path}` },
    ]);
  for (const command of ["ls-tree", "cat-file"])
    expect(
      calls.mock.calls.filter(([, args]) => args[0] === command),
    ).toHaveLength(1);
  expect(checks).toHaveBeenCalledTimes(2);
  const expected = git(repo, "ls-files", "--stage", "-z", "--", ...assumed);
  for (const [, records] of checks.mock.calls)
    expect(records.toString()).toBe(expected);
});

test("a nested citation cannot borrow a line from the identically named root file", async () => {
  const { validate } = await fixture();
  const result = await validate((_, output) => {
    output!.stdout.write(
      JSON.stringify({
        assessments: [
          { ...assessment, evidence: [{ ...evidence, endLine: 2 }] },
        ],
      }),
    );
    return 0;
  });
  expect(result.status).toBe(2);
  expect(result.stderr).toContain(`${service}/${path}`);
});

const guarded = {
  ...assessment,
  verdict: "ruled_out",
  reason: "The handler checks the owner before the lookup.",
};
const answer: OnCodex = (_, output) => {
  output!.stdout.write(JSON.stringify({ assessments: [guarded] }));
  return 0;
};

test("same-line changes to cited bytes cannot support a verdict, even when Git assumes a clean file", async () => {
  const { repo, root, validate } = await fixture();
  git(repo, "update-index", "--assume-unchanged", `${service}/${path}`);
  await writeFile(join(root, path), "checkOwner(id); lookup(id);\n");
  const result = await validate(answer);
  expect(result.status).toBe(2);
  expect(result.stderr).toContain(`${service}/${path}`);
});

test("Git's CRLF checkout conversion preserves the committed citation", async () => {
  const { repo, root, validate } = await fixture();
  git(repo, "config", "core.autocrlf", "true");
  git(repo, "update-index", "--assume-unchanged", `${service}/router.ts`);
  const index = await readFile(join(repo, ".git", "index"));
  await writeFile(join(root, path), "lookup(id);\r\n");
  await writeFile(join(root, "router.ts"), "route(api);\r\n");
  const result = await validate(answer);
  expect(result.status, result.stderr + result.stdout).toBe(0);
  expect(await readFile(join(repo, ".git", "index"))).toEqual(index);
});

test("checking an assume-unchanged caller never runs the checkout's clean filter", async () => {
  const { repo, validate } = await fixture();
  git(repo, "update-index", "--assume-unchanged", `${service}/router.ts`);
  await writeFile(
    join(repo, ".git", "info", "attributes"),
    "router.ts filter=fixture\n",
  );
  git(repo, "config", "filter.fixture.clean", "echo ran > .git/filter-ran");
  const result = await validate(answer);
  expect(result.status).toBe(2);
  expect(existsSync(join(repo, ".git", "filter-ran"))).toBe(false);
});

test("a changed caller invalidates a negative search even when the cited file is clean", async () => {
  const { root, validate } = await fixture();
  const result = await validate(async (...args) => {
    await writeFile(join(root, "router.ts"), "checkOwner(id); route(api);\n");
    return answer(...args);
  });
  expect(result.status).toBe(2);
  expect(result.stderr).toContain("scope");
});

test.each(["before", "during"])(
  "an uncited assume-unchanged caller edited %s the search invalidates a dismissal",
  async (when) => {
    const { repo, root, validate } = await fixture();
    const caller = join(root, "router.ts");
    git(repo, "update-index", "--assume-unchanged", `${service}/router.ts`);
    const index = await readFile(join(repo, ".git", "index"));
    const edited = "checkOwner(id); route(api);\n";
    if (when === "before") await writeFile(caller, edited);
    const result = await validate(async (...args) => {
      await writeFile(caller, when === "before" ? "route(api);\n" : edited);
      expect(git(repo, "diff", "--name-only", "HEAD")).toBe("");
      return answer(...args);
    });
    expect(result.status).toBe(2);
    expect(result.stderr).toContain("scope");
    expect(await readFile(join(repo, ".git", "index"))).toEqual(index);
  },
);

test("a preexisting untracked caller invalidates a search even if removed before the answer", async () => {
  const { root, validate } = await fixture();
  const caller = join(root, "extra.ts");
  await writeFile(caller, "route(api);\n");
  const result = await validate(async (...args) => {
    await unlink(caller);
    return answer(...args);
  });
  expect(result.status).toBe(2);
  expect(result.stderr).toContain("scope");
});

test("the caller can select an external capture but a checkout configuration cannot", async () => {
  const { root, validate } = await fixture();
  const capture = join(await temporaryDirectory(), "stacks.json");
  await writeJson(capture, {
    format: "codex-security.stacks/v2",
    captures: [{ query: { coverage: "partial" }, stacks: [] }],
  });
  const config = join(root, "project.json");
  await writeJson(config, {
    validation: {
      analyzers: { repository: {}, stacks: { input: capture } },
    },
  });
  let launches = 0;
  const inspect: OnCodex = (...args) => {
    launches++;
    return answer(...args);
  };
  const denied = await validate(inspect, "-c", config);
  expect(denied.status).toBe(2);
  expect(denied.stderr).toContain("--analyzer-input");
  expect(launches).toBe(0);
  const selected = await validate(
    inspect,
    "-c",
    config,
    "--analyzer-input",
    "stacks=" + capture,
  );
  expect(selected.status, selected.stderr).toBe(0);
  expect(launches).toBe(1);
});

test("directory and glob stack inputs exempt only the selected captures and keep local names out of the prompt", async () => {
  const { root, validate } = await fixture();
  const traces = join(root, "private-traces");
  await mkdir(traces);
  for (const name of ["first.json", "second.json"])
    await writeJson(join(traces, name), {
      format: "codex-security.stacks/v2",
      captures: [{ query: { coverage: "partial" }, stacks: [] }],
    });
  const inspect: OnCodex = (...args) => {
    const prompt = args[3]!;
    expect(prompt).not.toContain("private-traces");
    const { stacks } = JSON.parse(prompt.split("\n").at(-1)!);
    expect(stacks.captures).toHaveLength(2);
    return answer(...args);
  };
  for (const spec of ["private-traces", "private-traces/*.json"]) {
    const result = await validate(
      inspect,
      "--analyzer-input",
      "stacks=" + spec,
    );
    expect(result.status, result.stderr + result.stdout).toBe(0);
  }
  await writeFile(join(traces, "route.ts"), "route(api);\n");
  const result = await validate(
    inspect,
    "--analyzer-input",
    "stacks=private-traces",
  );
  expect(result.status).toBe(2);
  expect(result.stderr).toContain("scope");
});

test("a dirty search can still report an unresolved question without citing changed evidence", async () => {
  const { repo, root, validate } = await fixture();
  git(repo, "update-index", "--assume-unchanged", `${service}/router.ts`);
  await writeFile(join(root, "router.ts"), "newRoute(api);\n");
  const unresolved = {
    ...assessment,
    verdict: "unknown",
    reason: "The deployed caller is unknown.",
    questions: ["Which route is deployed?"],
  };
  const result = await validate((_, output) => {
    output!.stdout.write(JSON.stringify({ assessments: [unresolved] }));
    return 0;
  });
  expect(result.status, result.stderr + result.stdout).toBe(0);
  expect(JSON.parse(result.stdout).vulnerabilities[0].result.verdict).toBe(
    "unknown",
  );
});
