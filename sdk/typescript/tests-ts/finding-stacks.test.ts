import { expect, test } from "bun:test";
import { mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { main } from "../src/cli.js";
import { prepareFindingStacks } from "../src/exploitability/analyzers/repository/finding-stacks.js";
import { dependencies } from "./cli-fixtures.js";
import { initGitFixture } from "./git-fixture.js";
import { createCliTest } from "./support/cli-run.js";
import { writeJson } from "./support/json.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

function document(...captures: unknown[]) {
  return JSON.stringify({ format: "codex-security.stacks/v2", captures });
}

test("validate shares stack evidence across findings in one turn and honors invocation overrides", async () => {
  await using repo = await scopedTemporaryDirectory("finding-target-");
  await using project = await scopedTemporaryDirectory("finding stacks ");
  initGitFixture(repo.path, {
    "src/route.ts": "export const handle = (input) => decode(input);\n",
  });
  const findings = [
    { title: "Unchecked input" },
    { title: "Unexpected caller" },
  ];
  await writeJson(join(repo.path, "findings.json"), { findings });
  const stack = {
    labels: { service: "frontend" },
    observedAt: "2026-01-01T00:00:00Z",
    frames: [
      { name: "decode", binary: "app", buildId: "release-3" },
      {
        name: "handle",
        location: "src/route.ts",
        line: 1,
        sourceRevision: "b".repeat(40),
      },
    ],
  };
  const observed = {
    status: "observed",
    stacks: [{ id: "captures/0/stacks/0", ...stack }],
  };
  await writeFile(join(repo.path, "trace.json"), document({ stacks: [stack] }));
  const query = { coverage: "partial", selectors: { route: "/example" } };
  const missing = {
    id: "captures/0",
    status: "no_coverage",
    query,
    stacks: [],
  };
  await writeFile(
    join(project.path, "trace.json"),
    document({ query, stacks: [] }),
  );
  const config = join(project.path, "project.json");
  await writeJson(config, {
    exploitability: {
      analyzers: { repository: {}, stacks: { input: "trace.json" } },
    },
  });
  const explicit = ["--analyzer-input", "stacks=trace.json"];
  for (const [flags, capture] of [
    [explicit, observed],
    [["--config", config], missing],
    [["--config", config, ...explicit], observed],
  ] as const) {
    const { runCli, stdout, stderr } = createCliTest(main);
    let calls = 0;
    const coverage = [
      capture === observed ? "captures/0/stacks/0" : "captures/0",
    ];
    const status = await runCli(
      ["validate", "findings.json", ...flags, "--json"],
      dependencies({
        currentDirectory: repo.path,
        onCodex(_, output, _env, prompt) {
          calls++;
          expect(output?.readOnly).toBe(true);
          const input = JSON.parse(prompt!.split("\n").at(-1)!);
          expect(input.findings).toEqual(findings);
          expect(input.stacks).toEqual({
            frameOrder: "leaf-first",
            captures: [capture],
          });
          output!.stdout.write(
            JSON.stringify({
              assessments: findings.map((_, index) => ({
                index,
                verdict: "unknown",
                reason: "The captured revision is unconfirmed.",
                questions: ["Which build served this request?"],
                coverage,
                evidence: [],
              })),
            }),
          );
          return 0;
        },
      }),
    );
    expect(status, stderr.text() + stdout.text()).toBe(0);
    expect(calls).toBe(1);
    expect(JSON.parse(stdout.text()).vulnerabilities).toMatchObject(
      findings.map(({ title }) => ({
        title,
        coverage,
        result: { verdict: "unknown" },
      })),
    );
  }
});

test("directory and glob inputs preserve empty queries and skip dependency catalogs", async () => {
  await using root = await scopedTemporaryDirectory("finding-stacks-");
  const signal = new AbortController().signal;
  await writeFile(join(root.path, "sinks.json"), "{}");
  for (const coverage of ["partial", "complete"]) {
    await writeFile(
      join(root.path, `trace-${coverage}.json`),
      document({ query: { coverage }, stacks: [] }),
    );
  }
  const result = await prepareFindingStacks(root.path, signal);
  expect(result.captures.map(({ id, status }) => [id, status])).toEqual([
    ["captures/0", "no_match"],
    ["captures/1", "no_coverage"],
  ]);
  expect(
    await prepareFindingStacks(join(root.path, "trace-*.json"), signal),
  ).toEqual(result);
});

test("invalid captures and directory links out of the checkout fail before review", async () => {
  await using root = await scopedTemporaryDirectory("finding-stacks-");
  const signal = new AbortController().signal;
  const repo = join(root.path, "target");
  const outside = join(root.path, "external");
  await mkdir(repo);
  await mkdir(join(outside, "nested"), { recursive: true });
  const file = join(repo, "bad.json");
  await writeFile(file, document({ stacks: [{ frames: [] }] }));
  await expect(prepareFindingStacks(file, signal, repo)).rejects.toThrow(
    /Invalid input in bad.json/,
  );
  await writeFile(
    join(outside, "nested", "trace.json"),
    document({ stacks: [{ frames: [{ name: "other" }] }] }),
  );
  await symlink(outside, join(repo, "link"), "junction");
  await expect(
    prepareFindingStacks(
      join(repo, "link", "nested", "trace.json"),
      signal,
      repo,
    ),
  ).rejects.toThrow(/directory links/);
});
