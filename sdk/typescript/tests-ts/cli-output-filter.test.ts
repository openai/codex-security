import { test, expect } from "bun:test";
import { parseOutputFilter, selectOutput } from "../src/cli-output-filter.js";
import { main } from "../src/cli.js";
import { dependencies } from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";

const data = {
  findings: [
    { title: "first", severity: "low", private: true },
    { title: "second", severity: "high", private: true },
  ],
};
test("projects a single index and preserves every column in overlapping slices", () => {
  const select = (s: string) => selectOutput(data, parseOutputFilter(s));
  expect(select("findings[0].title")).toEqual({
    findings: [{ title: "first" }],
  });
  expect(select("findings[0,1].title,findings[0,2].severity")).toEqual({
    findings: [{ title: "first", severity: "low" }, { severity: "high" }],
  });
  expect(select("findings[2,4].severity")).toEqual({ findings: [] });
  expect(selectOutput({ value: null }, parseOutputFilter("value"))).toBeNull();
  expect(() =>
    selectOutput({ value: undefined }, parseOutputFilter("value")),
  ).toThrow("--filter-output");
  for (const bad of [
    "findings[0].typo",
    "findings,findings[0].typo",
    `findings[0,${"9".repeat(310)}]`,
    "findings[0,x]",
    "findings[2,3,4]",
    "findings[0.5]",
    "findings[]",
  ])
    expect(() => select(bad)).toThrow("--filter-output");
});
test("unknown skill fields and options keep diagnostics even with token controls", async () => {
  for (const [args, diagnostic] of [
    [
      ["skills", "list", "--format=jsonl", "--filter-output=version"],
      "--filter-output",
    ],
    [
      [
        "skills",
        "list",
        "--format=yaml",
        "--filter-output=typo",
        "--token-count",
      ],
      "--filter-output",
    ],
    [["info", "--unknown-control", "--token-count"], "--unknown-control"],
    [
      ["info", "--unknown-control", "--token-offset=99999"],
      "--unknown-control",
    ],
  ] as const) {
    const cli = createCliTest(main, { stderr: true });
    expect(await cli.runCli([...args], dependencies())).toBe(2);
    expect(cli.stderr.text()).toContain(diagnostic);
  }
});
