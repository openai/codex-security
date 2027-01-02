import { expect, test } from "bun:test";
import { normalizeSelectedSemgrepPlatformFindings } from "../src/semgrep-platform-findings.js";
import { localReportFixture } from "./external-findings-local-helpers.js";

const url = "https://github.com/example/project";
const ref = "refs/heads/topic";
const source = {
  deployment: "demo",
  ref,
  sourceRepositoryUrl: url,
  projectResponse: JSON.stringify({
    project: { id: 77, name: "example/project", url },
  }),
  findingIds: ["8"],
};
const page = (id: string, branch = ref, repo = url) =>
  `{"findings":[{"id":${id},"ref":"${branch}","repository":{"url":"${repo}"},"rule":{"name":"example.rule"},"severity":"medium","location":{"file_path":"src/app.ts","line":2}}]}`;

const capture = (
  findingsResponses: string | string[],
  settings: Partial<typeof source> = {},
) =>
  normalizeSelectedSemgrepPlatformFindings({
    ...source,
    ...settings,
    findingsResponses,
  });

test("a fully excluded SDK selection still verifies the checkout against the selected project", async () => {
  const selected = capture(
    JSON.stringify({ findings: [{ id: 8, ref, repository: { url } }] }),
  );
  expect(selected.findings).toHaveLength(0);
  expect(selected.excluded).toHaveLength(1);
  // SDK readers may expose the collection scope outside the enumerable JSON payload.
  for (const field of [
    "sourceFormat",
    "semgrepPlatformScope",
    "sourceRepositoryUrl",
  ])
    Object.defineProperty(selected, field, { enumerable: false });
  await using fixture = await localReportFixture(
    "input.json",
    { provider: "semgrep", sourceKey: "demo/topic" },
    { remote: url + "-other" },
  );
  await expect(fixture.prepareNormalized(selected)).rejects.toThrow(
    "configured remote",
  );
});

test("each selected finding must match the independently named project, ref, and SAST product", () => {
  const findingIds = ["9007199254740992", "9007199254740993"];
  const first = page(findingIds[0]!);
  const second = page(findingIds[1]!);
  const select = (pages: string[]) => capture(pages, { findingIds });
  const unrelated = '{"findings":[{"rule_name":"no-id"},{"id":2.5}]}';
  expect(select([first, unrelated, second]).findings).toHaveLength(2);
  const findingsPage = (rows: unknown[]) => JSON.stringify({ findings: rows });
  const selectedRow = {
    id: findingIds[1],
    ref,
    repository: { url },
    rule_name: "example.rule",
  };
  const sibling = { ...selectedRow, id: "99", is_malicious: false };
  for (const rows of [
    [selectedRow, sibling],
    [{ ...selectedRow, id: "98", product: "Secrets" }, selectedRow],
  ]) {
    expect(() => select([first, findingsPage(rows)])).toThrow("SAST");
  }
  expect(
    select([first, findingsPage([sibling]), second]).findings,
  ).toHaveLength(2);
  const unknown = select([
    first,
    second.replace('"severity":"medium"', '"severity":"WARNING"'),
  ]).findings[1]!;
  expect(unknown.evidence.severity).toBe("unknown");
  expect(
    unknown.evidence.source_data?.["semgrepPlatformFindingJson"],
  ).toContain('"severity":"WARNING"');
  expect(() => select([first, unrelated])).toThrow(findingIds[1]);
  expect(() => select([first, second, second])).toThrow("Duplicate");
  expect(() =>
    select([first, page(findingIds[1]!, "refs/heads/main")]),
  ).toThrow("project and ref");
  expect(() =>
    select([first, page(findingIds[1]!, ref, url + ".git")]),
  ).toThrow("project and ref");
  expect(() =>
    select([first, findingsPage([{ ...selectedRow, product: ["sast"] }])]),
  ).toThrow("SAST");
  expect(() =>
    capture([first, second], {
      findingIds,
      sourceRepositoryUrl: url + "-other",
    }),
  ).toThrow("operator");
});

test("selected occurrences retain their original identity and distinguish project and branch", () => {
  const occurrence = (id: number, branch: string) =>
    capture(page("8", branch), {
      ref: branch,
      projectResponse: JSON.stringify({
        project: { id, name: "example/project", url },
      }),
    }).findings[0]!.source_finding_id;
  // Captured from the Platform reader in #2167.
  const original =
    "semgrep-platform:d201f76eec232c41019e2e8aa38a40a0c155d4067ba212c2a334d3678a3c4468";
  expect(occurrence(77, ref)).toBe(original);
  expect(occurrence(78, ref)).not.toBe(original);
  expect(occurrence(77, "refs/tags/topic")).not.toBe(original);
  for (const invalid of [
    "topic",
    "refs/heads/main~1",
    "refs/heads/.hidden",
    "refs/heads/a.lock",
  ]) {
    expect(() => occurrence(77, invalid)).toThrow(/ref/i);
  }
});

test("equivalent numeric IDs replay as integers while textual IDs stay exact", () => {
  const select = (token: string, wanted = "8", project = "77") =>
    capture(page(token), {
      projectResponse: source.projectResponse.replace(
        '"id":77',
        '"id":' + project,
      ),
      findingIds: [wanted],
    }).findings[0]!;
  const original = select("8");
  expect(select("8.0", "8", "77.0")).toEqual(original);
  expect(select("8e0", "8", "77e0")).toEqual(original);
  for (const token of ['"8.0"', '"8e0"', "8.00000000000000001"])
    expect(() => select(token)).toThrow("missing");
  // @ts-expect-error A JSON number cannot serve as an independently selected text ID.
  expect(() => select("8", 8)).toThrow("must be nonempty text");
  const int64Max = "9223372036854775807";
  expect(select("9.223372036854775807e18", int64Max)).toEqual(
    select(int64Max, int64Max),
  );
  const large = "12345678901234567890123";
  const exact = select(large + "e0", large);
  expect(exact.evidence.source_data?.["semgrepPlatformFindingJson"]).toContain(
    '"id":1.2345678901234567890123e+22,',
  );
  const textualProject = select("8", "8", JSON.stringify(large));
  expect(textualProject.evidence.source_data?.["project"]).toMatchObject({
    id: large,
  });
  expect(textualProject.source_finding_id).toBe(
    select("8", "8", large).source_finding_id,
  );
  const power = "1000000000000000000000";
  expect(select("1e21", power)).toEqual(select(power, power));
  expect(() => select("1.0000000000000000000001e21", power)).toThrow("missing");
});

test("URL-less selection needs an ID and the full decoded Git path, while an exact URL permits a sibling label", () => {
  const name = "old-group/project/api";
  function select(repository: Record<string, unknown>, projectUrl = url) {
    const row = { id: 8, ref, repository, rule_name: "example.rule" };
    const lookup = { id: 77, name, url: projectUrl };
    return capture(JSON.stringify({ findings: [row] }), {
      sourceRepositoryUrl: projectUrl,
      projectResponse: JSON.stringify({ project: lookup }),
    }).findings;
  }
  const sibling = { url, name: "old-group/project/cli" };
  expect(select(sibling)).toHaveLength(1);
  const full = { id: 77, name: "example/project" };
  expect(select(full)).toHaveLength(1);
  for (const invalid of [
    { ...sibling, id: 78 },
    { ...full, id: 78 },
    { name: full.name },
    { id: 77, name },
    { id: 77, name: "project" },
  ])
    expect(() => select(invalid)).toThrow("project and ref");
  const literal = "https://scm.example.test/team/caf%C3%A9.git";
  expect(select({ id: 77, name: "team/café.git" }, literal)).toHaveLength(1);
  for (const name of ["team/caf%C3%A9.git", "team/café"])
    expect(() => select({ id: 77, name }, literal)).toThrow("project and ref");
});

test("a fractional source position cannot round to an integer during projection", () => {
  for (const position of [
    '"line":2.00000000000000001',
    '"line":2,"end_line":2.00000000000000001',
  ]) {
    const result = capture(page("8").replace('"line":2', position));
    expect(result.findings).toHaveLength(0);
    expect(result.excluded).toHaveLength(1);
  }
});

test("only repository-relative files are projected and original paths remain in evidence", () => {
  const evidenceFor = (path: string) =>
    capture(
      page("8")
        .replace('"line":2', '"line":2,"end_line":4')
        .replace('"src/app.ts"', JSON.stringify(path)),
    ).findings[0]!.evidence;
  for (const path of ["src/vendor://app.ts", "src/a\\b.ts", "src/a/b.ts"]) {
    expect(evidenceFor(path).locations).toEqual([{ path, line: 2 }]);
  }
  for (const path of [
    "../outside.ts",
    "https://example.test/source.ts",
    "file:src/app.ts",
    "data:text/plain,hello",
    "generated:/api.ts",
    "./C:/work/app.ts",
    "git@host:team/repo/app.ts",
    "src\\..\\outside.ts",
    ".",
    "src/",
  ]) {
    const evidence = evidenceFor(path);
    expect(evidence.locations).toEqual([]);
    expect(evidence.details?.code?.end_line ?? null).toBeNull();
    expect(evidence.source_data?.["semgrepPlatformFindingJson"]).toContain(
      JSON.stringify(path),
    );
  }
});
