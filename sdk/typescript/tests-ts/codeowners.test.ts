import { expect, test } from "bun:test";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import {
  codeownersForPath,
  parseCodeowners,
} from "../../../plugins/codex-security/mcp-app/src/owners/codeowners.js";

test.each([
  ["*.ts", "src/a.ts", true],
  ["apps/", "nested/apps/handler.ts", true],
  ["/apps/", "nested/apps/handler.ts", false],
  ["docs/*", "docs/start.md", true],
  ["docs/*", "docs/nested/start.md", false],
  ["/service*", "nested/services/api.ts", false],
  ["service*", "nested/services/api.ts", true],
  ["docs/service*", "docs/services/api.ts", true],
  ["src/**", "src/deep/file.ts", true],
  ["/a\\ b.ts", "a b.ts", true],
  ["/app/\\[id\\]/page.ts", "app/[id]/page.ts", true],
  ["/app/\\[id\\]/page.ts", "app/i/page.ts", false],
  ["/\\*\\*\\*/main.rb", "***/main.rb", true],
  ["*.ts", "src/A.TS", false],
  ["**/logs", "deep/logs/file.txt", true],
  ["**/logs", "catalogs/file.txt", false],
  ["a/**/b/**/file?.ts", "a/b/file1.ts", true],
  ["a/**/b/**/file?.ts", "a/x/b/y/z/file1.ts", true],
  ["a/**/b/**/file?.ts", "a/x/b/y/z/file12.ts", false],
  ["/a*b?c", "axbyc/child.ts", true],
  ["/a*b?c", "a/xbyc/child.ts", false],
  ["/literal\\?.ts", "literal?.ts", true],
  ["/literal\\?.ts", "literal1.ts", false],
  ["/src/?.ts", "src/💡.ts", true],
  ["/src/💡*.ts", "src/💡-test.ts", true],
  ["docs/*/", "docs/chapter/start.md", true],
] as const)("matches %s against %s: %p", (pattern, path, matches) => {
  expect(
    codeownersForPath(parseCodeowners(`${pattern} @alex`), path) !== undefined,
  ).toBe(matches);
});

test("Node rejects Unicode aliases of ASCII owners and bounds overlapping wildcard matches", async () => {
  const module = new URL(
    "../../../plugins/codex-security/mcp-app/src/owners/codeowners.ts",
    import.meta.url,
  ).href;
  // Isolate backtracking regressions from the runner's event loop.
  await promisify(execFile)(
    "node",
    [
      "--experimental-strip-types",
      "--input-type=module",
      "--eval",
      `
    import assert from "node:assert/strict";
    import { parseCodeowners, codeownersForPath } from ${JSON.stringify(module)};
    const rules = parseCodeowners("* @Sam\\n/é.ts @ſam\\n/é.ts @org/Kit");
    assert.equal(codeownersForPath(rules, "é.ts")?.owners[0].handle, "Sam");
    for (const [pattern, path] of [["*a", "a"], ["**/", "a/"]]) {
      const rules = parseCodeowners("/" + pattern.repeat(24) + "b @owner");
      assert.ok(codeownersForPath(rules, path.repeat(80) + "b"));
      assert.equal(codeownersForPath(rules, path.repeat(80) + "c"), undefined);
    }
  `,
    ],
    { timeout: 10_000 },
  );
});

test("uses the last matching rule and preserves all owners and ownerless overrides", () => {
  const rules = parseCodeowners(
    "* @default\n/apps/ @Org/Team_1.test-x @alex_corp é@example.test # review team\n/apps/generated/\n",
  );
  expect(codeownersForPath(rules, "apps/handler.ts")).toMatchObject({
    line: 2,
    owners: [
      { kind: "group", provider: "github", handle: "Org/Team_1.test-x" },
      { kind: "person", provider: "github", handle: "alex_corp" },
      { kind: "person", email: "é@example.test" },
    ],
  });
  expect(codeownersForPath(rules, "apps/generated/api.ts")?.owners).toEqual([]);
});

test.each([" ", "\t"])(
  "matches escaped trailing whitespace %j on an ownerless rule",
  (character) => {
    const rule = "  /file\\" + character;
    const rules = parseCodeowners("* @default\n" + rule + "\n");
    expect(codeownersForPath(rules, "file" + character)).toMatchObject({
      rule,
      owners: [],
    });
    expect(codeownersForPath(rules, "file")?.line).toBe(1);
    expect(codeownersForPath(rules, "file\\")?.line).toBe(1);
  },
);

test("skips unsupported and invalid rules without shadowing a valid owner", () => {
  const rules = parseCodeowners(
    "* @alex\n!*.ts @blair\n[ab].ts @blair\n\\#file @blair\n*.ts invalid-owner\n# comment\nsrc/***/main.rb @blair\n",
  );
  expect(rules).toHaveLength(1);
  expect(codeownersForPath(rules, "a.ts")?.owners).toEqual([
    { kind: "person", provider: "github", handle: "alex" },
  ]);
});
