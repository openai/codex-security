import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { type TestContext, test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  fixtureGit,
  gitFixtureEnv,
} from "../../plugins/codex-security/mcp-app/tests/support/git-fixture.mjs";

const checker = fileURLToPath(
  new URL("./check_plugin_source_compatibility.mjs", import.meta.url),
);
function fixture(
  t: TestContext,
  files: Record<string, string | Buffer> = {},
): string {
  const root = mkdtempSync(join(tmpdir(), "plugin-source-check-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  fixtureGit(root, ["init", "--quiet"]);
  for (const [name, content] of Object.entries(files)) {
    const path = join(root, name);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, content);
  }
  fixtureGit(root, ["add", "."]);
  return root;
}

function runChecker(...args: string[]) {
  return spawnSync(process.execPath, [checker, ...args], {
    encoding: "utf8",
    env: gitFixtureEnv(),
  });
}

test("reports every tracked violation in order after closed CRLF front matter and fences", (t) => {
  const root = fixture(t, {
    "inline.md":
      "```inline span```\n- Example:\n\n    ```text\n  Wrapped\n  code\n  ```\n\nProse continues\nhere.",
    "plain.md": "Prose continues\nhere.",
    "oversized.ts": "é".repeat(75_000) + "x",
    "nested/pnpm-lock.yaml": "x".repeat(2_000_001),
    "notes.MD":
      "---\r\ntitle: |\r\n  ~~~\r\n---\r\n```md\r\ncode\r\n````\r\nProse continues\r\n`here`.\r\n",
  });
  const result = runChecker("--plugin-root", root);
  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
  assert.deepEqual(result.stderr.split("\n"), [
    "inline.md:9: prose is hard-wrapped mid-sentence; use a natural Markdown line",
    "nested/pnpm-lock.yaml: file is 2000001 bytes; maximum is 2000000 bytes",
    "notes.MD:8: prose is hard-wrapped mid-sentence; use a natural Markdown line",
    "oversized.ts: file is 150001 bytes; maximum is 150000 bytes",
    "plain.md:1: prose is hard-wrapped mid-sentence; use a natural Markdown line",
    "",
  ]);
});

test("accepts tracked Markdown blocks and natural breaks, ignoring untracked prose", (t) => {
  const root = fixture(t, {
    "unclosed.md": "---\ntitle: First\nsubtitle: Second",
    "README.md": [
      "---\r\ntitle: Example\r\nsubtitle: Example\r\n---",
      "Prose\n```md\nWrapped\ncode\n```",
      "~~~~md\n~~~\nWrapped\ncode\n```\nWrapped\ncode\n~~~~info\nWrapped\ncode\n~~~~",
      "# Heading\nText.\n> Quote\nText.\n| Table\nText.\n::directive\nText.",
      "List\n1. first\n2) second",
      "<!-- comment\ncontinues -->\n<div>\nContent.</div>",
      "Code\n    indented\nmore.\n\ttabbed\nmore.",
      "Complete.\nClause,\nline with `code`\nURL https://example.invalid/path\nBreak  \nnext.",
      "Markup\n**continues** here.",
    ].join("\n\n"),
    "nested/package-lock.json": "x".repeat(2_000_000),
  });
  writeFileSync(join(root, "untracked.md"), "Wrapped\ntext.");
  const result = runChecker("--plugin-root", root);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, "Plugin source compatibility checks passed.\n");
  assert.equal(result.stderr, "");
});

test("fence indentation is relative to the containing Markdown block", (t) => {
  const root = fixture(t, {
    "top.md":
      "~~~markdown\n    ~~~text\n    ~~~\nWrapped\nexample\n   ~~~\nWrapped\nprose.",
    "list.md":
      "- List:\nLazy continuation.\n\n    ~~~markdown\n      ~~~\n  Wrapped\n  example\n     ~~~\n  Wrapped\n  prose.",
    "heading.md": "- List:\n# Heading\n\n    ~~~\nWrapped\nprose.",
    "tab.md": "~~~\n\t~~~\nWrapped\nexample\n~~~\nWrapped\nprose.",
  });
  const result = runChecker("--plugin-root", root);
  assert.equal(result.status, 1);
  assert.deepEqual(
    result.stderr
      .trim()
      .split("\n")
      .map((line) => line.split(": ")[0]),
    ["heading.md:5", "list.md:9", "tab.md:6", "top.md:7"],
  );
});

test("checkout preserves LF source and launcher bytes with autocrlf", (t) => {
  const files = {
    ".gitattributes": readFileSync(
      new URL("../../.gitattributes", import.meta.url),
    ),
    "module.ts": "// x\n".repeat(30_000),
    "module.mts": "null\n".repeat(30_000),
    "plugins/codex-security/scripts/launch_codex_security_mcp":
      "#!/bin/sh\nexit 0\n",
  };
  const root = fixture(t, files);
  fixtureGit(root, ["config", "--local", "core.autocrlf", "true"]);
  for (const [name, expected] of Object.entries(files)) {
    if (name === ".gitattributes") continue;
    const path = join(root, name);
    unlinkSync(path);
    fixtureGit(root, ["checkout-index", "--", name]);
    assert.deepEqual(readFileSync(path), Buffer.from(expected), name);
  }
  const result = runChecker("--plugin-root", root);
  assert.equal(result.status, 0, result.stderr);
});

test("does not follow tracked symlinks outside the plugin", (t) => {
  const outside = fixture(t, { "outside.md": "Wrapped\ntext." });
  const root = fixture(t);
  fixtureGit(root, ["config", "--local", "core.symlinks", "true"]);
  symlinkSync(join(outside, "outside.md"), join(root, "linked.md"), "file");
  fixtureGit(root, ["add", "--", "linked.md"]);
  const result = runChecker("--plugin-root", root);
  assert.equal(result.status, 0, result.stderr);
});

test("reports Git, missing tracked files, and invalid UTF-8 as check failures", (t) => {
  const root = fixture(t, { "README.md": Buffer.from([0xff]) });
  const noGit = spawnSync(process.execPath, [checker, "--plugin-root", root], {
    env: { ...gitFixtureEnv(), PATH: root },
    encoding: "utf8",
  });
  assert.equal(noGit.status, 2);
  assert.match(noGit.stderr, /git ENOENT/u);
  for (const action of [
    () => {},
    () => unlinkSync(join(root, "README.md")),
    () => rmSync(join(root, ".git"), { recursive: true }),
  ]) {
    action();
    const result = runChecker("--plugin-root", root);
    assert.equal(result.status, 2);
    assert.match(result.stderr, /^source compatibility check failed:/u);
  }
});

test("help describes the source contract and invalid arguments fail", () => {
  const result = runChecker("--help");
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /tracked plugin source/u);
  assert.equal(runChecker("--plugin-root").status, 2);
  assert.equal(runChecker("--unknown").status, 2);
});
