#!/usr/bin/env node
// Check that tracked plugin source stays portable across repository imports.

import { spawnSync } from "node:child_process";
import { lstatSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { basename, extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const MAX_SOURCE_FILE_BYTES = 150_000;
const MAX_DEPENDENCY_LOCK_BYTES = 2_000_000;
const DEPENDENCY_LOCK_NAMES = new Set([
  "Cargo.lock",
  "package-lock.json",
  "pnpm-lock.yaml",
  "requirements.txt",
  "uv.lock",
  "yarn.lock",
]);
const LIST_ITEM = /^\s*(?:[-*+]|\d+[.)])\s+/u;
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function trackedFiles(pluginRoot: string): string[] {
  const result = spawnSync(
    "git",
    ["-C", pluginRoot, "ls-files", "-z", "--", "."],
    {
      maxBuffer: Infinity,
    },
  );
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(result.stderr.toString().trim() || "git ls-files failed");
  }
  return utf8.decode(result.stdout).split("\0").filter(Boolean);
}

function isMarkdownBlock(line: string): boolean {
  return (
    line.startsWith("    ") ||
    line.startsWith("\t") ||
    /^(?:[#>|]|<!--|::|```|~~~)/u.test(line.trimStart())
  );
}

// CI compiles the checker with the plugin toolchain. Local builds use the SDK.
const require = createRequire(import.meta.url);
const markdownPlugin = require.resolve("prettier/plugins/markdown", {
  paths: [
    resolve(import.meta.dirname, "../../plugins/codex-security/mcp-app"),
    resolve(import.meta.dirname, "../../sdk/typescript"),
  ],
});
const markdown = require(markdownPlugin).parsers.markdown;

type MarkdownNode = {
  type: string;
  children?: MarkdownNode[];
  position: { start: { line: number }; end: { line: number } };
};

function* codeLines(node: MarkdownNode): Generator<number> {
  if (node.type === "code") {
    const { start, end } = node.position;
    for (let line = start.line; line <= end.line; line++) yield line;
  }
  for (const child of node.children ?? []) yield* codeLines(child);
}

function* hardWrappedLines(content: string): Generator<number> {
  const lines = content.split(
    /\r\n|[\n\r\v\f\u001c-\u001e\u0085\u2028\u2029]/u,
  );
  if (content.startsWith("---\n")) {
    const end = lines.findIndex(
      (line, index) => index > 0 && line.trimEnd() === "---",
    );
    if (end === -1) return;
    lines.fill("", 0, end + 1);
  }
  const code = new Set(codeLines(markdown.parse(lines.join("\n"))));
  for (let index = 0; index < lines.length - 1; index++) {
    if (code.has(index + 1)) continue;
    const line = lines[index]!;
    const stripped = line.trim();
    const followingLine = lines[index + 1]!;
    if (!/[A-Za-z0-9]$/u.test(stripped)) continue;
    if (!/^[A-Za-z0-9`(]/u.test(followingLine.trimStart())) continue;
    if (line.endsWith("  ") || /https?:\/\/\S+$/u.test(stripped)) continue;
    if (isMarkdownBlock(line) || isMarkdownBlock(followingLine)) continue;
    if (LIST_ITEM.test(followingLine)) continue;
    yield index + 1;
  }
}

function sourceCompatibilityErrors(pluginRoot: string): string[] {
  const errors: string[] = [];
  for (const relativePath of trackedFiles(pluginRoot)) {
    const path = join(pluginRoot, relativePath);
    const stat = lstatSync(path);
    if (!stat.isFile()) continue;
    const maximum = DEPENDENCY_LOCK_NAMES.has(basename(relativePath))
      ? MAX_DEPENDENCY_LOCK_BYTES
      : MAX_SOURCE_FILE_BYTES;
    // Git emits forward slashes even on Windows.
    if (stat.size > maximum) {
      errors.push(
        `${relativePath}: file is ${stat.size} bytes; maximum is ${maximum} bytes`,
      );
    }
    if (extname(relativePath).toLowerCase() !== ".md") continue;
    const content = utf8.decode(readFileSync(path)).replace(/\r\n?/gu, "\n");
    for (const lineNumber of hardWrappedLines(content)) {
      errors.push(
        `${relativePath}:${lineNumber}: prose is hard-wrapped mid-sentence; use a natural Markdown line`,
      );
    }
  }
  return errors.sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
}

function main(): number {
  let values: { "plugin-root": string; help?: boolean };
  try {
    ({ values } = parseArgs({
      options: {
        "plugin-root": {
          type: "string",
          default: fileURLToPath(
            new URL("../../plugins/codex-security", import.meta.url),
          ),
        },
        help: { type: "boolean", short: "h" },
      },
    }));
  } catch (error) {
    console.error((error as Error).message);
    return 2;
  }
  if (values.help) {
    console.log(
      "Check tracked plugin source for deterministic import compatibility.\n",
    );
    console.log(
      "Usage: node check_plugin_source_compatibility.mjs [--plugin-root PATH]",
    );
    console.log(
      "\n--plugin-root PATH  plugin source root (default: plugins/codex-security in this repository)",
    );
    return 0;
  }
  try {
    const errors = sourceCompatibilityErrors(resolve(values["plugin-root"]));
    if (errors.length) {
      console.error(errors.join("\n"));
      return 1;
    }
  } catch (error) {
    console.error(
      `source compatibility check failed: ${(error as Error).message}`,
    );
    return 2;
  }
  console.log("Plugin source compatibility checks passed.");
  return 0;
}

process.exitCode = main();
