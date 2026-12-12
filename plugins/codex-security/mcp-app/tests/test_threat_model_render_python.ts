import { fixturePython as python } from "./support/python.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";
import { writeJson } from "./support/json.ts";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { suite, test } from "node:test";
import { importSource } from "./import-module.ts";
import type { ThreatModelRenderInput as Input } from "../src/threat-model-render.js";

const scripts = join(import.meta.dirname, "../../scripts");
const { renderThreatModel } = await importSource("src/threat-model-render.ts");
type Expected =
  { prefix?: string; includes?: string[] } | { invalidField: string };
const examples: { name: string; input: Input; expected: Expected }[] = [];
function equivalent(
  name: string,
  threatModel: unknown,
  provenance?: Input["provenance"],
  expected: Expected = {},
) {
  examples.push({ name, input: { threatModel, provenance }, expected });
}
function pythonJson(args: string[], data?: unknown) {
  return JSON.parse(
    execFileSync(python, ["-B", "-I", "-X", "utf8", ...args], {
      input: JSON.stringify(data),
      encoding: "utf8",
    }),
  );
}
const markdownModel = { format: "markdown", content: "# Full model\n" };
equivalent("all structured sections and multiline bodies", {
  summary: "A **model**.\n\n```text\nA -> B\n```",
  assets: ["Queue\n  ownership", "Stored records"],
  trustBoundaries: ["API -> queue"],
  attackerCapabilities: ["Send requests"],
  securityObjectives: ["Keep [records] private"],
  assumptions: ["Authenticated callers"],
});
equivalent("marker-only structured fields alongside authored Markdown", {
  summary: "---\r\n",
  assumptions: ["#", "1.", "---", "+", "999999999)", "***", "```"],
  assets: [" # ", "1.\n", "*", "_ _ _", ">", "~~~", "**Records**", "A\n- B"],
});
equivalent("authored Markdown rule", { format: "markdown", content: "---" });
equivalent("whitespace-only structured strings", {
  summary: " \n\t",
  assets: [" \n\t"],
});
equivalent("blank Markdown falls back to the summary", {
  ...markdownModel,
  summary: "Saved summary",
  content: " \n",
});
equivalent("structured metadata bypasses Markdown validation", {
  ...markdownModel,
  summary: " ",
  assets: [" "],
  origin: false,
  scope: { includePaths: ["", "src"], excludePaths: 42, summary: [] },
});
equivalent("Markdown accepts non-structured extensions", {
  ...markdownModel,
  summary: 42,
  assets: false,
});
equivalent(
  "scope formatting and footer truthiness",
  {
    summary: "Model",
    origin: false,
    scope: { includePaths: [], excludePaths: [""], summary: " " },
  },
  {
    source: "",
    scanId: "example-scan",
    target: "",
    revision: "",
    snapshotDigest: "",
    status: " ",
    provisional: false,
  },
);
const authored = "# Authored [model]\n\nKeep **this** formatting.\n";
equivalent(
  "footer escaping preserves inline code",
  {
    ...markdownModel,
    content: authored,
    origin: "provided",
    scope: {
      includePaths: ["src/[queue]", "a\\b"],
      excludePaths: ["tmp/*"],
      summary: "## Scope\n`[literal]` <tag>\nService\nboundaries.",
    },
  },
  {
    source: "- source",
    scanId: "1. scan",
    target: "> workspace\nSample [workspace]\nwith details",
    baseRevision: "branch_[base]",
    revision: "``revision``",
    snapshotDigest: "| digest",
    status: "```status",
    provisional: true,
    scanScope: {
      includePaths: ["."],
      excludePaths: ["vendor"],
      summary: "Source\tboundary",
    },
  },
  {
    prefix: authored,
    includes: [
      "Sample \\[workspace\\] with details",
      "src/\\[queue\\]",
      "tmp/\\*",
      "Service boundaries.",
    ],
  },
);
const entityScope = {
  includePaths: [
    "src",
    "a,b.ts",
    "a  b",
    "\u{1fae9},notes.md",
    "docs/&lt;tag&gt;.md",
    "docs/www.example.com/&lt;tag&gt;.md",
    "docs/`&lt;tag&gt;`.md",
    "docs/a,&lt;tag&gt;.md",
    "dir&lt;tag&gt;.example/file.md",
    "dir.example/file&lt;tag&gt;.md",
    "www.example.com/file&amp;.md",
    "`&amp;`",
    "`&amp;.md",
    "file&amp;`",
  ],
  excludePaths: [" ", "tmp/&amp;.md"],
  summary: "R&D decodes &#x3C;tag&#x3E; and &amp;lt;. Keep `&amp;` literal.",
};
const provenance = {
  source: "scan",
  scanId: "example-scan",
  target: "R&D &lt;workspace&gt;",
  revision: "example-revision",
  status: "running",
  provisional: true,
  scanScope: entityScope,
};
equivalent(
  "footer entities remain literal in prose and scope paths",
  { ...markdownModel, origin: "provided", scope: entityScope },
  provenance,
);
equivalent(
  "web paths with leading underscores and letters added in Unicode 16",
  markdownModel,
  {
    target:
      "https://example.com/_next/static https://example.com/__init__.py HtTpS://example.com/\u1c89_x //example.com/\u1c89_x //example.com/\u212a_x (www.example.com/_api/v1) !https://example.com/path/_file.py then __init__.py",
  },
  {
    includes: [
      "https://example.com/_next/static",
      "https://example.com/__init__.py",
    ],
  },
);
equivalent(
  "URL query parameters beside prose and code entities",
  markdownModel,
  {
    target:
      "https://example.com/a__b_café_été?tag=&lt;x&gt; //localhost:8080/?x=&amp; WwW.example.com/?y=&amp; 例子.com/?z=&amp; then &amp; and `literal &amp;`",
  },
  { includes: ["https://example.com/a__b_café_été?tag=&lt;x&gt;"] },
);
equivalent(
  "literal model paths and empty scan paths stay distinct",
  {
    summary: "Model",
    scope: {
      includePaths: [
        "a  b",
        "Résumé.md",
        "Résumé, final.md",
        "\u{1fae9},notes.md",
      ],
      excludePaths: [" "],
    },
  },
  { scanScope: { includePaths: [""], excludePaths: [""] } },
  {
    includes: [
      '\n- Model scope: `"a  b"`, Résumé.md, `"R\\u00e9sum\\u00e9, final.md"`, `"\\ud83e\\udee9,notes.md"`\n',
      '\n- Model scope exclusions: `" "`\n',
      "\n- Scan scope: none\n",
      "\n- Scan scope exclusions: none\n",
    ],
  },
);
for (const [paths, expected] of [
  [
    [
      ".",
      "src/",
      "path with space",
      "src/[queue]",
      "tmp/*",
      "Résumé.md",
      "😀.md",
    ],
    String.raw`., src/, path with space, src/\[queue\], tmp/\*, Résumé.md, 😀.md`,
  ],
  [
    ["a,b.ts", "a, b.ts", "a  b", "a b", " ", "  "],
    '`"a,b.ts"`, `"a, b.ts"`, `"a  b"`, a b, `" "`, `"  "`',
  ],
  [
    [" a`b ", "a``b,c", "`literal`"],
    '``" a`b "``, ```"a``b,c"```, \\`literal\\`',
  ],
  [
    [
      "docs/Résumé, final.md",
      "a\u202eb, c.md",
      "a\u00a0b",
      "😀, c.md",
      "\u{1fae9},notes.md",
    ],
    '`"docs/R\\u00e9sum\\u00e9, final.md"`, `"a\\u202eb, c.md"`, `"a\\u00a0b"`, `"\\ud83d\\ude00, c.md"`, `"\\ud83e\\udee9,notes.md"`',
  ],
  [
    ["a\u001bb", "a\u007fb, c.md", "a\nb", "a\tb"],
    '`"a\\u001bb"`, `"a\\u007fb, c.md"`, `"a\\nb"`, `"a\\tb"`',
  ],
] satisfies [string[], string][]) {
  const scope = { includePaths: paths, excludePaths: paths };
  equivalent(
    `literal paths survive Markdown: ${JSON.stringify(paths)}`,
    { ...markdownModel, scope },
    { scanScope: scope },
    {
      includes: [
        `- Model scope: ${expected}\n`,
        `- Model scope exclusions: ${expected}\n`,
        `- Scan scope: ${expected}\n`,
        `- Scan scope exclusions: ${expected}\n`,
      ],
    },
  );
}
for (const ending of ["", "\n\n", "\r\n"]) {
  equivalent(`authored Markdown ending ${JSON.stringify(ending)}`, {
    ...markdownModel,
    content: "# Model\n\n```text\nexact  spacing\n```" + ending,
  });
}
for (const value of ["\ufeff", "\u0085", "\u001c", "\u00a0"]) {
  equivalent(
    `Python whitespace ${JSON.stringify(value)}`,
    { summary: value, assets: [value] },
    { target: `a${value}b` },
  );
}
equivalent(
  "a next-line character is authored Markdown",
  { ...markdownModel, content: "\u0085" },
  undefined,
  { prefix: "\u0085" },
);
equivalent(
  "BOM-only Markdown falls back to the structured model",
  { ...markdownModel, summary: "Saved summary", content: "\ufeff" },
  undefined,
  { includes: ["Saved summary"] },
);

function invalid(field: string, ...models: unknown[]) {
  for (const model of models) {
    const name = `invalid ${field} in ${JSON.stringify(model)}`;
    equivalent(name, model, undefined, { invalidField: field });
  }
}
const legacy = { ...markdownModel, origin: "legacy-import" };
const structured = { ...legacy, summary: "Queue" };
invalid("summary", {}, { summary: "" });
invalid(
  "assets",
  { summary: "Queue", assets: false },
  { summary: "Queue", assets: "records" },
);
invalid("assets[0]", { summary: "Model", assets: [""] });
invalid("content", { ...markdownModel, content: "\ufeff" });
for (const [scope, field] of [
  [null, "scope"],
  [[], "scope"],
  [{}, "scope"],
  [{ includePaths: "src" }, "scope.includePaths"],
  [{ includePaths: [""] }, "scope.includePaths"],
  [{ includePaths: [], excludePaths: [null] }, "scope.excludePaths"],
  [{ includePaths: [], excludePaths: false }, "scope.excludePaths"],
  [{ includePaths: [], summary: "" }, "scope.summary"],
] as const)
  invalid(field, { ...markdownModel, scope });
invalid(
  "origin",
  { ...markdownModel, origin: false },
  { ...markdownModel, origin: { tool: "legacy" } },
  { ...legacy, summary: "" },
  { ...legacy, summary: 42 },
  { ...structured, assets: null },
  { ...structured, trustBoundaries: [""] },
  { ...structured, attackerCapabilities: [null] },
  { ...structured, securityObjectives: "Unavailable" },
  { ...structured, assumptions: {} },
);

function projectExamples(): (string | { error: string })[] {
  return pythonJson(
    [
      "-c",
      `
import json, sys
sys.path.insert(0, sys.argv[1])
from threat_model_projection import render_threat_model

def project(row):
    try:
        return render_threat_model(row["threatModel"], row.get("provenance")).decode("utf8")
    except ValueError as error:
        return {"error": str(error)}

print(json.dumps([project(row) for row in json.load(sys.stdin)]))
`,
      scripts,
    ],
    examples.map(({ input }) => input),
  );
}

suite("Python and TypeScript threat model renderers", () => {
  let projections: ReturnType<typeof projectExamples>;
  for (const [index, { name, input, expected }] of examples.entries()) {
    test(name, () => {
      projections ??= projectExamples();
      const projection = projections[index];
      if ("invalidField" in expected) {
        assert.ok(typeof projection === "object");
        const field = `threatModel.${expected.invalidField}:`;
        assert.ok(projection.error.startsWith(field), projection.error);
        assert.throws(() => renderThreatModel(input), {
          message: projection.error,
        });
        return;
      }
      const markdown: string = renderThreatModel(input);
      assert.equal(markdown, projection);
      if (expected.prefix) assert.ok(markdown.startsWith(expected.prefix));
      for (const part of expected.includes ?? [])
        assert.ok(markdown.includes(part), `Missing ${JSON.stringify(part)}`);
    });
  }
});

test("requires a model object", () => {
  assert.throws(
    () => renderThreatModel({ threatModel: [] }),
    /threatModel: expected an object/,
  );
});

test("Python finalizer recognizes native renderer bytes as the current projection", async (t) => {
  const { scanId: id, status, scanScope: scope } = provenance;
  const target = {
    displayName: provenance.target,
    revision: provenance.revision,
  };
  const threatModel = { summary: "Saved model", assets: ["Queue"], scope };
  const scan = { id, status, scope, target, threatModel };
  const markdown = renderThreatModel({ threatModel, provenance });
  const temp = createTemporaryDirectories(true);
  t.after(() => temp.cleanup());
  const directory = await temp.create("model-render-");
  const document = join(directory, "threatmodel.md");
  await writeJson(join(directory, "scan-manifest.json"), { scan });
  await writeFile(document, markdown);
  const description = pythonJson([
    join(scripts, "finalize_scan_contract.py"),
    "--scan-dir",
    directory,
    "--describe-threat-model",
  ]);
  assert.equal(description.path, document);
});
