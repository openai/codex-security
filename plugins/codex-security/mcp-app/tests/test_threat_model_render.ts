import { fixturePython as python } from "./support/python.ts";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import type { ThreatModelRenderInput as Input } from "../src/threat-model-render.js";

const pluginRoot = join(import.meta.dirname, "../..");
const { renderThreatModel } = await importSource(
  join(pluginRoot, "mcp-app/src/threat-model-render.ts"),
);
const examples: { name: string; input: Input }[] = [];
function equivalent(
  name: string,
  threatModel: unknown,
  provenance?: Input["provenance"],
) {
  examples.push({ name, input: { threatModel, provenance } });
}
function pythonProjection(script: string, data: unknown) {
  return execFileSync(
    python,
    [
      "-B",
      "-I",
      "-X",
      "utf8",
      "-c",
      `
import json,sys
sys.path.insert(0,sys.argv[1])
payload=json.load(sys.stdin)
${script}
`,
      join(pluginRoot, "scripts"),
    ],
    { input: JSON.stringify(data), encoding: "utf8", stdio: "pipe" },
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
equivalent(
  "footer escaping preserves inline code",
  {
    ...markdownModel,
    content: "# Authored [model]\n\nKeep **this**.",
    origin: "provided",
    scope: {
      includePaths: ["src/[queue]", "a\\b"],
      excludePaths: ["tmp/*"],
      summary: "## Scope\n`[literal]` <tag>",
    },
  },
  {
    source: "- source",
    scanId: "1. scan",
    target: "> workspace",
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
);
equivalent(
  "footer entities remain literal in prose and scope paths",
  {
    ...markdownModel,
    origin: "provided",
    scope: {
      includePaths: [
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
      excludePaths: ["tmp/&amp;.md"],
      summary:
        "R&D decodes &#x3C;tag&#x3E; and &amp;lt;. Keep `&amp;` literal.",
    },
  },
  { target: "R&D &lt;workspace&gt;" },
);
equivalent(
  "URL query parameters beside prose and code entities",
  markdownModel,
  {
    target:
      "https://example.com/?tag=&lt;x&gt; //localhost:8080/?x=&amp; WwW.example.com/?y=&amp; 例子.com/?z=&amp; then &amp; and `literal &amp;`",
  },
);
equivalent("footer URL underscores", markdownModel, {
  target:
    'src/read("www.example.org/path?kind=&copy;[abc]") ' +
    "https://example.org/a_b/".repeat(8) +
    "_tail[tag] " +
    "See <https://example.com/__init__.py> (https://example.com/a_b?literal=&copy;). https://例子.example/__init__.py. 'https://example.com/O'Reilly/__init__.py', 'www.example.com/_end_'. " +
    "(https://www.example.com/__init__.py?q=a&key=_private_), WWW.example.com/_end_. www.example.com/a_b_c snake_case (https://example.com/wiki/Help_(foo_(bar_baz))).",
});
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
  test(`literal paths survive Markdown: ${JSON.stringify(paths)}`, () => {
    const scope = { includePaths: paths, excludePaths: paths };
    const input = {
      threatModel: { ...markdownModel, scope },
      provenance: { scanScope: scope },
    };
    const rendered = renderThreatModel(input);
    for (const label of ["Model scope", "Scan scope"]) {
      assert.ok(rendered.includes(`- ${label}: ${expected}\n`));
      assert.ok(rendered.includes(`- ${label} exclusions: ${expected}\n`));
    }
  });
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
equivalent("a BOM is authored Markdown", {
  ...markdownModel,
  content: "\ufeff",
});

test("authored and structured models share byte-exact Python projections", () => {
  const rendered = JSON.parse(
    pythonProjection(
      `
from threat_model_projection import render_threat_model
print(json.dumps([render_threat_model(row["threatModel"],row.get("provenance")).decode("utf8") for row in payload]))
`,
      examples.map((e) => e.input),
    ),
  );
  for (const [i, { name, input }] of examples.entries())
    assert.equal(renderThreatModel(input), rendered[i], name);
});

const invalidCases: [unknown, string][] = [
  [{}, "summary"],
  [{ summary: "" }, "summary"],
  [{ summary: "Model", assets: false }, "assets"],
  [{ summary: "Model", assets: [""] }, "assets"],
  [{ ...markdownModel, content: "\u0085" }, "content"],
  [{ ...markdownModel, origin: false }, "origin"],
  [{ ...markdownModel, scope: [] }, "scope"],
  [{ ...markdownModel, scope: {} }, "scope"],
  [{ ...markdownModel, scope: { includePaths: [""] } }, "scope.includePaths"],
  [
    {
      ...markdownModel,
      scope: { includePaths: [], excludePaths: false },
    },
    "scope.excludePaths",
  ],
  [
    {
      ...markdownModel,
      scope: { includePaths: [], summary: "" },
    },
    "scope.summary",
  ],
];
test("invalid models identify the malformed field", () => {
  for (const [threatModel, field] of invalidCases)
    assert.throws(
      () => renderThreatModel({ threatModel }),
      (error: Error) => error.message.startsWith("threatModel." + field),
    );
  assert.throws(
    () => renderThreatModel({ threatModel: [] }),
    /threatModel: expected an object/,
  );
});
test("Python finalizer recognizes native renderer bytes as the current projection", () => {
  const scope = {
    includePaths: [
      "src",
      "a,b.ts",
      "a  b",
      "\u{1fae9},notes.md",
      "docs/&lt;tag&gt;.md",
      "docs/a,&lt;tag&gt;.md",
      "dir&lt;tag&gt;.example/file.md",
      "dir.example/file&lt;tag&gt;.md",
      "www.example.com/file&amp;.md",
      "`&amp;`",
    ],
    excludePaths: [" "],
  };
  const threatModel = { summary: "Saved model", assets: ["Queue"], scope };
  const scan = {
    id: "example-scan",
    status: "running",
    threatModel,
    target: {
      displayName: "R&D &lt;workspace&gt;",
      revision: "example-revision",
    },
    scope,
  };
  const markdown = renderThreatModel({
    threatModel,
    provenance: {
      source: "scan",
      scanId: scan.id,
      target: scan.target.displayName,
      revision: scan.target.revision,
      status: scan.status,
      provisional: true,
      scanScope: scan.scope,
    },
  });
  pythonProjection(
    `
import pathlib,tempfile
import finalize_scan_contract as finalizer
with tempfile.TemporaryDirectory() as directory:
    root = pathlib.Path(directory).resolve()
    (root / "scan-manifest.json").write_text(json.dumps({"scan": payload["scan"]}))
    (root / "threatmodel.md").write_bytes(payload["markdown"].encode("utf-8"))
    assert finalizer.describe_threat_model(root)["path"] == str(root / "threatmodel.md")
`,
    { scan, markdown },
  );
});
