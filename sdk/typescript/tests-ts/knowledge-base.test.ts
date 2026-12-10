import { execFileSync } from "node:child_process";
import { runTestInSubprocess } from "./support/test-subprocess.js";
import {
  chmod,
  mkdir,
  readFile,
  readdir,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import * as filesystem from "node:fs/promises";
import * as os from "node:os";
import { dirname, join, relative, sep } from "node:path";
import { afterEach, expect, spyOn, test } from "bun:test";
import { strToU8, zipSync } from "fflate";
import { ConfigurationError } from "../src/errors.js";
import {
  prepareKnowledgeBase,
  readKnowledgeBaseSnapshot,
} from "../src/knowledge-base.js";
import { expandHome } from "../src/runtime.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup, temporaryDirectories } =
  createApiTestFixtures("codex-security-knowledge-test-");
const testPosix = process.platform === "win32" ? test.skip : test;

afterEach(cleanup);

async function extractedDocuments(path: string): Promise<string[]> {
  return await Promise.all(
    (await readdir(path)).map((name) => readFile(join(path, name), "utf8")),
  );
}

async function source(
  dir: string,
  name: string,
  contents: string | Uint8Array,
) {
  const path = join(dir, name);
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, contents);
  return path;
}
async function documents(...paths: string[]) {
  return Object.values(
    (await readKnowledgeBaseSnapshot(paths)).documents,
  ).sort();
}
async function document(name: string, contents: string | Uint8Array) {
  return source(await temporaryDirectory(), name, contents);
}

function docxBody(body: string): Uint8Array {
  return zipSync({
    "word/document.xml": strToU8(
      `<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>${body}</w:body></w:document>`,
    ),
  });
}

function pdfContent(operators: string, form?: string): Uint8Array {
  const stream = `BT /F1 12 Tf 72 720 Td ${operators} ET`;
  const font = "/Font << /F1 4 0 R >>";
  const forms = form ? " /XObject << /Word 6 0 R >>" : "";
  const objects = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << ${font}${forms} >> /Contents 5 0 R >>`,
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    `<< /Length ${Buffer.byteLength(stream)} >>\nstream\n${stream}\nendstream`,
  ];
  if (form) {
    objects.push(
      `<< /Type /XObject /Subtype /Form /BBox [0 0 300 100] /Resources << ${font} >> /Length ${Buffer.byteLength(form)} >>\nstream\n${form}\nendstream`,
    );
  }
  let output = "%PDF-1.4\n";
  const offsets = [0];
  for (const [index, object] of objects.entries()) {
    offsets.push(Buffer.byteLength(output));
    output += `${index + 1} 0 obj\n${object}\nendobj\n`;
  }
  const xref = Buffer.byteLength(output);
  output += `xref\n0 ${offsets.length}\n0000000000 65535 f \n`;
  for (const offset of offsets.slice(1)) {
    output += `${String(offset).padStart(10, "0")} 00000 n \n`;
  }
  output += `trailer\n<< /Size ${offsets.length} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return new TextEncoder().encode(output);
}

for (const platform of ["win32", "darwin"]) {
  const name = `case-sensitive .GIT directory on ${platform}`;
  test(name, async () => {
    if (runTestInSubprocess(import.meta.path, name)) return;
    const root = await temporaryDirectory();
    await source(root, ".GIT/config", "metadata");
    await source(root, "guide.md", "guide");
    const aliases = await Bun.file(join(root, ".git/config")).exists();
    Object.defineProperty(process, "platform", { value: platform });
    expect(await documents(root)).toEqual(
      platform === "win32" || aliases ? ["guide"] : ["guide", "metadata"],
    );
  });
}

test.each(["linked", "initialized", "independent"] as const)(
  "discovers .GIT according to its %s identity while allowing explicit config reads",
  async (kind) => {
    const root = await temporaryDirectory();
    const directory = join(root, ".GIT"),
      marker = join(root, ".git");
    if (kind === "initialized") {
      execFileSync("git", ["init", "--quiet", "--template=", root]);
      await filesystem.rename(marker, directory);
    }
    const metadata = await source(
      root,
      ".GIT/config",
      "[http]\nextraheader = synthetic\n",
    );
    await source(root, "guide.md", "guide");
    const aliases = await Bun.file(join(root, ".git/config")).exists();
    if (!aliases) {
      if (kind === "initialized") await writeFile(marker, "gitdir: .GIT\n");
      if (kind === "linked") await symlink(directory, marker, "junction");
      if (kind === "independent") await source(root, ".git/config", "metadata");
    }
    const expected = "[http]\nextraheader = synthetic\n";
    expect(await documents(root)).toEqual(
      !aliases && process.platform !== "win32" && kind === "independent"
        ? [expected, "guide"]
        : ["guide"],
    );
    expect(await documents(metadata)).toEqual([expected]);
  },
);

test("stages distinct documents from overlapping roots privately, then refreshes their contents", async () => {
  const root = await temporaryDirectory();
  const scope = await source(root, "scope.md", "scope");
  await source(root, "nested/CONTEXT", "café");
  await source(root, "nested/.git", "gitdir: /metadata");
  await source(root, "nested/policy.custom", "custom");
  await source(root, "binary", new Uint8Array([0, 1]));
  await source(root, "invalid", new Uint8Array([0xff]));
  const kb = await prepareKnowledgeBase([scope, root, scope]);
  temporaryDirectories.track(kb.path);
  expect(kb.sources).toEqual([scope, root]);
  expect((await extractedDocuments(kb.path)).sort()).toEqual([
    "café",
    "custom",
    "scope",
  ]);
  expect(kb.path.startsWith(root)).toBe(false);
  if (process.platform !== "win32") {
    expect((await stat(kb.path)).mode & 0o777).toBe(0o700);
    for (const file of await readdir(kb.path))
      expect((await stat(join(kb.path, file))).mode & 0o777).toBe(0o600);
  }
  await kb.cleanup();
  await expect(stat(kb.path)).rejects.toMatchObject({ code: "ENOENT" });
  expect(await readFile(scope, "utf8")).toBe("scope");
  await writeFile(scope, "changed");
  await source(root, "new.txt", "new");
  expect(await documents(...kb.sources)).toEqual([
    "café",
    "changed",
    "custom",
    "new",
  ]);
  expect(await documents(join(root, "nested/CONTEXT"))).toEqual(["café"]);
});

test("stages filenames across byte boundaries and a two-digit document index without collisions", async () => {
  const root = await temporaryDirectory();
  const boundary = "a".repeat(246) + ".md";
  const names = Array<string>(11).fill(boundary);
  names[1] = "文".repeat(83) + ".md";
  names[2] = "a".repeat(252) + ".md";
  names.push("scope.md");
  const paths = await Promise.all(
    names.map((name, i) => source(root, join(String(i), name), String(i))),
  );
  const kb = await prepareKnowledgeBase(paths);
  temporaryDirectories.track(kb.path);
  expect(kb.sources).toEqual(paths);
  expect((await extractedDocuments(kb.path)).sort()).toEqual([
    "0",
    "1",
    "10",
    "11",
    "2",
    "3",
    "4",
    "5",
    "6",
    "7",
    "8",
    "9",
  ]);
  expect(await readFile(join(kb.path, "0-" + boundary + ".txt"), "utf8")).toBe(
    "0",
  );
  expect(await readFile(join(kb.path, "11-scope.md.txt"), "utf8")).toBe("11");
});

test("cancellation during directory traversal stops descent", async () => {
  const root = await temporaryDirectory();
  const child = join(root, "nested");
  await source(child, "deeper/guide.md", "guide");
  const reason = new Error("Caller canceled");
  const controller = new AbortController();
  const original = filesystem.readdir;
  const opened: unknown[] = [];
  using listing = spyOn(filesystem, "readdir");
  listing.mockImplementation(async (...args) => {
    const value = await Reflect.apply(original, filesystem, args);
    opened.push(args[0]);
    if (args[0] === child) controller.abort(reason);
    return value;
  });
  await expect(prepareKnowledgeBase([root], controller.signal)).rejects.toBe(
    reason,
  );
  expect(opened).not.toContain(join(child, "deeper"));
});

test("large nested listings stay within the JS argument limit", async () => {
  const root = await temporaryDirectory();
  const nested = join(root, "nested");
  await source(nested, "scope.md", "guide");
  const original = filesystem.readdir;
  using listing = spyOn(filesystem, "readdir");
  listing.mockImplementation(async (...args) => {
    const entries = await Reflect.apply(original, filesystem, args);
    return args[0] === nested ? Array(700_000).fill(entries[0]) : entries;
  });
  expect(await documents(root)).toEqual(["guide"]);
});

test("cancellation after the first write removes partially staged documents", async () => {
  const staging = await temporaryDirectory();
  const reason = new Error("Caller canceled");
  const controller = new AbortController();
  const write = filesystem.writeFile;
  using writer = spyOn(filesystem, "writeFile");
  writer.mockImplementation(async (...args) => {
    await Reflect.apply(write, filesystem, args);
    controller.abort(reason);
  });
  const snapshot = {
    sources: [],
    protectedRoots: [],
    documents: { "0.txt": "first", "1.txt": "second" },
  };
  await expect(
    prepareKnowledgeBase(snapshot, controller.signal, staging),
  ).rejects.toBe(reason);
  expect(await readdir(staging)).toEqual([]);
});

const homeTest = "expands home-relative paths in the selected documents";
test(homeTest, async () => {
  const dir = await temporaryDirectory();
  await source(dir, "docs/scope.md", "guide");
  if (
    runTestInSubprocess(import.meta.path, homeTest, {
      HOME: dir,
      USERPROFILE: dir,
    })
  )
    return;
  expect((await readKnowledgeBaseSnapshot(["~"])).sources).toEqual([
    process.env["HOME"]!,
  ]);
  expect(await documents("~/docs")).toEqual(["guide"]);
  expect(expandHome("~other/docs")).toBe("~other/docs");
});

test("preserves PDF line breaks and separates words in a form", async () => {
  const path = await document(
    "architecture.pdf",
    pdfContent(
      "(Policy ) Tj /F1 14 Tf (guide) Tj /F1 12 Tf 0 -14 Td (Require) Tj ET q 1 0 0 1 117.348 706 cm /Word Do Q BT",
      "BT /F1 12 Tf (authentication) Tj ET",
    ),
  );

  expect(await documents(path)).toEqual([
    "Policy guide\nRequire authentication",
  ]);
});

test.each([
  [
    "ordinary and positional tabs, breaks, hyphens and paragraph tab stops",
    '<w:p><w:pPr><w:tabs>\n  <w:tab w:val="left" w:pos="1701"/>\n</w:tabs></w:pPr>' +
      '<w:r><w:t>A</w:t><w:br note="x > y"/><w:t>B</w:t><w:br></w:br><w:t>C</w:t><w:cr/>' +
      "<w:t>D</w:t><w:tab/><w:t>E</w:t><w:tab></w:tab><w:t>F</w:t>" +
      '<w:ptab w:relativeTo="margin" w:alignment="right" w:leader="none"/>' +
      "<w:t>X</w:t><w:noBreakHyphen/><w:t>Frame</w:t></w:r></w:p>",
    "A\nB\nC\nD\tE\tF\tX-Frame\n",
  ],
  [
    "deleted runs and tracked moves",
    "<w:p><w:r><w:t>API</w:t></w:r><w:del><w:r><w:delText>public</w:delText></w:r></w:del><w:moveFrom><w:r><w:t>internal</w:t></w:r></w:moveFrom></w:p><w:p><w:moveTo><w:r><w:t>internal</w:t></w:r></w:moveTo></w:p>",
    "API\ninternal\n",
  ],
  [
    "hidden and filled content controls",
    '<w:p><w:r><w:t xml:space="preserve">Owner: </w:t></w:r>' +
      "<w:sdt><w:sdtPr><w:showingPlcHdr/></w:sdtPr><w:sdtContent>" +
      "<w:r><w:t>Click here to enter text.</w:t></w:r></w:sdtContent></w:sdt></w:p>" +
      '<w:p><w:r><w:t xml:space="preserve">Data: </w:t></w:r>' +
      '<w:sdt><w:sdtPr><w:showingPlcHdr w:val="0"/></w:sdtPr><w:sdtContent>' +
      "<w:r><w:t>Confidential</w:t></w:r>" +
      "</w:sdtContent></w:sdt></w:p>",

    "Owner: \nData: Confidential\n",
  ],
  [
    "CDATA, comments and processing instructions between text runs",
    "<w:p><w:r><w:t>Require<![CDATA[ access]]><!-- x > hidden <w:tab/> --><?note x > hidden?> checks</w:t></w:r></w:p>",
    "Require access checks\n",
  ],
  [
    "Unicode scalar boundaries and invalid literal references",
    "<w:p><w:r><w:t>&#0;&#xD7FF;&#55296;&#xDFFF;&#xE000;&#128512;&#x10FFFF;&#x110000;&#1114112;</w:t></w:r></w:p>",
    "\0\uD7FF&#55296;&#xDFFF;\uE000😀\u{10FFFF}&#x110000;&#1114112;\n",
  ],
  [
    "an unclosed text-box field inside a main-story field result",
    '<w:p><w:r><w:fldChar w:fldCharType="begin"/><w:instrText>HYPERLINK "https://example.com"</w:instrText>' +
      '<w:fldChar w:fldCharType="separate"/><w:t>Main-before </w:t></w:r>' +
      '<w:r><w:pict xmlns:v="urn:schemas-microsoft-com:vml"><v:rect id="TextBox1" style="width:180pt;height:72pt"><v:textbox><w:txbxContent>' +
      '<w:p><w:r><w:fldChar w:fldCharType="begin"/><w:instrText>AUTHOR</w:instrText><w:t>Text-box guidance.</w:t></w:r></w:p>' +
      "</w:txbxContent></v:textbox></v:rect></w:pict></w:r>" +
      '<w:r><w:fldChar w:fldCharType="end"/><w:instrText>Main-after</w:instrText></w:r></w:p>',
    "Main-before Text-box guidance.\nMain-after\n",
  ],
  [
    "independent fields in sibling text boxes",
    "<w:p><w:r><w:t>Main-before </w:t></w:r>" +
      '<w:r><w:pict xmlns:v="urn:schemas-microsoft-com:vml"><v:rect id="TextBox1" style="width:180pt;height:72pt"><v:textbox><w:txbxContent>' +
      '<w:p><w:r><w:fldChar w:fldCharType="begin"/><w:instrText>AUTHOR</w:instrText><w:t>First text-box guidance.</w:t></w:r></w:p>' +
      "</w:txbxContent></v:textbox></v:rect></w:pict></w:r>" +
      '<w:r><w:pict xmlns:v="urn:schemas-microsoft-com:vml"><v:rect id="TextBox2" style="width:180pt;height:72pt"><v:textbox><w:txbxContent>' +
      '<w:p><w:r><w:t>Second text-box guidance.</w:t><w:fldChar w:fldCharType="end"/></w:r></w:p>' +
      "</w:txbxContent></v:textbox></v:rect></w:pict></w:r>" +
      "<w:r><w:t>Main-after</w:t></w:r></w:p>",
    "Main-before First text-box guidance.\nSecond text-box guidance.\nMain-after\n",
  ],
  [
    "nested field results inside an unclosed field",
    '<w:p><w:r><w:fldChar w:fldCharType="begin"/><w:instrText>IF </w:instrText>' +
      '<w:fldChar w:fldCharType="begin"/><w:instrText>AUTHOR</w:instrText>' +
      '<w:fldChar w:fldCharType="separate"/><w:t>Example Author</w:t><w:fldChar w:fldCharType="end"/>' +
      "<w:t> requires authorization</w:t></w:r></w:p>",
    "Example Author requires authorization\n",
  ],
  [
    "literal markup in standalone instruction text",
    "<w:p><w:r><w:instrText><![CDATA[Require <authorization> &amp; audit]]></w:instrText></w:r></w:p>",
    "Require <authorization> &amp; audit\n",
  ],
  [
    "field markup in XML comments",
    '<w:p><w:r><w:t>Require<!-- <w:fldChar w:fldCharType="begin"/> --></w:t>' +
      "<w:instrText> authorization</w:instrText></w:r></w:p>",
    "Require authorization\n",
  ],
  [
    "CDATA instructions and character references in field attributes",
    '<w:p><w:r><w:fldChar w:fldCharType="beg&#105;n"/>' +
      '<w:instrText><![CDATA[HYPERLINK "https://example.com/runbook"]]></w:instrText>' +
      '<w:fldChar w:fldCharType="separate"/><w:t>Read &amp; audit</w:t>' +
      '<w:fldChar w:fldCharType="end"/></w:r></w:p>',
    "Read & audit\n",
  ],
  [
    "nested fields within outer instructions",
    '<w:p><w:r><w:fldChar w:fldCharType="begin"/><w:instrText>IF </w:instrText>' +
      '<w:fldChar w:fldCharType="begin"/><w:instrText>AUTHOR</w:instrText>' +
      '<w:fldChar w:fldCharType="separate"/><w:t>Example Author</w:t><w:fldChar w:fldCharType="end"/>' +
      '<w:instrText> = "Example Author" "internal" "public"</w:instrText>' +
      '<w:fldChar w:fldCharType="separate"/><w:t>internal</w:t><w:fldChar w:fldCharType="end"/></w:r></w:p>',
    "internal\n",
  ],
  [
    "nested fields within an outer result",
    '<w:p><w:r><w:fldChar w:fldCharType="begin"/><w:instrText>IF 1 = 1</w:instrText>' +
      '<w:fldChar w:fldCharType="separate"/><w:t>See </w:t>' +
      '<w:fldChar w:fldCharType="begin"/><w:instrText>HYPERLINK "https://example.com/runbook"</w:instrText>' +
      '<w:fldChar w:fldCharType="separate"/><w:t>the runbook</w:t><w:fldChar w:fldCharType="end"/>' +
      '<w:instrText> before access</w:instrText><w:fldChar w:fldCharType="end"/></w:r></w:p>',
    "See the runbook before access\n",
  ],
  [
    "field results spanning paragraphs",
    '<w:p><w:r><w:fldChar w:fldCharType="begin"/><w:instrText>TOC</w:instrText>' +
      '<w:fldChar w:fldCharType="separate"/><w:t>First result paragraph</w:t></w:r></w:p>' +
      '<w:p><w:r><w:instrText>Second result paragraph</w:instrText><w:fldChar w:fldCharType="end"/></w:r></w:p>',
    "First result paragraph\nSecond result paragraph\n",
  ],
  [
    "a field without a result followed by standalone instruction text",
    '<w:p><w:r><w:fldChar w:fldCharType="begin"/><w:instrText>XE "authorization"</w:instrText>' +
      '<w:fldChar w:fldCharType="end"/><w:instrText>Visible scope</w:instrText></w:r></w:p>',
    "Visible scope\n",
  ],
  [
    "deleted field markers and instructions",
    '<w:p><w:del><w:r><w:fldChar w:fldCharType="begin"/></w:r></w:del><w:r><w:instrText>Visible</w:instrText></w:r></w:p>' +
      '<w:p><w:r><w:fldChar w:fldCharType="begin"/><w:instrText>IF </w:instrText></w:r>' +
      '<w:del w:id="2" w:author="Example Author"><w:r><w:fldChar w:fldCharType="separate"/>' +
      "<w:delInstrText>old instruction</w:delInstrText></w:r></w:del>" +
      '<w:r><w:instrText>1 = 1 "internal" "public"</w:instrText><w:fldChar w:fldCharType="separate"/>' +
      '<w:t>internal</w:t><w:fldChar w:fldCharType="end"/></w:r></w:p>',
    "Visible\ninternal\n",
  ],
  [
    "drawing placement and relative dimensions around visible text",
    '<w:p xmlns:d="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"><w:r><w:t>Before </w:t>' +
      '<mc:AlternateContent xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape">' +
      '<mc:Choice Requires="wps"><w:drawing><d:anchor><d:positionH relativeFrom="column"><d:align>center</d:align></d:positionH>' +
      '<d:positionV relativeFrom="paragraph"><d:posOffset><![CDATA[12700]]></d:posOffset></d:positionV>' +
      "<wps:txbx><w:txbxContent><w:p><w:r><w:t>Rule 12700.</w:t></w:r></w:p></w:txbxContent></wps:txbx>" +
      '<sizeRelH xmlns="http://schemas.microsoft.com/office/word/2010/wordprocessingDrawing"><pctWidth>75000</pctWidth></sizeRelH>' +
      '</d:anchor></w:drawing></mc:Choice><mc:Fallback><w:pict><v:textbox xmlns:v="urn:schemas-microsoft-com:vml">' +
      '<div xmlns:d="urn:example:format">Rule <d:align>12700.</d:align></div></v:textbox></w:pict></mc:Fallback></mc:AlternateContent>' +
      "<w:drawing><d:anchor><d:positionH><d:posOffset>25400</d:posOffset></d:positionH></d:anchor></w:drawing>" +
      "<w:t> After.</w:t></w:r></w:p>",
    "Before Rule 12700.\nRule 12700. After.\n",
  ],
])("extracts visible DOCX text around %s", async (_, body, expected) => {
  const path = await document("guide.docx", docxBody(body));
  expect(await documents(path)).toEqual([expected]);
});

test.each([
  ["load", false, ["load"]],
  ["page 1", false, ["load", "page 1"]],
  ["text 1", true, ["load", "page 1", "text 1"]],
  ["text 2", false, ["load", "page 1", "text 1", "page 2", "text 2"]],
  ["destroy", false, ["load", "page 1", "text 1", "page 2", "text 2"]],
  ["none", true, ["load", "page 1", "text 1", "page 2", "text 2"]],
  ["none", false, ["load", "page 1", "text 1", "page 2", "text 2"]],
] as const)(
  "PDF extraction with cancellation at %s and destroy failure %p",
  async (cancelAt, failDestroy, expected) => {
    const root = await temporaryDirectory();
    const source = join(root, "input.pdf");
    await writeFile(source, "%PDF-test");
    const pdfjs = await import("pdfjs-dist/legacy/build/pdf.mjs");
    const controller = new AbortController();
    const reason = new Error("Caller canceled");
    const failed = new Error("Cleanup failed");
    const calls: string[] = [];
    const record = (action: string) => {
      calls.push(action);
      if (action === cancelAt) controller.abort(reason);
    };
    const document = {
      numPages: 2,
      async getPage(number: number) {
        record("page " + number);
        return {
          async getTextContent() {
            record("text " + number);
            return {
              items:
                cancelAt === "text 2" || cancelAt === "destroy"
                  ? []
                  : [{ str: "Page " + number }],
            };
          },
        };
      },
    };
    using parser = spyOn(pdfjs, "getDocument");
    parser.mockImplementation(
      () =>
        ({
          promise: Promise.resolve().then(() => {
            record("load");
            return document;
          }),
          async destroy() {
            record("destroy");
            if (failDestroy) throw failed;
          },
        }) as never,
    );
    const pending = prepareKnowledgeBase([source], controller.signal, root);
    if (cancelAt !== "none") await expect(pending).rejects.toBe(reason);
    else if (failDestroy) {
      await expect(pending).rejects.toBeInstanceOf(ConfigurationError);
      await expect(pending).rejects.toMatchObject({
        message: `Cannot extract text from knowledge base PDF: ${source}`,
        cause: { cause: failed },
      });
    } else {
      const prepared = await pending;
      expect(await extractedDocuments(prepared.path)).toEqual([
        "Page 1\nPage 2",
      ]);
      await prepared.cleanup();
    }
    expect(calls).toEqual([...expected, "destroy"]);
    expect(await readdir(root)).toEqual(["input.pdf"]);
  },
);

test("preserves the local origin and cause when snapshot staging fails", async () => {
  const root = await temporaryDirectory();
  const parent = join(root, "not-a-directory");
  await writeFile(parent, "synthetic occupied path");
  const prepared = prepareKnowledgeBase(
    {
      sources: [],
      protectedRoots: [],
      documents: { "0.txt": "Synthetic knowledge" },
    },
    undefined,
    parent,
  );
  await expect(prepared).rejects.toBeInstanceOf(ConfigurationError);
  await expect(prepared).rejects.toMatchObject({ cause: expect.any(Error) });
  expect(await readFile(parent, "utf8")).toBe("synthetic occupied path");
});

test("omits actual Office locks and AppleDouble headers while retaining similarly named documents", async () => {
  const root = await temporaryDirectory();
  await source(
    root,
    "policy.docx",
    docxBody("<w:p><w:r><w:t>Policy</w:t></w:r></w:p>"),
  );
  await source(root, "~$policy.docx", new Uint8Array(162).fill(1));
  await source(root, ".~lock.policy.docx#", "writer");
  await source(root, ".~lock.#", "guide");
  await source(root, "._ordinary.md", "notes");
  for (const path of ["._policy.md", "._policy.pdf"])
    await source(root, path, Buffer.from("0005160700020000", "hex"));
  expect(await documents(root)).toEqual(["Policy\n", "guide", "notes"]);
});

test.each(["relative", "linked parent"])(
  "stages knowledge in the worker-readable temporary directory: %s",
  async (spelling) => {
    const root = await temporaryDirectory();
    const source = join(root, "policy.md");
    await writeFile(source, "Synthetic policy.");
    const staging = join(root, "staging");
    await mkdir(staging);
    let temporary = relative(process.cwd(), staging);
    if (spelling === "linked parent") {
      const child = join(staging, "child");
      const link = join(root, "alias");
      await mkdir(child);
      await symlink(
        child,
        link,
        process.platform === "win32" ? "junction" : "dir",
      );
      temporary = link + sep + "..";
    }
    const expected = await filesystem.realpath(temporary);
    using _temporary = spyOn(os, "tmpdir").mockReturnValue(temporary);
    const prepared = await prepareKnowledgeBase([source]);
    expect(dirname(prepared.path)).toBe(expected);
    expect(await extractedDocuments(prepared.path)).toEqual([
      "Synthetic policy.",
    ]);
  },
);

test("rejects empty, missing, and binary-only selections", async () => {
  const root = await temporaryDirectory();
  await expect(prepareKnowledgeBase([""])).rejects.toThrow("cannot be empty");
  const noDocuments = () =>
    expect(prepareKnowledgeBase([root])).rejects.toThrow(
      "contains no supported documents",
    );
  await noDocuments();
  const path = join(root, "scope.doc");
  await expect(prepareKnowledgeBase([path])).rejects.toMatchObject({
    cause: { code: "ENOENT" },
  });
  await writeFile(path, new Uint8Array([0, 1]));
  await expect(prepareKnowledgeBase([path])).rejects.toThrow(
    "contains binary data",
  );
  await noDocuments();
});

test.each([
  ["invalid.md", new Uint8Array([0xc3, 0x28]), "not valid UTF-8"],
  ["invalid.pdf", "not PDF", "Cannot extract text from knowledge base PDF"],
  [
    "incomplete.docx",
    zipSync({ "README.md": strToU8("not DOCX") }),
    "Cannot extract text from knowledge base DOCX",
  ],
  [
    "invalid.docx",
    zipSync({ "word/document.xml": strToU8("not XML") }),
    "Cannot extract text from knowledge base DOCX",
  ],
] as const)(
  "diagnoses malformed knowledge in %s",
  async (name, bytes, message) => {
    const path = await document(name, bytes);
    const pending = prepareKnowledgeBase([path]);
    await expect(pending).rejects.toBeInstanceOf(ConfigurationError);
    await expect(pending).rejects.toThrow(message);
  },
);

testPosix(
  "a directory link before a parent traversal cannot select outside documents",
  async () => {
    const repository = await temporaryDirectory();
    const outside = await temporaryDirectory();
    await mkdir(join(outside, "child"));
    await symlink(join(outside, "child"), join(repository, "context"));
    await writeFile(join(outside, "guide.md"), "External data");
    const requested = `${repository}/context/../guide.md`;
    await expect(prepareKnowledgeBase([requested])).rejects.toMatchObject({
      cause: { code: "ENOENT" },
    });
    await writeFile(join(repository, "guide.md"), "Repository guide");
    const prepared = await prepareKnowledgeBase([requested]);
    temporaryDirectories.track(prepared.path);
    expect(await extractedDocuments(prepared.path)).toEqual([
      "Repository guide",
    ]);
  },
);

test("preserves Unicode names in directories and explicit external files", async () => {
  const root = await temporaryDirectory();
  const name = "\uFEFF文\uFFFD.md";
  await source(root, join("\uFEFFnested", name), "guide");
  const external = await document("guide-\uFFFD.md", "external");
  const snapshot = await readKnowledgeBaseSnapshot([root, external]);
  expect(snapshot.documents).toEqual({
    [`0-${name}.txt`]: "guide",
    "1-guide-\uFFFD.md.txt": "external",
  });
  // Bun's path.join converts a lone surrogate to the replacement character.
  const malformed = `${dirname(external)}${sep}guide-\uD800.md`;
  await expect(documents(malformed)).rejects.toThrow("UTF-8");
});

function malformedPath(prefix: string): Buffer {
  return Buffer.concat([Buffer.from(prefix), Buffer.from([0xff])]);
}

test.skipIf(process.platform !== "linux").each(["directory", "file"])(
  "rejects a malformed %s name before opening a sibling link",
  async (kind) => {
    const root = await temporaryDirectory();
    const outside = await temporaryDirectory();
    const file = await source(outside, "private.md", "external sentinel");
    await source(root, "nested/guide.md", "guide");
    const prefix = join(root, "nested/context-");
    await symlink(kind === "directory" ? outside : file, prefix + "\uFFFD");
    const raw = malformedPath(prefix);
    if (kind === "directory") await mkdir(raw);
    else await writeFile(raw, "context");
    try {
      await expect(readKnowledgeBaseSnapshot([root])).rejects.toThrow(
        `Invalid UTF-8 entry under ${join(root, "nested")}`,
      );
    } finally {
      await filesystem.rm(raw, { recursive: true });
    }
  },
);

test.skipIf(process.platform !== "linux")(
  "rejects a malformed canonical path through a selected parent alias",
  async () => {
    const root = await temporaryDirectory();
    const prefix = join(root, "docs-");
    const raw = malformedPath(prefix);
    const alias = join(root, "selected");
    await source(prefix + "\uFFFD", "guide.md", "wrong sibling");
    await mkdir(raw);
    try {
      await writeFile(Buffer.concat([raw, Buffer.from("/guide.md")]), "guide");
      await symlink(raw, alias);
      await expect(documents(join(alias, "guide.md"))).rejects.toThrow("UTF-8");
    } finally {
      await filesystem.rm(raw, { recursive: true });
    }
  },
);

test.skipIf(process.platform !== "linux")(
  "an external alias cannot hide a checkout link behind a malformed target",
  async () => {
    const repository = await temporaryDirectory();
    await mkdir(join(repository, ".git"));
    const outside = await temporaryDirectory();
    await source(outside, "docs/private.md", "external sentinel");
    const prefix = join(repository, "link-");
    await mkdir(prefix + "\uFFFD");
    const raw = malformedPath(prefix);
    const alias = join(outside, "alias");
    await symlink(outside, raw);
    try {
      await symlink(raw, alias);
      for (const path of ["docs", "docs/private.md"]) {
        const selected = join(alias, path);
        expect(await filesystem.realpath(selected)).toBe(join(outside, path));
        await expect(
          readKnowledgeBaseSnapshot([selected], undefined, repository),
        ).rejects.toThrow("UTF-8");
      }
    } finally {
      await filesystem.unlink(raw);
    }
  },
);

testPosix("does not follow symbolic links", async () => {
  const root = await temporaryDirectory();
  const source = join(root, "scope.md");
  const linked = join(root, "linked.md");
  await writeFile(source, "External APIs");
  await symlink(source, linked);

  const knowledgeBase = await prepareKnowledgeBase([root]);
  temporaryDirectories.track(knowledgeBase.path);
  expect(await extractedDocuments(knowledgeBase.path)).toEqual([
    "External APIs",
  ]);
  await expect(prepareKnowledgeBase([linked])).rejects.toThrow(
    "cannot be symbolic links",
  );
});

test("checks each directory link on the way to an external document", async () => {
  const repository = await temporaryDirectory();
  const external = await temporaryDirectory();
  await mkdir(join(repository, ".git"));
  await writeFile(join(external, "guide.md"), "External policy.");
  const escape = join(repository, "outside");
  const viaRepository = join(external, "via-repository");
  const operatorAlias = join(external, "current");
  await symlink(external, escape, "junction");
  await symlink(escape, viaRepository, "junction");
  await symlink(external, operatorAlias, "junction");
  const read = (directory: string, checkout: string) =>
    readKnowledgeBaseSnapshot(
      [join(directory, "guide.md")],
      undefined,
      checkout,
    );
  await expect(read(viaRepository, repository)).rejects.toThrow(
    "repository directory links",
  );
  for (const checkout of [repository, external]) {
    expect(
      Object.values((await read(operatorAlias, checkout)).documents),
    ).toEqual(["External policy."]);
  }
});

testPosix("rejects unreadable source documents", async () => {
  const root = await temporaryDirectory();
  const source = join(root, "scope.md");
  await writeFile(source, "External APIs");
  await chmod(source, 0o000);

  try {
    await expect(prepareKnowledgeBase([source])).rejects.toThrow(
      /not readable|EACCES: permission denied, realpath/,
    );
  } finally {
    await chmod(source, 0o600);
  }
});
