import { git } from "./git-fixture.js";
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

function docxXml(body: string) {
  return `<?xml version="1.0"?>\n<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>${body}</w:body></w:document>\n`;
}

function docxBody(
  body: string,
  utf16Order?: "LE" | "BE",
  bom = true,
): Uint8Array {
  const xml = docxXml(body);
  const bytes = utf16Order
    ? Buffer.from((bom ? "\uFEFF" : "") + xml, "utf16le")
    : Buffer.from(xml);
  if (utf16Order === "BE") bytes.swap16();
  return zipSync({ "word/document.xml": bytes });
}

function pdfContent(stream: string, form: string, extraFont = ""): Uint8Array {
  const font = `/Font << /F1 4 0 R ${extraFont} >>`;
  const objects = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << ${font} /XObject << /Word 6 0 R >> >> /Contents 5 0 R >>`,
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    `<< /Length ${Buffer.byteLength(stream)} >>\nstream\n${stream}\nendstream`,
    `<< /Type /XObject /Subtype /Form /BBox [0 0 300 100] /Resources << ${font} >> /Length ${Buffer.byteLength(form)} >>\nstream\n${form}\nendstream`,
  ];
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
      git(root, "init", "--quiet", "--template=");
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

test("snapshot names must identify distinct files on the staging volume", async () => {
  const root = await temporaryDirectory();
  await source(root, "guide.txt", "probe");
  const aliases = await Bun.file(join(root, "Guide.txt")).exists();
  const snapshot = {
    sources: [],
    documents: { "guide.txt": "first", "Guide.txt": "second" },
  };
  const prepared = prepareKnowledgeBase(snapshot, undefined, root);
  if (aliases) {
    await expect(prepared).rejects.toMatchObject({ cause: { code: "EEXIST" } });
    expect(await readdir(root)).toEqual(["guide.txt"]);
  } else {
    const staged = await prepared;
    expect((await extractedDocuments(staged.path)).sort()).toEqual([
      "first",
      "second",
    ]);
    await staged.cleanup();
  }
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
      "BT /F1 12 Tf 72 720 Td (Policy ) Tj /F1 14 Tf (guide) Tj /F1 12 Tf 0 -14 Td (Require) Tj ET q 1 0 0 1 117.348 706 cm /Word Do Q",
      "BT /F1 12 Tf (authentication) Tj ET",
    ),
  );

  expect(await documents(path)).toEqual([
    "Policy guide\nRequire authentication",
  ]);
});

test.each([
  ["90ms-RKSJ-H", "Japan1", "8ac7979d8ed2", "管理者"],
  ["UniJIS-UTF16-H", "Japan1", "7ba174068005", "管理者"],
  ["GBK-EUC-H", "GB1", "b9dcc0edd4b1", "管理员"],
  ["ETen-B5-H", "CNS1", "badeb27aadfb", "管理員"],
  ["KSCms-UHC-H", "Korea1", "b0fcb8aec0da", "관리자"],
])(
  "reads PDF text in the predefined %s encoding",
  async (encoding, ordering, code, expected) => {
    const font = `/F2 << /Type /Font /Subtype /Type0 /BaseFont /Sample /Encoding /${encoding}
      /DescendantFonts [<< /Type /Font /Subtype /CIDFontType0 /BaseFont /Sample
        /CIDSystemInfo << /Registry (Adobe) /Ordering (${ordering}) /Supplement 2 >>
        /FontDescriptor << /Type /FontDescriptor /FontName /Sample /Flags 4 >> >>] >>`;
    const stream = `BT /F1 12 Tf 72 720 Td (Refund approval:) Tj /F2 12 Tf 0 -20 Td <${code}> Tj ET`;
    const path = await document("guide.pdf", pdfContent(stream, "", font));
    expect(await documents(path)).toEqual([`Refund approval:\n${expected}`]);
  },
);

test.each(["LE", "BE"] as const)(
  "reads UTF-16%s DOCX document XML with and without a byte order mark",
  async (order) => {
    const body = "<w:p><w:r><w:t>Résumé &amp; 東京 📘</w:t></w:r></w:p>";
    for (const bom of [true, false]) {
      const path = await document("guide.docx", docxBody(body, order, bom));
      expect(await documents(path)).toEqual(["Résumé & 東京 📘\n"]);
    }
  },
);

test.each([
  [
    "indented Word XML with a split word and a preserved space",
    `
      <w:p>
        <w:r><w:t>auth</w:t></w:r>
        <w:r>
          <w:rPr><w:b/></w:rPr>
          <w:t>orization</w:t>
        </w:r>
        <w:r><w:t xml:space="preserve"> </w:t><w:t>policy</w:t></w:r>
      </w:p>
    `,
    "authorization policy\n",
  ],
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
    "a tracked deletion of a paragraph mark",
    "<w:p><w:pPr><w:rPr><w:del/></w:rPr></w:pPr><w:r><w:t>auth</w:t></w:r></w:p>" +
      "<w:p><w:r><w:t>orization</w:t></w:r></w:p>" +
      "<w:p><w:del><w:r><w:delText>old</w:delText></w:r></w:del><w:r><w:t>policy</w:t></w:r></w:p>",
    "authorization\npolicy\n",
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
      '<w:sdt><w:sdtPr><w:showingPlcHdr w:val=" 0 "/></w:sdtPr><w:sdtContent>' +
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
    "stray text-box field markers and a repeated outer separator",
    '<w:p><w:r><w:fldChar w:fldCharType="begin"/><w:t>Hidden</w:t>' +
      '<w:txbxContent><w:fldChar w:fldCharType="separate"/><w:fldChar w:fldCharType="end"/></w:txbxContent>' +
      '<w:t>Also hidden</w:t><w:fldChar w:fldCharType="separate"/><w:t>Keep </w:t>' +
      '<w:fldChar w:fldCharType="separate"/><w:t>both</w:t><w:fldChar w:fldCharType="end"/></w:r></w:p>',
    "Keep both\n",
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
    "direct hidden run properties and a disabled toggle",
    "<w:p><w:pPr><w:rPr><w:vanish/></w:rPr></w:pPr>" +
      "<w:r><w:t>Require MFA.</w:t></w:r>" +
      "<w:r><w:rPr><w:vanish/></w:rPr>\n<w:tab/><w:t>Draft exception.</w:t></w:r>" +
      '<w:r><w:rPr><w:vanish w:val="&#x20;false&#x20;"/></w:rPr><w:t xml:space="preserve"> Audit weekly.</w:t></w:r></w:p>',
    "Require MFA. Audit weekly.\n",
  ],
  [
    "field markers in hidden runs",
    '<w:p xmlns:x="urn:extension"><w:r><w:rPr><w:vanish/></w:rPr><w:fldChar fldCharType="begin"><w:fldData>QUJD</w:fldData></w:fldChar></w:r>' +
      "<w:r><w:instrText>AUTHOR</w:instrText></w:r>" +
      '<w:r><w:rPr><w:vanish/></w:rPr><mc:AlternateContent xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006">' +
      '<mc:Choice Requires="x"/><mc:Fallback><w:fldChar x:fldCharType="begin" w:fldCharType="separate"/></mc:Fallback></mc:AlternateContent></w:r>' +
      "<w:r><w:t>Policy owner</w:t></w:r>" +
      '<w:r><w:rPr><w:vanish/></w:rPr><w:fldChar w:fldCharType="end"/></w:r>' +
      "<w:r><w:t>.</w:t></w:r></w:p>",
    "Policy owner.\n",
  ],
  [
    "hidden run properties in Word and extension namespaces",
    '<w:p xmlns:s="http://purl.oclc.org/ooxml/wordprocessingml/main" xmlns:x="urn:vendor:extension">' +
      "<w:r><w:rPr><x:vanish/></w:rPr><w:t>Enforce MFA.</w:t></w:r>" +
      '<s:r><s:rPr><s:vanish x:val="0" s:val="1"/></s:rPr><s:t>Hidden.</s:t></s:r>' +
      "<w:r><x:rPr><w:vanish/></x:rPr><w:t> Audit weekly.</w:t></w:r></w:p>",
    "Enforce MFA. Audit weekly.\n",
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

const wordNamespace =
  'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"';
const documentLinks = "word/_rels/document.xml.rels";
const noteLink =
  '<Relationship Id="foot" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footnotes" Target="footnotes.xml"/>';
const endLink =
  '<Relationship Id="end" Type="http://purl.oclc.org/ooxml/officeDocument/relationships/endnotes" Target="endnotes.xml"/>';
function links(children: string) {
  return strToU8(
    `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${children}</Relationships>`,
  );
}
function noteParts(body: string, footnotes: string, endnotes?: string) {
  const parts: Record<string, Uint8Array> = {
    [documentLinks]: links(noteLink + (endnotes === undefined ? "" : endLink)),
    "word/document.xml": strToU8(docxXml(body)),
    "word/footnotes.xml": strToU8(
      `<w:footnotes ${wordNamespace}>${footnotes}</w:footnotes>`,
    ),
  };
  if (endnotes !== undefined)
    parts["word/endnotes.xml"] = strToU8(
      `<w:endnotes ${wordNamespace}>${endnotes}</w:endnotes>`,
    );
  return parts;
}

test("extracts visible DOCX notes once, skipping separators and orphan notes", async () => {
  const body =
    '<w:p><w:r><w:t>Body text.</w:t><w:footnoteReference w:id="1"/><w:footnoteReference w:id="1"/><w:endnoteReference w:id="2"/>' +
    '<w:footnoteReference w:id="-1"/><w:footnoteReference w:id="0"/><w:footnoteReference w:id="5"/></w:r></w:p>' +
    '<w:del><w:r><w:footnoteReference w:id="3"/></w:r></w:del>' +
    '<w:p><w:r><w:rPr><w:vanish/></w:rPr><w:endnoteReference w:id="4"/></w:r></w:p>';
  const footnotes =
    '<w:footnote w:type="separator" w:id="-1"><w:p>Separator.</w:p></w:footnote>' +
    '<w:footnote w:type="continuationSeparator" w:id="0"><w:p>Continuation.</w:p></w:footnote>' +
    '<w:footnote w:type="continuationNotice" w:id="5"><w:p>Notice.</w:p></w:footnote>' +
    '<w:footnote w:type="normal" w:id="1"><w:p><w:r><w:t>Footnote one.</w:t></w:r></w:p></w:footnote>' +
    '<w:footnote w:id="3"><w:p>Deleted note.</w:p></w:footnote>' +
    '<w:footnote w:id="6"><w:p>Orphan note.</w:p></w:footnote>';
  const endnotes =
    '<w:endnote w:id="2"><w:p>Endnote two.</w:p></w:endnote>' +
    '<w:endnote w:id="4"><w:p>Hidden note.</w:p></w:endnote>';
  const parts = noteParts(body, footnotes, endnotes);
  const path = await document("notes.docx", zipSync(parts));
  expect(await documents(path)).toEqual([
    "Body text.\n\nFootnote one.\n\nEndnote two.",
  ]);
});

const bodyWithNotes =
  '<w:p><w:r><w:t>Body</w:t><w:footnoteReference w:id="1"/><w:endnoteReference w:id="2"/></w:r></w:p>';
const endnote = '<w:endnote w:id="2"><w:p>End</w:p></w:endnote>';

test("follows only the DOCX note parts linked to the document", async () => {
  const stale = '<w:footnote w:id="1"><w:p>Stale</w:p></w:footnote>';
  const parts = noteParts(bodyWithNotes, stale, endnote);
  parts["notes/live.xml"] = strToU8(
    `<w:footnotes ${wordNamespace}><w:footnote w:id="1"><w:p>Current</w:p></w:footnote></w:footnotes>`,
  );
  parts["word/urn:guide.xml"] = parts["notes/live.xml"]!;
  const path = join(await temporaryDirectory(), "linked.docx");
  const live = "Body\n\nCurrent\n\nEnd";
  const onlyEnd = "Body\n\nEnd";
  for (const [child, expected] of [
    [noteLink.replace("footnotes.xml", "../notes/live.xml"), live],
    [noteLink.replace("footnotes.xml", "/NOTES/Live.XML"), live],
    [noteLink.replace("footnotes.xml", "./urn:guide.xml"), live],
    [noteLink.replace("footnotes.xml", "urn:guide.xml"), onlyEnd],
    ["", onlyEnd],
    [noteLink.replace("footnotes.xml", "missing.xml"), onlyEnd],
    [noteLink.replace("footnotes.xml", "../../notes/live.xml"), onlyEnd],
    [noteLink.replace("/>", ' TargetMode="External"/>'), onlyEnd],
    [noteLink + noteLink.replace('Id="foot"', 'Id="other"'), onlyEnd],
    [noteLink + "<broken>", "Body\n"],
  ] as const) {
    parts[documentLinks] = links(child + endLink);
    await writeFile(path, zipSync(parts));
    expect(await documents(path)).toEqual([expected]);
  }
  delete parts[documentLinks];
  await writeFile(path, zipSync(parts));
  expect(await documents(path)).toEqual(["Body\n"]);
});

test("reads notes relative to the selected DOCX body", async () => {
  const parts = noteParts(
    bodyWithNotes,
    '<w:footnote w:id="1"><w:p>Stale</w:p></w:footnote>',
  );
  parts["_rels/.rels"] = links(docxRelationship("custom/d2.xml"));
  parts["custom/d2.xml"] = parts["word/document.xml"]!;
  parts["custom/_rels/d2.xml.rels"] = links(noteLink);
  parts["custom/footnotes.xml"] = strToU8(
    `<w:footnotes ${wordNamespace}><w:footnote w:id="1"><w:p>Live</w:p></w:footnote></w:footnotes>`,
  );
  const path = await document("notes.docx", zipSync(parts));
  expect(await documents(path)).toEqual(["Body\n\nLive"]);
});

test("a damaged or duplicate note part leaves other DOCX text intact", async () => {
  const invalid = noteParts(bodyWithNotes, "<broken>", endnote);
  const path = await document("notes.docx", zipSync(invalid));
  expect(await documents(path)).toEqual(["Body\n\nEnd"]);
  const foot = '<w:footnote w:id="1"><w:p>Foot</w:p></w:footnote>';
  const parts = noteParts(bodyWithNotes, foot, endnote);
  const archive = Buffer.from(zipSync(parts));
  const name = "word/footnotes.xml";
  const central = archive.lastIndexOf(name) - 46;
  for (const [offset, value] of [
    [16, 0],
    [24, 25 * 1024 * 1024 + 1],
  ] as const) {
    const modified = Buffer.from(archive);
    modified.writeUInt32LE(value, central + offset);
    await writeFile(path, modified);
    expect(await documents(path)).toEqual(["Body\n\nEnd"]);
  }
  const alias = "word/footnote2.xml";
  parts[alias] = strToU8("other");
  const duplicate = Buffer.from(zipSync(parts));
  for (const offset of [duplicate.indexOf(alias), duplicate.lastIndexOf(alias)])
    duplicate.write(name, offset);
  await writeFile(path, duplicate);
  expect(await documents(path)).toEqual(["Body\n\nEnd"]);
});

test("duplicate DOCX note IDs exclude both the text and its endnote references", async () => {
  const body =
    '<w:p>Body<w:r><w:footnoteReference w:id="0"/><w:footnoteReference w:id="1"/></w:r></w:p>';
  const text =
    '<w:footnote w:id="00"><w:p>Stale<w:r><w:endnoteReference w:id="2"/></w:r></w:p></w:footnote>';
  const separator = '<w:footnote w:id="-0" w:type="continuationSeparator"/>';
  const sibling = '<w:footnote w:id="1"><w:p>Keep</w:p></w:footnote>';
  for (const pair of [text + text, separator + text, text + separator]) {
    const parts = noteParts(body, pair + sibling, endnote);
    const path = await document("notes.docx", zipSync(parts));
    expect(await documents(path)).toEqual(["Body\n\nKeep"]);
  }
});

test("only a successfully parsed DOCX footnote can reference an endnote", async () => {
  const body =
    '<w:p><w:r><w:t>Body.</w:t><w:footnoteReference w:id="1"/><w:footnoteReference w:id="9"/></w:r></w:p>' +
    '<w:p><w:r><w:fldChar w:fldCharType="begin"/><w:instrText> NOTE </w:instrText><w:footnoteReference w:id="7"/>' +
    '<w:fldChar w:fldCharType="separate"/><w:t>Result</w:t><w:fldChar w:fldCharType="end"/></w:r></w:p>' +
    '<w:tbl><w:tr><w:trPr><w:del/></w:trPr><w:tc><w:p><w:r><w:t>Withdrawn</w:t><w:footnoteReference w:id="8"/></w:r></w:p></w:tc></w:tr></w:tbl>';
  const footnotes =
    "<w:r><w:t>Loose.</w:t></w:r>" +
    '<w:footnote w:type="normal" w:id="9"><w:p>Second foot.</w:p></w:footnote>' +
    '<w:footnote w:id="1"><w:p><w:r><w:t>Foot.</w:t><w:endnoteReference w:id="2"/></w:r></w:p></w:footnote>' +
    '<w:footnote w:id="7"><w:p>Field note.</w:p></w:footnote>' +
    '<w:footnote w:id="8"><w:p>Deleted row note.</w:p></w:footnote>';
  const endnotes =
    '<w:endnote w:id="2"><w:p>End via footnote.</w:p></w:endnote>';
  const parts = noteParts(body, footnotes, endnotes);
  const path = await document("extra.docx", zipSync(parts));
  expect(await documents(path)).toEqual([
    "Body.\nResult\n\nFoot.\n\nSecond foot.\n\nEnd via footnote.",
  ]);
  const broken = noteParts(body, footnotes + "<broken>", endnotes);
  await writeFile(path, zipSync(broken));
  expect(await documents(path)).toEqual(["Body.\nResult\n"]);
});

test("discards DOCX note references with an outer field instruction", async () => {
  const body =
    '<w:p><w:r><w:fldChar w:fldCharType="begin"/><w:fldChar w:fldCharType="begin"/>' +
    '<w:fldChar w:fldCharType="separate"/><w:footnoteReference w:id="1"/><w:fldChar w:fldCharType="end"/>' +
    '<w:fldChar w:fldCharType="separate"/><w:t>Body</w:t><w:footnoteReference w:id="2"/><w:fldChar w:fldCharType="end"/></w:r></w:p>';
  const footnotes =
    '<w:footnote w:id="1"><w:p>Instruction</w:p></w:footnote>' +
    '<w:footnote w:id="2"><w:p>Result</w:p></w:footnote>';
  const parts = noteParts(body, footnotes);
  const path = await document("fields.docx", zipSync(parts));
  expect(await documents(path)).toEqual(["Body\n\nResult"]);

  // An unclosed outer field retains ordinary runs and nested field results.
  const unclosed = body.replace(
    '<w:fldChar w:fldCharType="end"/></w:r>',
    "</w:r>",
  );
  await writeFile(path, zipSync(noteParts(unclosed, footnotes)));
  expect(await documents(path)).toEqual(["Body\n\nInstruction\n\nResult"]);
});

test("only matching DOCX notes can contribute text and references", async () => {
  const body =
    '<w:p><w:r><w:t>Body</w:t><w:footnoteReference w:id="001"/><w:endnoteReference w:id="2"/></w:r></w:p>';
  const footnotes =
    '<w:endnoteReference w:id="3"/><w:endnote w:id="2"><w:p>Wrong part</w:p></w:endnote>' +
    '<w:footnote w:id="1"><w:p>Foot</w:p></w:footnote>';
  const endnotes =
    '<w:endnote w:id="2"><w:p>End</w:p></w:endnote>' +
    '<w:endnote w:id="3"><w:p>Loose</w:p></w:endnote>';
  const parts = noteParts(body, footnotes, endnotes);
  const path = await document("notes.docx", zipSync(parts));
  expect(await documents(path)).toEqual(["Body\n\nFoot\n\nEnd"]);
});

test("rejects inconsistent DOCX sizes and truncated central directories", async () => {
  const xml = "<document>visible</document>";
  const path = join(await temporaryDirectory(), "size.docx");
  for (const level of [0, 8] as const) {
    const archive = Buffer.from(
      zipSync({ "word/document.xml": strToU8(xml + " ") }, { level }),
    );
    await writeFile(path, archive);
    expect(await documents(path)).toEqual(["visible"]);
    const end = archive.length - 22;
    const central = archive.readUInt32LE(end + 16);
    // The prefix alone is valid XML, so a parser would accept truncated output.
    for (const size of [xml.length, xml.length + 2]) {
      const modified = Buffer.from(archive);
      modified.writeUInt32LE(size, central + 24);
      modified.writeUInt32LE(size, 22);
      await writeFile(path, modified);
      await expect(documents(path)).rejects.toThrow("Cannot extract text");
    }
    archive.writeUInt16LE(2, end + 8);
    archive.writeUInt16LE(2, end + 10);
    await writeFile(path, archive);
    await expect(documents(path)).rejects.toThrow("Cannot extract text");
  }
});

test("rejects a deflated DOCX part just over 25 MiB", async () => {
  const part = Buffer.alloc(25 * 1024 * 1024 + 1, " ");
  part.write("<document>visible</document>");
  const archive = zipSync({ "word/document.xml": part }, { level: 1 });
  const path = await document("oversized.docx", archive);
  await expect(documents(path)).rejects.toThrow("Cannot extract text");
});

test("reads only the DOCX document part and rejects ambiguous or corrupt text", async () => {
  const archive = Buffer.from(
    zipSync(
      {
        "word/document.xml": strToU8("<document>first</document>"),
        "word/documen2.xml": strToU8("<document>other</document>"),
      },
      { level: 0 },
    ),
  );
  const path = await document("parts.docx", archive);
  expect(await documents(path)).toEqual(["first"]);
  const duplicate = Buffer.from(archive);
  for (const offset of [
    duplicate.indexOf("word/documen2.xml"),
    duplicate.lastIndexOf("word/documen2.xml"),
  ])
    duplicate.write("word/document.xml", offset);
  await writeFile(path, duplicate);
  await expect(documents(path)).rejects.toThrow("Cannot extract text");
  archive.write("other", archive.indexOf("first"));
  await writeFile(path, archive);
  await expect(documents(path)).rejects.toThrow("Cannot extract text");
});

function docxRelationship(target: string, mode = "Internal") {
  return `<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="${target}" TargetMode="${mode}"/>`;
}
const strictMain =
  '<Relationship Id="rId2" Type="http://purl.oclc.org/ooxml/officeDocument/relationships/officeDocument" Target="/word/document2.xml"/>';
const renamedMain = docxRelationship("word/document2.xml");

const defaultPart: Record<string, Uint8Array> = {
  "word/document.xml": strToU8("<document>default</document>"),
};
const guide = docxXml(
  "<w:p><w:r><w:t>guide</w:t></w:r><w:r><w:rPr><w:vanish/></w:rPr><w:t>hidden</w:t></w:r></w:p>",
);

function relatedDocx(children: string, extra = defaultPart) {
  const xml = `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${children}</Relationships>`;
  return zipSync({
    "word/document2.xml": strToU8(guide),
    "urn:guide.xml": strToU8("<document>colon</document>"),
    "_rels/.rels": Buffer.from(xml, "utf16le"),
    ...extra,
  });
}

test("selects a renamed DOCX part over the default only when declared", async () => {
  const other =
    '<Relationship Id="rId3" Type="urn:other" TargetMode="External" Target="https://example.org/"/>';
  for (const [child, expected] of [
    [docxRelationship("./docs/../word/document&#50;.xml"), "guide\n"],
    [docxRelationship("/WORD/Document2.XML"), "guide\n"],
    [strictMain, "guide\n"],
    [docxRelationship("/urn:guide.xml"), "colon"],
    ["", "default"],
  ] as const) {
    const path = await document("guide.docx", relatedDocx(other + child));
    expect(await documents(path)).toEqual([expected]);
  }
});

test("skips withdrawn rows in the selected DOCX document", async () => {
  const xml = docxXml(
    '<w:tbl><w:tr><w:trPr><w:del w:id="1"/></w:trPr><w:tc><w:p><w:r><w:t>Revoked</w:t></w:r></w:p></w:tc></w:tr>' +
      "<w:tr><w:tc><w:p><w:r><w:t>Current</w:t></w:r></w:p></w:tc></w:tr></w:tbl>",
  );
  const path = await document(
    "guide.docx",
    relatedDocx(renamedMain, { "word/document2.xml": strToU8(xml) }),
  );
  expect(await documents(path)).toEqual(["Current\n"]);
});

test.each([
  ["multiple documents", renamedMain + strictMain],
  ["malformed XML", renamedMain + "<"],
  ["nested declaration", `<other>${renamedMain}</other>`],
  [
    "wrong namespace",
    `<other:Relationship xmlns:other="urn:other" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document2.xml"/>`,
  ],
  ["external mode", docxRelationship("word/document2.xml", "External")],
  ["URI scheme", docxRelationship("urn:guide.xml")],
  ["URL", docxRelationship("https://example.org/word/document2.xml")],
  ["authority", docxRelationship("//example.org/word/document2.xml")],
  ["root escape", docxRelationship("../word/document2.xml")],
  ["encoded traversal", docxRelationship("%2e%2e/word/document2.xml")],
  ["backslash", docxRelationship("word\\document2.xml")],
  ["fragment", docxRelationship("word/document2.xml#other")],
  ["missing part", docxRelationship("word/missing.xml")],
  ["empty target", docxRelationship("")],
])(
  "rejects DOCX relationships with %s even with a default part",
  async (_, child) => {
    const path = await document("guide.docx", relatedDocx(child));
    await expect(documents(path)).rejects.toThrow("Cannot extract text");
  },
);

test.each([
  "<metadata>unrelated<document>guide</document></metadata>",
  '<x:document xmlns:x="urn:other">unrelated</x:document>',
])("rejects a selected DOCX part with a non-document root: %s", async (xml) => {
  const path = await document(
    "guide.docx",
    relatedDocx(renamedMain, {
      ...defaultPart,
      "word/document2.xml": strToU8(xml),
    }),
  );
  await expect(documents(path)).rejects.toThrow("Cannot extract text");
});

test.each(["_rels/.rels", "word/document2.xml"])(
  "checks the DOCX part %s for corruption and duplicates",
  async (name) => {
    const alias = "x" + name.slice(1);
    const archive = Buffer.from(
      relatedDocx(renamedMain, { [alias]: strToU8("other") }),
    );
    const path = await document("guide.docx", archive);
    expect(await documents(path)).toEqual(["guide\n"]);

    // Change the checksum or declared size in the central directory.
    const central = archive.lastIndexOf(name) - 46;
    for (const [offset, value] of [
      [16, 0],
      [24, 25 * 1024 * 1024 + 1],
    ] as const) {
      const modified = Buffer.from(archive);
      modified.writeUInt32LE(value, central + offset);
      await writeFile(path, modified);
      await expect(documents(path)).rejects.toThrow("Cannot extract text");
    }
    const aliases = [archive.indexOf(alias), archive.lastIndexOf(alias)];
    for (const duplicate of [name.toUpperCase(), name]) {
      for (const offset of aliases) archive.write(duplicate, offset);
      await writeFile(path, archive);
      await expect(documents(path)).rejects.toThrow("Cannot extract text");
    }
  },
);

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
    "hidden.docx",
    docxBody(
      "<w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>Hidden</w:t></w:r></w:p>",
    ),
    "no extractable text",
  ],
  [
    "incomplete.docx",
    zipSync({ "README.md": strToU8("not DOCX") }),
    "Cannot extract text from knowledge base DOCX",
  ],
  [
    "invalid-utf16.docx",
    docxBody("<w:p><w:r><w:t>\uD800</w:t></w:r></w:p>", "LE"),
    "Cannot extract text from knowledge base DOCX",
  ],
  [
    "invalid.docx",
    zipSync({ "word/document.xml": strToU8("not XML") }),
    "Cannot extract text from knowledge base DOCX",
  ],
] as const)(
  "diagnoses unusable knowledge in %s",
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
