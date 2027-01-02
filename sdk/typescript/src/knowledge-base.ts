import { constants } from "node:fs";
import {
  lstat,
  mkdtemp,
  open,
  readFile,
  readdir,
  realpath,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, extname, join, posix, resolve } from "node:path";
import { addAbortSignal } from "node:stream";
import { buffer } from "node:stream/consumers";
import { fileURLToPath } from "node:url";
import { crc32 } from "node:zlib";
import { SaxesParser } from "saxes";
import { fromBufferPromise, type Entry } from "yauzl";
import {
  CodexSecurityError,
  ConfigurationError,
  errorMessage,
} from "./errors.js";
import { checkDocumentPath, type DocumentRootSource } from "./prompt-files.js";
import { expandHome } from "./runtime.js";
import type { bindPolicyOutput } from "./security-policy.js";
import {
  documentSourceRoot,
  gitMarkerRoot,
  isGitMetadataDirectory,
  nullIfMissingFile,
} from "./targets.js";
import { isWindowsUnsafePathComponent } from "./windows-path.js";
import { xmlEncoding } from "./xml-encoding.js";

const DOCUMENT_EXTENSIONS = new Set([
  ".md",
  ".markdown",
  ".txt",
  ".pdf",
  ".docx",
]);

export interface PreparedKnowledgeBase {
  path: string;
  sources: string[];
  protectedRoots: string[];
  cleanup(): Promise<void>;
}

export interface KnowledgeBaseSnapshot {
  readonly sources: readonly string[];
  readonly protectedRoots?: readonly string[];
  readonly documents: Readonly<Record<string, string>>;
}

export async function knowledgeBaseProtectedRoots(
  snapshot: KnowledgeBaseSnapshot,
  signal?: AbortSignal,
): Promise<string[]> {
  return snapshot.protectedRoots === undefined
    ? await Promise.all(
        snapshot.sources.map(
          async (source) =>
            (await gitMarkerRoot(source, signal, "outermost")) ?? source,
        ),
      )
    : [...snapshot.protectedRoots];
}

/** @internal Extract once so campaign identity and workers use identical inputs. */
export async function readKnowledgeBaseSnapshot(
  paths: readonly string[],
  signal?: AbortSignal,
  roots: string | DocumentRootSource = [],
): Promise<KnowledgeBaseSnapshot> {
  try {
    const sources = new Set<string>();
    const documents = new Set<string>();
    for (const requested of paths) {
      signal?.throwIfAborted();
      if (!requested.trim())
        throw new Error("Knowledge base paths cannot be empty.");
      const path = resolve(expandHome(requested));
      const metadata = await lstat(path);
      if (metadata.isSymbolicLink()) {
        throw new Error(
          `Knowledge base paths cannot be symbolic links: ${path}`,
        );
      }
      if (!metadata.isFile() && !metadata.isDirectory()) {
        throw new Error(
          `Knowledge base path is not a file or directory: ${path}`,
        );
      }

      const source = await realpath(path);
      if (path !== source) {
        if (typeof roots === "string")
          roots = [await documentSourceRoot(roots, signal)];
        await checkDocumentPath(path, source, roots, signal);
      }
      const selected = metadata.isDirectory()
        ? (await discover(source, signal)).sort()
        : [source];
      if (selected.length === 0) {
        throw new Error(
          `Knowledge base directory contains no supported documents: ${path}`,
        );
      }
      for (const document of selected) {
        documents.add(document);
      }
      sources.add(source);
    }

    const extracted: Record<string, string> = {};
    let index = 0;
    for (const document of documents) {
      signal?.throwIfAborted();
      const metadata = await lstat(document);
      if (process.platform !== "win32" && (metadata.mode & 0o444) === 0) {
        throw new Error(`Knowledge base document is not readable: ${document}`);
      }
      const bytes = await readFile(document, {
        flag: constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0),
        signal,
      });
      const extension = extname(document).toLowerCase();
      const text =
        extension === ".pdf"
          ? await extractPdf(document, bytes, signal)
          : extension === ".docx"
            ? await extractDocx(document, bytes, signal)
            : decodeText(document, bytes);
      if ((extension === ".pdf" || extension === ".docx") && !text.trim()) {
        throw new Error(
          `Knowledge base document contains no extractable text: ${document}`,
        );
      }
      const name = `${index}-${basename(document)}.txt`;
      // The prefix and suffix can exceed the filesystem's 255-byte name limit.
      const filename = Buffer.byteLength(name) > 255 ? `${index}.txt` : name;
      extracted[filename] = text;
      index++;
    }
    const snapshot = {
      sources: [...sources],
      documents: extracted,
    };
    return {
      ...snapshot,
      protectedRoots: await knowledgeBaseProtectedRoots(snapshot, signal),
    };
  } catch (error) {
    if (signal?.aborted || error instanceof ConfigurationError) throw error;
    throw new ConfigurationError(errorMessage(error), { cause: error });
  }
}

export function checkKnowledgeDocumentName(name: string): void {
  if (
    !name ||
    name === "." ||
    name === ".." ||
    basename(name) !== name ||
    name.includes("\0") ||
    (process.platform === "win32" && isWindowsUnsafePathComponent(name))
  ) {
    throw new CodexSecurityError(
      "Knowledge-base documents must have plain filenames.",
    );
  }
}

export async function prepareKnowledgeBase(
  input: readonly string[] | KnowledgeBaseSnapshot,
  signal?: AbortSignal,
  directory?: string | Awaited<ReturnType<typeof bindPolicyOutput>>,
  repository?: string,
): Promise<PreparedKnowledgeBase> {
  try {
    const snapshot =
      "documents" in input
        ? input
        : await readKnowledgeBaseSnapshot(input, signal, repository);
    const protectedRoots = await knowledgeBaseProtectedRoots(snapshot, signal);
    const output = typeof directory === "object" ? directory : undefined;
    const parent =
      typeof directory === "object"
        ? directory.identity[0]
        : await realpath(directory ?? tmpdir());
    await output?.verify();
    const path = await mkdtemp(
      join(output?.path ?? parent, "codex-security-knowledge-"),
    );
    const cleanup = async () => {
      if (output?.path === parent) await output.verify();
      await rm(path, { recursive: true, force: true });
    };
    try {
      for (const [filename, text] of Object.entries(snapshot.documents)) {
        checkKnowledgeDocumentName(filename);
        signal?.throwIfAborted();
        if (output?.path === parent) await output.verify();
        await writeFile(join(path, filename), text, {
          encoding: "utf8",
          flag: "wx",
          mode: 0o600,
          signal,
        });
      }
    } catch (error) {
      await cleanup().catch(() => undefined);
      throw error;
    }
    return {
      // The model cannot use the policy writer's private directory descriptor.
      path: join(parent, basename(path)),
      sources: [...snapshot.sources],
      protectedRoots,
      cleanup,
    };
  } catch (error) {
    if (signal?.aborted || error instanceof ConfigurationError) throw error;
    throw new ConfigurationError(errorMessage(error), { cause: error });
  }
}

async function discover(root: string, signal?: AbortSignal): Promise<string[]> {
  const documents: string[] = [];
  const pending = [root];
  while (pending.length) {
    signal?.throwIfAborted();
    const directory = pending.pop()!;
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      signal?.throwIfAborted();
      const path = join(directory, entry.name);
      if (entry.name.toLowerCase() === ".git") {
        if (entry.name === ".git" || process.platform === "win32") continue;
        const marker = await stat(join(directory, ".git"), {
          bigint: true,
        }).catch(nullIfMissingFile);
        if (marker !== null) {
          const candidate = await lstat(path, { bigint: true });
          if (candidate.dev === marker.dev && candidate.ino === marker.ino) {
            continue;
          }
        }
        if (
          entry.isDirectory() &&
          (await isGitMetadataDirectory(path, signal))
        ) {
          continue;
        }
      }
      if (entry.isDirectory()) pending.push(path);
      if (!entry.isFile()) continue;
      // Office keeps a "~$" owner file next to each open document.
      if (entry.name.startsWith("~$")) continue;
      if (entry.name.startsWith("._") && (await isAppleDouble(path))) continue;
      // LibreOffice keeps a ".~lock.<name>#" file next to each open document.
      if (/^\.~lock\..+#$/s.test(entry.name)) continue;
      if (!DOCUMENT_EXTENSIONS.has(extname(path).toLowerCase())) {
        const bytes = await readFile(path, {
          flag: constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0),
          signal,
        });
        try {
          decodeText(path, bytes);
        } catch {
          continue;
        }
      }
      documents.push(path);
    }
  }
  signal?.throwIfAborted();
  return documents;
}

// AppleDouble sidecars and ordinary documents can share the same "._" prefix.
async function isAppleDouble(path: string): Promise<boolean> {
  const file = await open(
    path,
    constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0),
  );
  try {
    const header = Buffer.alloc(4);
    const { bytesRead } = await file.read(header, 0, header.length, 0);
    return bytesRead === header.length && header.readUInt32BE() === 0x00051607;
  } finally {
    await file.close();
  }
}

function decodeText(path: string, bytes: Uint8Array, encoding = "utf-8") {
  if (encoding === "utf-8" && bytes.includes(0)) {
    throw new Error(`Knowledge base document contains binary data: ${path}`);
  }
  try {
    return new TextDecoder(encoding, { fatal: true }).decode(bytes);
  } catch (cause) {
    throw new Error(
      `Knowledge base document is not valid ${encoding.toUpperCase()}: ${path}`,
      { cause },
    );
  }
}

async function extractPdf(
  path: string,
  bytes: Uint8Array,
  signal?: AbortSignal,
): Promise<string> {
  try {
    const { getDocument, VerbosityLevel } =
      await import("pdfjs-dist/legacy/build/pdf.mjs");
    const pdfjs = import.meta.resolve("pdfjs-dist/package.json");
    const loadingTask = getDocument({
      data: new Uint8Array(bytes),
      // PDF.js reads local CJK maps and requires a final "/" even on Windows.
      cMapUrl: fileURLToPath(new URL("./cmaps", pdfjs)) + "/",
      stopAtErrors: true,
      verbosity: VerbosityLevel.ERRORS,
    });
    try {
      const document = await loadingTask.promise;
      signal?.throwIfAborted();
      const pages: string[] = [];
      for (let number = 1; number <= document.numPages; number++) {
        signal?.throwIfAborted();
        const page = await document.getPage(number);
        signal?.throwIfAborted();
        const content = await page.getTextContent();
        signal?.throwIfAborted();
        const parts: string[] = [];
        for (const item of content.items) {
          if (!("str" in item)) continue;
          // Separate runs when the PDF supplies no whitespace, including across forms.
          if (/^\S/u.test(item.str) && /\S$/u.test(parts.at(-1) ?? "")) {
            parts.push(" ");
          }
          if (item.str) parts.push(item.str);
          if (item.hasEOL) parts.push("\n");
        }
        pages.push(parts.join(""));
      }
      return pages.join("\n");
    } finally {
      await loadingTask.destroy();
      signal?.throwIfAborted();
    }
  } catch (error) {
    signal?.throwIfAborted();
    throw new Error(`Cannot extract text from knowledge base PDF: ${path}`, {
      cause: error,
    });
  }
}

const NOTE_KINDS = ["footnote", "endnote"] as const;
type NoteKind = (typeof NOTE_KINDS)[number];

function docxParts(xml: string | undefined, directory = "") {
  const parts = new Map<string, string | undefined>();
  if (xml === undefined) return parts;
  const parser = new SaxesParser({ xmlns: true });
  const elements = ["Relationships", "Relationship"];
  let depth = 0;
  parser.on("doctype", () => {
    throw new Error("Unexpected DOCTYPE in DOCX relationships.");
  });
  parser.on("opentag", ({ uri, local, attributes }) => {
    if (
      uri !== "http://schemas.openxmlformats.org/package/2006/relationships" ||
      local !== elements[depth]
    )
      throw new Error("Malformed DOCX relationships.");
    depth++;
    if (local === "Relationships") return;
    const type = attributes["Type"]?.value;
    const kind = ["officeDocument", "footnotes", "endnotes"].find(
      (name) =>
        type ===
          `http://schemas.openxmlformats.org/officeDocument/2006/relationships/${name}` ||
        type ===
          `http://purl.oclc.org/ooxml/officeDocument/relationships/${name}`,
    );
    if (!kind) return;

    // Keep invalid links distinct from absent ones: only the latter permit a default body.
    const target = attributes["Target"]?.value;
    if (
      parts.has(kind) ||
      (attributes["TargetMode"]?.value ?? "Internal") !== "Internal" ||
      !target ||
      // Only a colon before the first slash can introduce a URI scheme.
      /^[^/]*:|[\\?#\s]|\/\/|[./]$/u.test(target) ||
      /%(?:00|2e|2f|5c)|%(?![\da-f]{2})/iu.test(target)
    ) {
      parts.set(kind, undefined);
      return;
    }
    const name = target.startsWith("/")
      ? posix.normalize(target.slice(1))
      : posix.join(directory, target);
    parts.set(kind, name.startsWith("../") ? undefined : name);
  });
  parser.on("closetag", () => {
    depth--;
  });
  parser.write(xml).close();
  return parts;
}

// OPC part names ignore ASCII case: /WORD/DOCUMENT.XML is word/document.xml.
function docxPartKey(name: string): string {
  return name.replace(/[A-Z]+/gu, (letters) => letters.toLowerCase());
}

async function readDocxPart(
  bytes: Buffer,
  name: string,
  signal?: AbortSignal,
): Promise<string | undefined> {
  const key = docxPartKey(name);
  const zip = await fromBufferPromise(bytes);
  try {
    let part: Entry | undefined;
    for await (const entry of zip.eachEntry()) {
      signal?.throwIfAborted();
      if (docxPartKey(entry.fileName) !== key) continue;
      if (part) throw new Error(`Duplicate ${name}.`);
      if (entry.uncompressedSize > 25 * 1024 * 1024)
        throw new Error(`DOCX ${name} exceeds 25 MiB.`);
      part = entry;
    }
    if (!part) return undefined;
    // yauzl checks the actual streamed size against the bounded declaration.
    const stream = await zip.openReadStreamPromise(part);
    const document = await buffer(
      signal ? addAbortSignal(signal, stream) : stream,
    );
    signal?.throwIfAborted();
    if (crc32(document) !== part.crc32)
      throw new Error(`Invalid ${name} checksum.`);
    return decodeText(name, document, xmlEncoding(document));
  } finally {
    zip.close();
  }
}

async function extractDocx(
  path: string,
  bytes: Buffer,
  signal?: AbortSignal,
): Promise<string> {
  async function read(
    partName: string,
    notes?: { kind: NoteKind; ids: ReadonlySet<string> },
  ) {
    const xml = await readDocxPart(bytes, partName, signal);
    if (xml === undefined) throw new Error(`Missing ${partName}.`);
    type Reference = { kind: NoteKind; id: string; skipTo?: number };
    let refs: Reference[] = [];
    const definitions = new Map<
      string,
      { text: string; refs: Reference[] } | undefined
    >();
    // Text boxes and notes start separate stories. Fields cannot cross stories.
    const scopes: (
      | { story: string[] }
      | {
          literal: string[];
          result?: string[];
          firstRef: number;
          resultRef?: number;
        }
    )[] = [{ story: [] }];
    const parser = new SaxesParser();
    const positions = new Set(["align", "posOffset"]);
    const drawingLayout = new Map([
      [
        "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing",
        positions,
      ],
      ["http://purl.oclc.org/ooxml/drawingml/wordprocessingDrawing", positions],
      [
        "http://schemas.microsoft.com/office/word/2010/wordprocessingDrawing",
        new Set(["pctPosHOffset", "pctPosVOffset", "pctWidth", "pctHeight"]),
      ],
    ]);
    const wordNamespaces = new Set([
      "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
      "http://purl.oclc.org/ooxml/wordprocessingml/main",
    ]);
    // Saxes namespace mode walks all ancestor tags per name. Index declarations
    // by prefix and decode once so deeply nested document XML stays linear.
    const declarations = new Map<string, string[]>();
    const namespace = (name: string) => {
      const colon = name.indexOf(":");
      const key = colon < 0 ? "xmlns" : "xmlns:" + name.slice(0, colon);
      return declarations.get(key)?.at(-1) ?? "";
    };
    const elements: {
      wordName?: string;
      note?: string;
      hidden?: boolean;
      deletedBreak?: boolean;
      ignored?: boolean;
      ignoreText?: boolean;
    }[] = [];
    let instructionText = false;
    // Content controls mark unfilled prompt text with w:showingPlcHdr.
    const placeholders: boolean[] = [];
    const local = (name: string) => name.slice(name.lastIndexOf(":") + 1);
    const wordAttribute = (
      attributes: Record<string, string>,
      localName: string,
      wordOnly = false,
    ) => {
      let fallback: string | undefined;
      for (const [name, value] of Object.entries(attributes)) {
        if (local(name) !== localName) continue;
        if (name.includes(":") && wordNamespaces.has(namespace(name)))
          return decodeXml(value);
        if (!wordOnly) fallback ??= value;
      }
      return decodeXml(fallback ?? "");
    };
    // IDs are decimal integers. Compare without rounding large values.
    const noteId = (attributes: Record<string, string>) => {
      const id = wordAttribute(attributes, "id", true).trim();
      return /^[+-]?\d+$/u.test(id)
        ? id.replace(/^(?:\+|(-))?0*(?=\d)/u, "$1").replace(/^-0$/u, "0")
        : "";
    };
    const isEnabled = (value: string) =>
      !["0", "false", "off"].includes(value.trim());
    const append = (value: string) => {
      const scope = scopes.at(-1)!;
      if ("story" in scope) scope.story.push(value);
      else if (scope.result) scope.result.push(value);
      else if (!instructionText) scope.literal.push(value);
    };
    const finishStory = () => {
      let scope = scopes.pop()!;
      while (!("story" in scope)) {
        // Unclosed fields retain ordinary runs as well as results.
        append(scope.literal.join("") + (scope.result?.join("") ?? ""));
        scope = scopes.pop()!;
      }
      return scope.story.join("");
    };
    parser.on("attribute", ({ name, value }) => {
      if (name !== "xmlns" && !name.startsWith("xmlns:")) return;
      const bindings = declarations.get(name) ?? [];
      bindings.push(decodeXml(value));
      declarations.set(name, bindings);
    });
    parser.on("opentag", ({ name, attributes }) => {
      const localName = local(name);
      const uri = namespace(name);
      const wordName = wordNamespaces.has(uri) ? localName : undefined;
      const parent = elements.at(-1);
      if (
        !parent &&
        (notes
          ? wordName !== notes.kind + "s"
          : (uri ? wordName : name) !== "document")
      )
        throw new Error(`Malformed ${partName}.`);
      const paragraph = elements.at(-3);
      // A deletion in paragraph mark properties joins this paragraph to the next.
      if (
        wordName === "del" &&
        parent?.wordName === "rPr" &&
        elements.at(-2)?.wordName === "pPr" &&
        paragraph?.wordName === "p"
      )
        paragraph.deletedBreak = true;
      const row = elements.at(-2);
      if (
        wordName === "del" &&
        parent?.wordName === "trPr" &&
        row?.wordName === "tr"
      )
        row.ignored = true;
      // A note part contributes only matching, referenced, normal notes.
      const note =
        notes && elements.length === 1 ? noteId(attributes) : undefined;
      const ignored =
        parent?.ignored ||
        (notes &&
          note !== undefined &&
          (wordName !== notes.kind ||
            !notes.ids.has(note) ||
            !["", "normal"].includes(
              wordAttribute(attributes, "type", true),
            ))) ||
        // Paragraph tab stops use w:tab elements inside w:tabs.
        localName === "tabs" ||
        localName === "del" ||
        localName === "delText" ||
        localName === "delInstrText" ||
        localName === "moveFrom" ||
        (localName === "sdtContent" && placeholders.at(-1)) ||
        // A hidden text box belongs to a separate field scope.
        (parent?.hidden && localName === "txbxContent");
      elements.push({
        wordName,
        note,
        ignored,
        hidden: parent?.hidden,
        // Skip layout values and text between notes, but visit their children.
        ignoreText:
          (!parent && !!notes) || drawingLayout.get(uri)?.has(localName),
      });
      // Hidden wrappers can contain field markers that delimit visible results.
      if (ignored || (parent?.hidden && wordName !== "fldChar")) return;
      if (localName === "sdt") placeholders.push(false);
      else if (localName === "showingPlcHdr" && placeholders.length)
        placeholders[placeholders.length - 1] = isEnabled(
          wordAttribute(attributes, "val"),
        );
      const run = elements.at(-3);
      if (
        wordName === "vanish" &&
        parent?.wordName === "rPr" &&
        run?.wordName === "r"
      )
        run.hidden = isEnabled(wordAttribute(attributes, "val", true));
      const scope = scopes.at(-1)!;
      if (localName === "txbxContent" || note) scopes.push({ story: [] });
      else if (wordName?.endsWith("Reference")) {
        const kind = NOTE_KINDS.find((note) => wordName === note + "Reference");
        const id = noteId(attributes);
        if (kind && id) refs.push({ kind, id });
      } else if (localName === "instrText") instructionText = true;
      else if (localName === "fldChar") {
        const type = wordAttribute(attributes, "fldCharType");
        if (type === "begin")
          scopes.push({ literal: [], firstRef: refs.length });
        else if ("story" in scope) return;
        else if (type === "separate") {
          scope.result ??= [];
          scope.resultRef ??= refs.length;
        } else if (type === "end") {
          scopes.pop();
          // Skip closed instructions without shifting the remaining references
          // at every nesting level. Unclosed fields keep their ordinary runs.
          const end = scope.resultRef ?? refs.length;
          if (scope.firstRef < end) refs[scope.firstRef]!.skipTo = end;
          if (scope.result) append(scope.result.join(""));
        }
      } else if (localName === "br" || localName === "cr") append("\n");
      else if (localName === "tab" || localName === "ptab") append("\t");
      else if (localName === "noBreakHyphen") append("-");
    });
    parser.on("closetag", ({ name, attributes, isSelfClosing }) => {
      const element = elements.pop();
      for (const key of Object.keys(attributes)) {
        const bindings = declarations.get(key);
        if (!bindings) continue;
        bindings.pop();
        if (!bindings.length) declarations.delete(key);
      }
      if (element?.ignored || element?.hidden) return;
      const localName = local(name);
      if (localName === "sdt") placeholders.pop();
      if (element?.note) {
        const text = finishStory();
        // An ambiguous ID cannot supply text or references to another note.
        definitions.set(
          element.note,
          definitions.has(element.note) ? undefined : { text, refs },
        );
        refs = [];
      } else if (localName === "txbxContent") append(finishStory());
      if (localName === "instrText") instructionText = false;
      if (!isSelfClosing && localName === "p" && !element?.deletedBreak)
        append("\n");
    });
    const appendCharacters = (value: string) => {
      const element = elements.at(-1);
      if (!element || element.ignoreText || element.ignored || element.hidden)
        return;
      // Pretty-printing between runs must not split words or add blank lines.
      if (
        element.wordName &&
        element.wordName !== "t" &&
        element.wordName !== "instrText" &&
        /^[ \t\r\n]+$/.test(value)
      )
        return;
      append(value);
    };
    parser.on("text", (value) => appendCharacters(decodeXml(value)));
    parser.on("cdata", (value) =>
      appendCharacters(value.replaceAll("&amp;", "&")),
    );
    // Keep the existing entity decoder's handling of unusable references.
    // CDATA is literal text, so only undo this escaping in its handler.
    parser.write(xml.replaceAll("&", "&amp;")).close();
    const references = {
      footnote: new Set<string>(),
      endnote: new Set<string>(),
    };
    const include = (items: Reference[]) => {
      for (let i = 0; i < items.length;) {
        const ref = items[i++]!;
        if (ref.skipTo !== undefined) i = ref.skipTo;
        else references[ref.kind].add(ref.id);
      }
    };
    // Part order need not match the order of references in the document.
    if (notes) {
      for (const id of notes.ids) {
        const note = definitions.get(id);
        if (!note) continue;
        append(note.text + "\n");
        include(note.refs);
      }
    } else include(refs);
    return { text: finishStory(), ...references };
  }

  try {
    const root = docxParts(await readDocxPart(bytes, "_rels/.rels", signal));
    const document = root.has("officeDocument")
      ? root.get("officeDocument")
      : "word/document.xml";
    if (!document) throw new Error("Invalid DOCX document relationship.");
    const body = await read(document);
    if (!body.footnote.size && !body.endnote.size) return body.text;

    const { dir, base } = posix.parse(document);
    let parts;
    try {
      const rels = posix.join(dir, "_rels", base + ".rels");
      const links = await readDocxPart(bytes, rels, signal);
      parts = docxParts(links, dir);
    } catch {
      signal?.throwIfAborted();
      return body.text;
    }
    let text = body.text;
    for (const kind of NOTE_KINDS) {
      const target = parts.get(kind + "s");
      if (!target || !body[kind].size) continue;
      try {
        const part = await read(target, { kind, ids: body[kind] });
        if (kind === "footnote")
          for (const id of part.endnote) body.endnote.add(id);
        const extra = part.text.trim();
        if (extra) text = text.trimEnd() + "\n\n" + extra;
      } catch {
        // A damaged optional part must not discard the body or mask cancellation.
        signal?.throwIfAborted();
      }
    }
    return text;
  } catch (error) {
    signal?.throwIfAborted();
    throw new Error(`Cannot extract text from knowledge base DOCX: ${path}`, {
      cause: error,
    });
  }
}

function decodeXml(value: string): string {
  const entities: Record<string, string> = {
    amp: "&",
    lt: "<",
    gt: ">",
    quot: '"',
    apos: "'",
  };
  return value.replace(
    /&(amp|lt|gt|quot|apos|#\d+|#x[\da-f]+);/giu,
    (entity, name: string) => {
      if (!name.startsWith("#")) return entities[name.toLowerCase()] ?? entity;
      const hexadecimal = name[1]?.toLowerCase() === "x";
      const codePoint = Number.parseInt(
        name.slice(hexadecimal ? 2 : 1),
        hexadecimal ? 16 : 10,
      );
      if (
        codePoint > 0x10ffff ||
        (codePoint >= 0xd800 && codePoint <= 0xdfff)
      ) {
        return entity;
      }
      return String.fromCodePoint(codePoint);
    },
  );
}
