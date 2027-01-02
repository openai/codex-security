import { posix } from "node:path";
import { addAbortSignal } from "node:stream";
import { buffer } from "node:stream/consumers";
import { crc32 } from "node:zlib";
import { SaxesParser } from "saxes";
import { fromBufferPromise, fromFdPromise } from "yauzl";
import type { PackagePin } from "./validation/package.js";
import { MAX_ZIP_ENTRY_SIZE, MAX_ZIP_EXPANDED_SIZE } from "./runtime.js";

export function mavenRelease(
  group: string | undefined,
  artifact: string | undefined,
  version: string | undefined,
): PackagePin[] {
  if (
    !group ||
    !artifact ||
    !version ||
    !/^[\w.-]+$/.test(group) ||
    !/^[\w.-]+$/.test(artifact) ||
    !/^[\w.+-]+$/.test(version) ||
    version === "LATEST" ||
    version === "RELEASE"
  )
    return [];
  return [{ ecosystem: "Maven", name: group + ":" + artifact, version }];
}

function properties(bytes: Buffer) {
  const fields = new Map<string, string>();
  const property =
    /^[ \t\f]*(groupId|artifactId|version)(?:[ \t\f]*[:=]|[ \t\f])(.*)$/gm;
  for (const match of bytes.toString("latin1").matchAll(property))
    fields.set(match[1]!, match[2]!.trim());
  return mavenRelease(
    fields.get("groupId"),
    fields.get("artifactId"),
    fields.get("version"),
  );
}

export function isMavenPom(path: string) {
  return (
    /(?:^|\/)META-INF\/maven\/[^/]+\/[^/]+\/pom\.xml$/u.test(path) ||
    (/(?:^|\/)(?:vendor|\.m2\/repository)\//u.test(path) &&
      (path.endsWith("/pom.xml") || path.endsWith(".pom")))
  );
}

// Match Java String.trim(): in XML this keeps spaces such as U+00A0.
export function trimPom(text: string) {
  let start = 0;
  let end = text.length;
  while (start < end && text.charCodeAt(start) <= 0x20) start++;
  while (end > start && text.charCodeAt(end - 1) <= 0x20) end--;
  return text.slice(start, end);
}

// The HTML 4 names Maven's Plexus reader adds to the built-in XML entities.
// https://github.com/codehaus-plexus/plexus-utils/blob/plexus-utils-3.5.1/src/main/java/org/codehaus/plexus/util/xml/pull/EntityReplacementMap.java
const replacements = `nbsp=\u00a0 iexcl=¡ cent=¢ pound=£ curren=¤ yen=¥ brvbar=¦ sect=§ uml=¨ copy=©
ordf=ª laquo=« not=¬ shy=\u00ad reg=® macr=¯ deg=° plusmn=± sup2=² sup3=³
acute=´ micro=µ para=¶ middot=· cedil=¸ sup1=¹ ordm=º raquo=» frac14=¼ frac12=½
frac34=¾ iquest=¿ Agrave=À Aacute=Á Acirc=Â Atilde=Ã Auml=Ä Aring=Å AElig=Æ
Ccedil=Ç Egrave=È Eacute=É Ecirc=Ê Euml=Ë Igrave=Ì Iacute=Í Icirc=Î Iuml=Ï
ETH=Ð Ntilde=Ñ Ograve=Ò Oacute=Ó Ocirc=Ô Otilde=Õ Ouml=Ö times=× Oslash=Ø
Ugrave=Ù Uacute=Ú Ucirc=Û Uuml=Ü Yacute=Ý THORN=Þ szlig=ß agrave=à aacute=á
acirc=â atilde=ã auml=ä aring=å aelig=æ ccedil=ç egrave=è eacute=é ecirc=ê
euml=ë igrave=ì iacute=í icirc=î iuml=ï eth=ð ntilde=ñ ograve=ò oacute=ó
ocirc=ô otilde=õ ouml=ö divide=÷ oslash=ø ugrave=ù uacute=ú ucirc=û uuml=ü
yacute=ý thorn=þ yuml=ÿ OElig=Œ oelig=œ Scaron=Š scaron=š Yuml=Ÿ fnof=ƒ circ=ˆ
tilde=˜ Alpha=Α Beta=Β Gamma=Γ Delta=Δ Epsilon=Ε Zeta=Ζ Eta=Η Theta=Θ Iota=Ι
Kappa=Κ Lambda=Λ Mu=Μ Nu=Ν Xi=Ξ Omicron=Ο Pi=Π Rho=Ρ Sigma=Σ Tau=Τ Upsilon=Υ
Phi=Φ Chi=Χ Psi=Ψ Omega=Ω alpha=α beta=β gamma=γ delta=δ epsilon=ε zeta=ζ eta=η
theta=θ iota=ι kappa=κ lambda=λ mu=μ nu=ν xi=ξ omicron=ο pi=π rho=ρ sigmaf=ς
sigma=σ tau=τ upsilon=υ phi=φ chi=χ psi=ψ omega=ω thetasym=ϑ upsih=ϒ piv=ϖ
ensp=\u2002 emsp=\u2003 thinsp=\u2009 zwnj=\u200c zwj=\u200d lrm=\u200e
rlm=\u200f ndash=– mdash=— lsquo=‘ rsquo=’ sbquo=‚ ldquo=“ rdquo=” bdquo=„
dagger=† Dagger=‡ bull=• hellip=… permil=‰ prime=′ Prime=″ lsaquo=‹ rsaquo=›
oline=‾ frasl=⁄ euro=€ image=ℑ weierp=℘ real=ℜ trade=™ alefsym=ℵ larr=← uarr=↑
rarr=→ darr=↓ harr=↔ crarr=↵ lArr=⇐ uArr=⇑ rArr=⇒ dArr=⇓ hArr=⇔ forall=∀ part=∂
exist=∃ empty=∅ nabla=∇ isin=∈ notin=∉ ni=∋ prod=∏ sum=∑ minus=− lowast=∗
radic=√ prop=∝ infin=∞ ang=∠ and=∧ or=∨ cap=∩ cup=∪ int=∫ there4=∴ sim=∼ cong=≅
asymp=≈ ne=≠ equiv=≡ le=≤ ge=≥ sub=⊂ sup=⊃ nsub=⊄ sube=⊆ supe=⊇ oplus=⊕
otimes=⊗ perp=⊥ sdot=⋅ lceil=⌈ rceil=⌉ lfloor=⌊ rfloor=⌋ lang=〈 rang=〉 loz=◊
spades=♠ clubs=♣ hearts=♥ diams=♦`;

// Extend Saxes' built-ins once. Its lookup table excludes Object.prototype.
const entities = new SaxesParser().ENTITIES;
// Split only at ASCII whitespace: some replacement values are spaces.
for (const pair of replacements.split(/[ \n]+/u)) {
  const [name, value] = pair.split("=");
  entities[name!] = value!;
}
export const mavenEntities = Object.freeze(entities);

function pomXml(pathname: string, bytes: Buffer) {
  const parser = new SaxesParser({ xmlns: true });
  parser.ENTITIES = mavenEntities;
  const path: string[] = [];
  const fields = new Map<string, string>();
  let value: string | undefined;
  parser.on("opentag", ({ local }) => {
    path.push(local);
    value = path.length <= 3 ? "" : undefined;
  });
  const append = (text: string) => {
    if (value !== undefined) value += text;
  };
  parser.on("text", append);
  parser.on("cdata", append);
  parser.on("closetag", () => {
    if (value !== undefined) fields.set(path.join("/"), trimPom(value));
    path.pop();
    value = undefined;
  });
  // Saxes does not resolve external entities. Never load the parent POM.
  try {
    parser.write(bytes.toString("utf8")).close();
  } catch {
    return [];
  }
  if (fields.get("project/packaging") === "pom") return [];
  const artifact = fields.get("project/artifactId");
  const version =
    fields.get("project/version") ?? fields.get("project/parent/version");
  if (
    pathname.endsWith(".pom") &&
    posix.basename(pathname) !== artifact + "-" + version + ".pom"
  )
    return [];
  return mavenRelease(
    fields.get("project/groupId") ?? fields.get("project/parent/groupId"),
    artifact,
    version,
  );
}

// An unpacked source file must be identical to its entry in the release's
// sources JAR. A matching filename or CRC alone isn't enough.
export async function findJavaSource(
  fd: number,
  read: (name: string) => Promise<string | undefined>,
  signal?: AbortSignal,
) {
  const zip = await fromFdPromise(fd, { autoClose: false });
  let remaining = MAX_ZIP_EXPANDED_SIZE;
  for await (const entry of zip.eachEntry()) {
    signal?.throwIfAborted();
    const name = entry.fileName;
    if (
      !name.endsWith(".java") ||
      /(?:^|\/)(?:module|package)-info\.java$/.test(name)
    )
      continue;
    if (
      !entry.canDecodeFileData() ||
      entry.uncompressedSize > MAX_ZIP_ENTRY_SIZE ||
      entry.uncompressedSize > remaining
    )
      continue;
    const source = await read(name);
    if (!source) continue;
    const bytes = Buffer.from(source);
    if (bytes.length !== entry.uncompressedSize || crc32(bytes) !== entry.crc32)
      continue;
    remaining -= entry.uncompressedSize;
    const stream = await zip.openReadStreamPromise(entry);
    const content = await buffer(
      signal ? addAbortSignal(signal, stream) : stream,
    );
    if (bytes.equals(content)) return name;
  }
}

function entryKind(name: string, ear: boolean) {
  if (/^META-INF\/maven\/[^/]+\/[^/]+\/pom\.properties$/.test(name))
    return "metadata";
  if (/^(BOOT|WEB)-INF\/lib\/[^/]+\.jar$/i.test(name)) return "archive";
  if (!ear) return;
  if (/^APP-INF\/lib\/[^/]+\.jar$/i.test(name)) return "webLogic";
  if (/^(?:lib\/[^/]+\.jar|[^/]+\.(?:war|jar))$/i.test(name)) return "archive";
}

export async function mavenPackages(
  path: string,
  bytesOrFd: Buffer | number,
  signal: AbortSignal,
  onLimit?: (message: string) => void,
  expansionBudget = MAX_ZIP_EXPANDED_SIZE,
): Promise<PackagePin[]> {
  signal.throwIfAborted();
  if (Buffer.isBuffer(bytesOrFd)) {
    if (isMavenPom(path)) return pomXml(path, bytesOrFd);
    if (path.endsWith("pom.properties")) return properties(bytesOrFd);
  }

  const pins: PackagePin[] = [];
  const archives: Buffer[] = [];
  // Share one expansion budget across all embedded libraries in the archive.
  let remaining = Math.min(expansionBudget, MAX_ZIP_EXPANDED_SIZE);
  let limited = false;
  let hasWebLogicLibraries = false;

  async function scanTree(root: Buffer | number) {
    await scanArchive(root);
    while (archives.length) await scanArchive(archives.pop()!);
  }

  async function scanArchive(archive: Buffer | number, webLogicOnly = false) {
    signal.throwIfAborted();
    try {
      const ear = archive === bytesOrFd && /\.ear$/i.test(path);
      // zip.close() would close the caller's validated file descriptor.
      const zip =
        typeof archive === "number"
          ? await fromFdPromise(archive, { autoClose: false })
          : await fromBufferPromise(archive);
      for await (const entry of zip.eachEntry()) {
        signal.throwIfAborted();
        const kind = entryKind(entry.fileName, ear);
        if (!kind || !entry.canDecodeFileData()) continue;
        if (kind === "webLogic" && !webLogicOnly) {
          hasWebLogicLibraries = true;
          continue;
        }
        if (webLogicOnly && kind !== "webLogic") continue;
        if (
          entry.uncompressedSize > MAX_ZIP_ENTRY_SIZE ||
          entry.uncompressedSize > remaining
        ) {
          limited = true;
          continue;
        }
        remaining -= entry.uncompressedSize;
        try {
          const stream = await zip.openReadStreamPromise(entry);
          const content = await buffer(addAbortSignal(signal, stream));
          if (crc32(content) !== entry.crc32) continue;
          if (kind === "metadata") pins.push(...properties(content));
          else if (kind === "webLogic") await scanTree(content);
          else archives.push(content);
        } catch {
          // A damaged entry does not invalidate its siblings.
          signal.throwIfAborted();
        }
      }
    } catch {
      // A malformed archive may be one library among many.
      signal.throwIfAborted();
    }
  }
  // Finish existing modules and their metadata before spending the remaining
  // budget on WebLogic. Revisit the outer directory without buffering its JARs.
  await scanTree(bytesOrFd);
  if (hasWebLogicLibraries) await scanArchive(bytesOrFd, true);
  if (limited)
    onLimit?.(
      `Incomplete Maven inventory for ${path}. Some entries exceeded the ZIP size limits.`,
    );
  return pins;
}
