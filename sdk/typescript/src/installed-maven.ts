import { posix } from "node:path";
import { addAbortSignal } from "node:stream";
import { buffer } from "node:stream/consumers";
import { crc32 } from "node:zlib";
import { SaxesParser } from "saxes";
import { fromBufferPromise, fromFdPromise } from "yauzl";
import type { PackagePin } from "./validation/package.js";
import { mavenEntities, trimPom } from "./maven-xml.js";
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

function pomXml(pathname: string, bytes: Buffer) {
  const parser = new SaxesParser({ xmlns: true });
  Object.assign(parser.ENTITIES, mavenEntities);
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
