import { posix } from "node:path";
import { addAbortSignal } from "node:stream";
import { buffer } from "node:stream/consumers";
import { crc32 } from "node:zlib";
import { SaxesParser } from "saxes";
import { fromBufferPromise, fromFdPromise } from "yauzl";
import type { PackagePin } from "./dependency-leads.js";
import { MAX_ZIP_ENTRY_SIZE, MAX_ZIP_EXPANDED_SIZE } from "./runtime.js";

function coordinates(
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
  const property = /^(groupId|artifactId|version)(?:[ \t\f]*[:=]|[ \t\f])(.*)$/;
  const pending: string[] = [];
  // The empty match at EOF also finishes a final unterminated continuation.
  const lines = bytes.toString("latin1").matchAll(/(.*)(?:\r\n?|\n|$)/gu);
  for (const [, line] of lines) {
    const part = line!.replace(/^[ \t\f]+/u, "");
    if (!pending.length && /^[#!]/u.test(part)) continue;
    // Java properties continue after an odd number of trailing backslashes.
    let end = part.length;
    while (part[end - 1] === "\\") end--;
    if ((part.length - end) % 2 === 1) {
      pending.push(part.slice(0, -1));
      continue;
    }
    pending.push(part);
    const match = property.exec(pending.join(""));
    pending.length = 0;
    if (match) fields.set(match[1]!, match[2]!.trim());
  }
  return coordinates(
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
    if (value !== undefined) fields.set(path.join("/"), value.trim());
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
  return coordinates(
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

export async function mavenPackages(
  path: string,
  bytesOrFd: Buffer | number,
  signal: AbortSignal,
): Promise<PackagePin[]> {
  signal.throwIfAborted();
  if (Buffer.isBuffer(bytesOrFd)) {
    if (isMavenPom(path)) return pomXml(path, bytesOrFd);
    if (path.endsWith("pom.properties")) return properties(bytesOrFd);
  }

  const pins: PackagePin[] = [];
  const archives = [bytesOrFd];
  // Share one expansion budget across all embedded libraries in the archive.
  let remaining = MAX_ZIP_EXPANDED_SIZE;
  while (archives.length) {
    try {
      const archive = archives.pop()!;
      const ear = archive === bytesOrFd && /\.ear$/i.test(path);
      // zip.close() would close the caller's validated file descriptor.
      const zip =
        typeof archive === "number"
          ? await fromFdPromise(archive, { autoClose: false })
          : await fromBufferPromise(archive);
      for await (const entry of zip.eachEntry()) {
        signal.throwIfAborted();
        const metadata =
          /^META-INF\/maven\/[^/]+\/[^/]+\/pom\.properties$/.test(
            entry.fileName,
          );
        if (
          !metadata &&
          !/^(BOOT|WEB)-INF\/lib\/[^/]+\.jar$/i.test(entry.fileName) &&
          !(ear && /^lib\/[^/]+\.jar$/i.test(entry.fileName))
        )
          continue;
        if (
          !entry.canDecodeFileData() ||
          entry.uncompressedSize > MAX_ZIP_ENTRY_SIZE ||
          entry.uncompressedSize > remaining
        )
          continue;
        remaining -= entry.uncompressedSize;
        try {
          const stream = await zip.openReadStreamPromise(entry);
          const content = await buffer(addAbortSignal(signal, stream));
          if (crc32(content) !== entry.crc32) continue;
          if (metadata) pins.push(...properties(content));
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
  return pins;
}
