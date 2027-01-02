import { resolveNpmTar } from "./package-smoke-npm.mjs";
import { assertPublicText } from "./package-public-content.mjs";

const blockSize = 512;
export function invalidTarEntry() {
  throw new Error("npm tarball contains an invalid tar entry.");
}

function unsupportedSparseEntry() {
  throw new Error("npm tarball contains an unsupported sparse entry.");
}

function headerText(header, start, end) {
  return header.subarray(start, end).toString("utf8").split("\0", 1)[0];
}

function octalNumber(header, start, end) {
  const field = headerText(header, start, end).trim();
  if (!/^[0-7]*$/u.test(field)) invalidTarEntry();
  return Number.parseInt(field || "0", 8);
}

function paxAttributes(contents) {
  const attributes = new Map();
  let offset = 0;
  while (offset < contents.byteLength) {
    const separator = contents.indexOf(0x20, offset);
    const lengthField = contents.subarray(offset, separator).toString("latin1");
    if (separator === -1 || !/^[0-9]+$/u.test(lengthField)) invalidTarEntry();
    const end = offset + Number(lengthField);
    const equals = contents.indexOf(0x3d, separator + 1);
    if (
      end > contents.byteLength ||
      equals <= separator + 1 ||
      equals >= end - 1 ||
      contents[end - 1] !== 0x0a
    )
      invalidTarEntry();
    const key = contents.subarray(separator + 1, equals).toString("utf8");
    if (
      key === "GNU.sparse" ||
      key.startsWith("GNU.sparse.") ||
      key === "SCHILY.realsize" ||
      key === "SUN.holesdata"
    ) {
      unsupportedSparseEntry();
    }
    attributes.set(
      key,
      contents.subarray(equals + 1, end - 1).toString("utf8"),
    );
    offset = end;
  }
  return attributes;
}

const tar = await resolveNpmTar();

function readNpmInventory(bytes, entries, files) {
  const pending = new Set(entries.map(({ path }) => path));
  const npmFiles = new Map();
  const modes = new Map();
  let valid = pending.size === entries.length;
  let finished = false;
  const reject = () => {
    valid = false;
  };
  // npm's reader consumes this uncompressed buffer synchronously. Require a
  // complete, warning-free list with the same unique members and file bytes.
  const parser = tar.t({
    sync: true,
    onwarn: reject,
    onentry(entry) {
      const { path, type } = entry;
      modes.set(path, entry.mode);
      if (!pending.delete(path)) reject();
      if (type === "Directory" && path.endsWith("/")) return;
      if (type !== "File" && type !== "OldFile") return reject();
      const chunks = [];
      entry.on("data", (chunk) => chunks.push(chunk));
      entry.on("end", () => {
        const contents =
          chunks.length === 1 ? chunks[0] : Buffer.concat(chunks);
        if (!files.get(path)?.equals(contents)) reject();
        npmFiles.set(path, contents);
      });
    },
  });
  parser.on("ignoredEntry", reject);
  parser.on("end", () => {
    finished = true;
  });
  // npm skips a single zero block before a nonzero header. Feed it that block
  // so it treats the first header as tar even if its name starts with gzip or
  // zstd magic. One write of the expanded tar avoids buffering chunks past EOF.
  if (bytes[0]) parser.write(Buffer.alloc(blockSize));
  parser.end(bytes);
  return {
    npmFiles,
    modes,
    matchesNpm: finished && valid && pending.size === 0,
  };
}

export function readTarArchive(archiveBytes) {
  const entries = [];
  const archiveFiles = new Map();
  const archiveMetadata = [];
  let offset = 0;
  const globalAttributes = new Map();
  const nextAttributes = new Map();
  let nextName;

  while (offset + blockSize <= archiveBytes.byteLength) {
    const header = archiveBytes.subarray(offset, offset + blockSize);
    if (header.every((byte) => byte === 0)) {
      archiveMetadata.push(header);
      offset += blockSize;
      continue;
    }

    const signature = header.subarray(257, 265).toString("latin1");
    const posix = signature === "ustar\0" + "00";
    const gnu = signature === "ustar  \0";
    const type = header[156];
    const directory = type === 0x35;
    // libarchive also reads the GNU sparse map, continuation flag and real
    // size from GNU member headers, even on an otherwise regular entry.
    if (
      type === 0x53 ||
      (gnu && (header[386] !== 0 || header[482] !== 0 || header[483] !== 0))
    ) {
      unsupportedSparseEntry();
    }
    const longName = type === 0x4c;
    const extended = type === 0x78 || type === 0x67 || longName;
    if (
      (type !== 0 && type !== 0x30 && !directory && !extended) ||
      (!posix && !gnu && signature !== "\0".repeat(8))
    ) {
      invalidTarEntry();
    }

    const name = headerText(header, 0, 100);
    // GNU headers use this area for timestamps and sparse-file metadata.
    const prefix = posix ? headerText(header, 345, 500) : "";
    const attribute = (key) =>
      nextAttributes.has(key)
        ? nextAttributes.get(key) || undefined
        : globalAttributes.get(key);
    const headerPath = prefix === "" ? name : `${prefix}/${name}`;
    const path = attribute("path") ?? nextName ?? headerPath;
    if (!extended && (path === "" || path.endsWith("/") !== directory))
      invalidTarEntry();
    assertPublicText(path);

    const headerSize = octalNumber(header, 124, 136);
    const paxSize = extended ? undefined : attribute("size");
    if (paxSize !== undefined && !/^[0-9]+$/u.test(paxSize)) invalidTarEntry();
    const size = paxSize === undefined ? headerSize : Number(paxSize);
    const contentsStart = offset + blockSize;
    const contentsEnd = contentsStart + size;
    const nextOffset = contentsStart + Math.ceil(size / blockSize) * blockSize;
    if (nextOffset > archiveBytes.byteLength || (directory && size !== 0)) {
      invalidTarEntry();
    }

    const contents = archiveBytes.subarray(contentsStart, contentsEnd);
    if (extended || directory) {
      archiveMetadata.push(archiveBytes.subarray(offset, nextOffset));
    } else {
      archiveMetadata.push(
        header,
        archiveBytes.subarray(contentsEnd, nextOffset),
      );
      archiveFiles.set(path, contents);
    }

    if (extended) {
      if (longName) {
        nextName = headerText(contents, 0, contents.length);
      } else {
        const destination = type === 0x67 ? globalAttributes : nextAttributes;
        for (const [key, value] of paxAttributes(contents)) {
          if (destination === globalAttributes && value === "")
            destination.delete(key);
          else destination.set(key, value);
        }
      }
    } else {
      entries.push({ path, size });
      nextAttributes.clear();
      nextName = undefined;
    }
    offset = nextOffset;
  }

  if (archiveBytes.subarray(offset).some((byte) => byte !== 0))
    invalidTarEntry();
  return {
    entries,
    files: archiveFiles,
    metadata: archiveMetadata,
    ...readNpmInventory(archiveBytes, entries, archiveFiles),
  };
}

// Sizes in the raw archive already fit within the bounded gunzip output.
export function verifiedTarListing(listing, entries) {
  const lines = listing.split(/\r?\n/u).filter(Boolean);
  if (lines.some((line) => !line.startsWith("d") && !line.startsWith("-"))) {
    throw new Error(
      "npm tarball contains a non-regular entry (symbolic or hard link, device, or pipe).",
    );
  }
  if (lines.length !== entries.length) invalidTarEntry();
  for (const [index, line] of lines.entries()) {
    const { path, size } = entries[index];
    const directory = path.endsWith("/");
    if (directory !== line.startsWith("d")) invalidTarEntry();
    if (directory) continue;
    // GNU combines numeric owners; BSD lists the link count, UID and GID.
    const match = /^\S+\s+(?:\d+\/\d+\s+|\d+\s+\d+\s+\d+\s+)(\d+)\s/u.exec(
      line,
    );
    if (Number(match?.[1]) !== size) invalidTarEntry();
  }
  return lines;
}
