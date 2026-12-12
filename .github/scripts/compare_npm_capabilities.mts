// Compare two npm archives using integrity values from reviewed lockfiles.
import { createHash } from "node:crypto";
import { posix, win32 } from "node:path";
import { pathToFileURL } from "node:url";
import { isDeepStrictEqual, parseArgs } from "node:util";
import { gunzipSync } from "node:zlib";

const MAX_COMPRESSED = 16 * 1024 * 1024;
const MAX_UNCOMPRESSED = 48 * 1024 * 1024;
const MAX_MANIFEST = 4 * 1024 * 1024;
const MAX_ENTRIES = 1000;
const BLOCK = 512;

export async function download(name: string, version: string): Promise<Buffer> {
  if (!/^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/.test(name))
    throw new Error("Invalid npm package name");
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(version))
    throw new Error("Invalid npm package version");
  const url =
    "https://registry.npmjs.org/" +
    name +
    "/-/" +
    posix.basename(name) +
    "-" +
    encodeURIComponent(version) +
    ".tgz";
  const response = await fetch(url, {
    redirect: "error",
    signal: AbortSignal.timeout(30_000),
  });
  if (!response.ok || !response.body)
    throw new Error("Registry returned HTTP " + response.status);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    if (Number(response.headers.get("Content-Length")) > MAX_COMPRESSED)
      throw new Error("Archive exceeds compressed-byte limit");
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return Buffer.concat(chunks, length);
      length += value.length;
      if (length > MAX_COMPRESSED)
        throw new Error("Archive exceeds compressed-byte limit");
      chunks.push(value);
    }
  } finally {
    await reader.cancel();
  }
}

function verifySRI(data: Buffer, expected: string) {
  if (data.length > MAX_COMPRESSED)
    throw new Error("Archive exceeds compressed-byte limit");
  const algorithm = expected.split("-")[0];
  if (algorithm !== "sha256" && algorithm !== "sha512")
    throw new Error("Only SHA-256 and SHA-512 SRI are supported");
  if (
    algorithm + "-" + createHash(algorithm).update(data).digest("base64") !==
    expected
  )
    throw new Error("SRI mismatch");
}

function gunzip(data: Buffer) {
  // Gunzip accepts adjacent members but stops at padding. Ensure no data follows it.
  try {
    const { buffer, engine } = gunzipSync(data, {
      info: true,
      maxOutputLength: MAX_UNCOMPRESSED,
    }) as unknown as { buffer: Buffer; engine: { bytesWritten: number } };
    if (data.subarray(engine.bytesWritten).some(Boolean))
      throw new Error("Nonzero data after gzip padding");
    return buffer;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ERR_BUFFER_TOO_LARGE")
      throw new Error("Archive exceeds decompressed-byte limit");
    throw error;
  }
}

const pathDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
function headerString(field: Buffer) {
  const end = field.indexOf(0);
  if (end < 0) return pathDecoder.decode(field);
  if (field.subarray(end).some(Boolean))
    throw new Error("Noncanonical tar string padding");
  return pathDecoder.decode(field.subarray(0, end));
}

function parseHeader(header: Buffer) {
  function octal(start: number, length: number, required = false) {
    const field = header.toString("latin1", start, start + length);
    if (!required && /^[\0 ]*$/.test(field)) return 0;
    if (!/^ *[0-7]+[\0 ]+$/.test(field))
      throw new Error("Noncanonical tar numeric field");
    return parseInt(field, 8);
  }
  if (header.toString("latin1", 257, 265) !== "ustar\0" + "00")
    throw new Error("Unsupported tar header format");
  // node-tar uses the last 24 prefix bytes for optional atime and ctime.
  const prefix = header.subarray(345, 475);
  if (!prefix.includes(0) || header[475])
    throw new Error("Ambiguous tar prefix");
  octal(476, 12);
  octal(488, 12);
  if (header.subarray(157, 257).some(Boolean))
    throw new Error("Unexpected tar link name");
  const mode = octal(100, 8, true);
  const size = octal(124, 12, true);
  octal(136, 12);
  for (const start of [108, 116, 329, 337]) octal(start, 8);
  const checksum = header.reduce(
    (sum, byte, i) => sum + (i >= 148 && i < 156 ? 32 : byte),
    0,
  );
  if (octal(148, 8, true) !== checksum)
    throw new Error("Invalid unsigned tar checksum");

  const directory = header[156] === 53;
  if (directory ? size !== 0 : header[156] !== 48 && header[156] !== 0)
    throw new Error(
      "Archive contains an extension, sparse, link, or special member",
    );
  const parent = headerString(prefix);
  const name = (parent && parent + "/") + headerString(header.subarray(0, 100));
  return {
    name: directory ? name.replace(/\/+$/, "") : name,
    mode,
    size,
    directory,
  };
}

function* archiveMembers(data: Buffer) {
  const raw = gunzip(data);
  if (raw.length % BLOCK) throw new Error("Truncated tar block");
  let offset = 0,
    count = 0;
  while (offset < raw.length) {
    const header = raw.subarray(offset, offset + BLOCK);
    offset += BLOCK;
    if (!header.some(Boolean)) {
      if (offset + BLOCK > raw.length || raw.subarray(offset).some(Boolean))
        throw new Error("Invalid tar terminator or nonzero trailing data");
      return;
    }
    if (++count > 4000) throw new Error("Archive exceeds member-count limit");
    const member = parseHeader(header);
    const end = offset + member.size;
    const next = Math.ceil(end / BLOCK) * BLOCK;
    if (next > raw.length || raw.subarray(end, next).some(Boolean))
      throw new Error("Truncated member or nonzero member padding");
    yield { ...member, contents: raw.subarray(offset, end) };
    offset = next;
  }
  throw new Error("Missing tar terminator");
}

const deviceName =
  /^(?:con|prn|aux|nul|conin\$|conout\$|(?:lpt|com)[1-9¹²³]) *(?:\.|$)/i;
function packageFiles(data: Buffer) {
  const paths = new Map<string, string>();
  const files = new Map<string, Buffer>();
  const executable = new Set<string>();
  let root;
  for (const { name, mode, directory, contents } of archiveMembers(data)) {
    const parts = name.split("/");
    if (
      Buffer.byteLength(name) > 256 ||
      /[\\:<>"|?*\x00-\x1f\x7f]/.test(name) ||
      parts.some((p) => !p || /[. ]$/.test(p) || deviceName.test(p))
    )
      throw new Error("Archive member has an invalid or ambiguous path");
    const memberRoot = parts.shift();
    root ??= memberRoot;
    const path = parts.join("/");
    if (memberRoot !== root || (!path && !directory))
      throw new Error("Archive does not use one top-level directory");
    // Fold each character separately to avoid contextual forms such as final sigma.
    const alias = Array.from(path.normalize("NFD"), (ch) =>
      ch === "ı" ? ch : ch.toLowerCase().toUpperCase().toLowerCase(),
    ).join("");
    if (paths.has(alias))
      throw new Error("Archive contains duplicate or aliased member paths");
    paths.set(alias, path);
    if (!directory) {
      files.set(path, contents);
      if (mode & 0o111) executable.add(path);
    }
  }
  // Add implicit folders and check their spelling before interpreting any file.
  const members = paths.size;
  for (const [alias, path] of paths) {
    if (!path.includes("/")) continue;
    const parent = posix.dirname(path);
    const key = posix.dirname(alias);
    if ((paths.get(key) ?? parent) !== parent || files.has(parent))
      throw new Error("Archive uses an ambiguous directory path");
    paths.set(key, parent);
  }
  return { members, paths: paths.values(), files, executable };
}

const machO = new Set([0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe]);
function nativeHeader(data: Buffer) {
  if (data.length < 4) return false;
  const magic = data.readUInt32BE(0);
  if (machO.has(magic) || magic === 0x7f454c46 || magic === 0x0061736d)
    return true;
  if (data.length >= 64 && data.readUInt16BE(0) === 0x4d5a) {
    const offset = data.readUInt32LE(60);
    return (
      offset + 4 <= data.length && data.readUInt32BE(offset) === 0x50450000
    );
  }
  // Java classes share the universal binary magic. Require a complete architecture
  // table and a real Mach-O slice before classifying it as native.
  if (data.length < 8) return false;
  const little = magic === 0xbebafeca || magic === 0xbfbafeca;
  if (!little && magic !== 0xcafebabe && magic !== 0xcafebabf) return false;
  const wide = magic === 0xcafebabf || magic === 0xbfbafeca;
  const read32 = (at: number) =>
    little ? data.readUInt32LE(at) : data.readUInt32BE(at);
  const read = (at: number) =>
    wide
      ? Number(little ? data.readBigUInt64LE(at) : data.readBigUInt64BE(at))
      : read32(at);
  const stride = wide ? 32 : 20;
  const end = 8 + read32(4) * stride;
  if (end > data.length) return false;
  for (let i = 8; i < end; i += stride) {
    const offset = read(i + 8);
    const size = read(i + (wide ? 16 : 12));
    if (
      offset >= end &&
      size >= 4 &&
      offset + size <= data.length &&
      machO.has(data.readUInt32BE(offset))
    )
      return true;
  }
  return false;
}

const patterns = {
  "process-execution":
    /(?:node:)?child_process|\b(?:Bun\.spawn|Deno\.Command)\b/g,
  network:
    /(?:node:)?(?:https?|http2|net|tls|dgram|dns)(?=['"])|\b(?:fetch|WebSocket|XMLHttpRequest)\s*\(/g,
  filesystem:
    /(?:node:)?fs(?:\/promises)?(?=['"])|\bDeno\.(?:read|write|open)\w*/g,
  environment:
    /\b(?:process|Bun)\.env(?:\.[A-Za-z_][A-Za-z0-9_]*)?|\bDeno\.env\b/g,
  "dynamic-code":
    /\beval\s*\(|\bnew\s+Function\s*\(|(?:node:)?vm(?=['"])|\bprocess\.dlopen\b/g,
  "dynamic-module": /\b(?:require|import)\s*\(\s*[^'"\s)]/g,
};
const nodeShebang =
  /^#![ \t]*(?:[^ \t\r\n]*\/)?(?:env[ \t]+(?:-S[ \t]+)?)?node(?:js)?(?=[ \t\r\n]|$)/;
interface Signal {
  category: string;
  file: string;
  line: number;
  signal: string;
}

function fileCapabilities(files: Map<string, Buffer>) {
  const digests = new Map<string, string>();
  const native = new Set<string>();
  const signals = new Map<string, Signal>();
  const categories = new Map<string, Set<string>>();
  let matchCount = 0;
  for (const [file, contents] of files) {
    const suffix = posix.extname(file).toLowerCase();
    digests.set(file, createHash("sha256").update(contents).digest("hex"));
    if (
      /^\.(?:node|so|dll|dylib|exe|wasm)$/.test(suffix) ||
      nativeHeader(contents)
    )
      native.add(file);
    if (
      !/^\.(?:[cm]?[jt]s|[jt]sx)$/.test(suffix) &&
      !(contents[0] === 35 && nodeShebang.test(contents.toString("latin1")))
    )
      continue;
    const text = contents.toString("utf8");
    const kinds = new Set<string>();
    categories.set(file, kinds);
    for (const [category, pattern] of Object.entries(patterns)) {
      let line = 1,
        previous = 0;
      for (const match of text.matchAll(pattern)) {
        if (++matchCount > 10000)
          throw new Error("Archive exceeds static-match limit");
        for (; previous < match.index; previous++)
          if (text[previous] === "\n") line++;
        const signal = match[0].trim().slice(0, 256);
        kinds.add(category);
        const key = JSON.stringify([category, file, signal]);
        if (!signals.has(key))
          signals.set(key, { category, file, line, signal });
        if (signals.size > 2000)
          throw new Error("Archive exceeds static-signal limit");
      }
    }
  }
  return { digests, native, signals, categories };
}

type Fields = Record<string, unknown>;
function isObject(value: unknown): value is Fields {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function capabilityText(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length <= 8192 &&
    Array.from(value).length <= 4096
  );
}
function boundedStrings(items: unknown[]): items is string[] {
  return items.length <= MAX_ENTRIES && items.every(capabilityText);
}
function capabilityMap(value: unknown) {
  if (
    !isObject(value) ||
    !boundedStrings(Object.keys(value)) ||
    !boundedStrings(Object.values(value))
  )
    throw new Error("Malformed or oversized manifest capability map");
  return value as Record<string, string>;
}
function binPath(path: unknown) {
  if (!capabilityText(path) || path.includes("\0"))
    throw new Error("Malformed or oversized bin path");
  // npm normalizes separators and resolves components from the package root.
  return posix
    .normalize("/" + path.replace(/[\\:]/g, "/"))
    .replace(/^\/|\/$/g, "");
}

function normalizeCommands(pairs: Iterable<[string, string]>) {
  const commands = new Map<string, string>();
  for (const [name, path] of pairs) {
    const command = posix.basename(binPath(name));
    const target = binPath(path);
    if (!command || !target) continue;
    if (
      command === "__proto__" ||
      (commands.has(command) && commands.get(command) !== target)
    )
      throw new Error("Ambiguous npm command: " + command);
    commands.set(command, target);
    if (commands.size > MAX_ENTRIES)
      throw new Error("Oversized npm command map");
  }
  return Object.fromEntries(commands);
}

function arrayCommands(entries: unknown[]) {
  if (!boundedStrings(entries))
    throw new Error("Malformed or oversized bin path");
  // npm takes the platform basename before resolving dot components.
  const commands = (platform: typeof posix) =>
    normalizeCommands(
      entries.map((entry) => [platform.basename(entry), entry]),
    );
  const result = commands(posix);
  if (!isDeepStrictEqual(result, commands(win32)))
    throw new Error("Ambiguous npm command names across platforms");
  return result;
}

function* directoryCommands(
  directory: unknown,
  members: Iterable<string>,
): Generator<[string, string]> {
  const dir = binPath(directory);
  const prefix = dir && dir + "/";
  for (const path of members) {
    if (!path.startsWith(prefix)) continue;
    const relative = path.slice(prefix.length);
    if (relative && !relative.startsWith(".") && !relative.includes("/."))
      yield [posix.basename(path), path];
  }
}

function commandCapabilities(
  { name, bin: declaration, directories }: Fields & { name: string },
  members: Iterable<string>,
) {
  const bins = declaration === undefined ? "" : declaration;
  let bin =
    typeof bins === "string"
      ? normalizeCommands([[name, bins]])
      : Array.isArray(bins)
        ? arrayCommands(bins)
        : normalizeCommands(Object.entries(capabilityMap(bins)));
  let binDirectory = {};
  if (!Object.keys(bin).length && isObject(directories) && directories["bin"]) {
    const directory = directories["bin"];
    bin = normalizeCommands(directoryCommands(directory, members));
    // npm versions differ on whether binDir runs before or after bin.
    binDirectory = { directory, requiresEmptyBinRemoval: bins !== "" };
  }
  // Reordering aliases can change the links installed by npm.
  return {
    bin,
    binDirectory,
    declarations: {
      bin: isObject(declaration)
        ? { entries: Object.entries(declaration) }
        : (declaration ?? null),
    },
  };
}

const lifecycleHook =
  /^(?:prepack|postpack|prepublishOnly|(?:pre|post)?(?:install|prepare|publish|dependencies))$/;
function manifestCapabilities(
  manifest: Fields & { name: string },
  members: Iterable<string>,
  files: Map<string, Buffer>,
) {
  const { scripts = {}, optionalDependencies = {} } = manifest;
  if (!isObject(scripts) || Object.keys(scripts).length > MAX_ENTRIES)
    throw new Error("Malformed or oversized manifest scripts");
  const lifecycle = capabilityMap(
    Object.fromEntries(
      Object.entries(scripts).filter(([key]) => lifecycleHook.test(key)),
    ),
  );
  if (
    files.has("binding.gyp") &&
    manifest["gypfile"] !== false &&
    !scripts["preinstall"] &&
    !scripts["install"]
  )
    lifecycle["install"] = "node-gyp rebuild";
  const platform: Fields = {};
  for (const key of ["os", "cpu", "libc"]) {
    if (!Object.hasOwn(manifest, key)) continue;
    const constraint = manifest[key];
    if (!boundedStrings(Array.isArray(constraint) ? constraint : [constraint]))
      throw new Error("Malformed or oversized platform constraint");
    platform[key] = constraint;
  }
  return {
    lifecycle,
    ...commandCapabilities(manifest, members),
    optionalDependencies: capabilityMap(optionalDependencies),
    platform,
  };
}

export function inspect(
  data: Buffer,
  integrity: string,
  name: string,
  version: string,
) {
  verifySRI(data, integrity);
  const { members, paths, files, executable } = packageFiles(data);
  const bytes = files.get("package.json");
  if (!bytes) throw new Error("Missing package.json");
  if (bytes.length > MAX_MANIFEST)
    throw new Error("Archive exceeds manifest-byte limit");
  const manifest: unknown = JSON.parse(
    new TextDecoder("utf-8", { fatal: true }).decode(bytes),
  );
  if (
    !isObject(manifest) ||
    manifest["name"] !== name ||
    manifest["version"] !== version
  )
    throw new Error(
      "Archive manifest does not match requested package identity",
    );
  const capabilities = manifestCapabilities(
    { ...manifest, name },
    paths,
    files,
  );
  return {
    name,
    version,
    capabilities,
    members,
    executable,
    ...fileCapabilities(files),
  };
}

type Snapshot = ReturnType<typeof inspect>;
type Changes = Record<string, { old: unknown; new: unknown }>;
function mapChanges(before: Fields, after: Fields) {
  const changes: Changes = Object.create(null);
  for (const key of [
    ...new Set([...Object.keys(before), ...Object.keys(after)]),
  ].sort()) {
    const old = Object.hasOwn(before, key) ? before[key] : null;
    const current = Object.hasOwn(after, key) ? after[key] : null;
    if (!isDeepStrictEqual(old, current)) changes[key] = { old, new: current };
  }
  return changes;
}
function additions(before: Set<string>, after: Set<string>) {
  return [...after].filter((key) => !before.has(key)).sort();
}
function addedSignals(before: Snapshot, after: Snapshot) {
  return [...after.signals.keys()]
    .filter((key) => !before.signals.has(key))
    .sort()
    .map((key) => after.signals.get(key)!);
}

export function compare(before: Snapshot, after: Snapshot) {
  if (before.name !== after.name) throw new Error("Package identity changed");
  const manifestChanges: Record<string, Changes> = {};
  for (const key of Object.keys(
    before.capabilities,
  ) as (keyof Snapshot["capabilities"])[]) {
    const changes = mapChanges(
      before.capabilities[key],
      after.capabilities[key],
    );
    if (Object.keys(changes).length) manifestChanges[key] = changes;
  }
  const names = new Set([...before.digests.keys(), ...after.digests.keys()]);
  const changedFiles = [...names]
    .sort()
    .filter((file) => before.digests.get(file) !== after.digests.get(file))
    .map((file) => ({
      file,
      status: !before.digests.has(file)
        ? "added"
        : !after.digests.has(file)
          ? "removed"
          : "modified",
      old_categories: [...(before.categories.get(file) ?? [])].sort(),
      new_categories: [...(after.categories.get(file) ?? [])].sort(),
    }));
  return {
    package: before.name,
    old_version: before.version,
    new_version: after.version,
    manifest_changes: manifestChanges,
    new_native_or_wasm: additions(before.native, after.native),
    new_executable_members: additions(before.executable, after.executable),
    new_static_signals: addedSignals(before, after),
    removed_static_signals: addedSignals(after, before),
    changed_files: changedFiles,
    archive_members: { old: before.members, new: after.members },
    interpretation: "Use these literal signals to prioritize source review.",
  };
}

export async function review(args: string[]) {
  try {
    const { positionals, values } = parseArgs({
      args,
      allowPositionals: true,
      options: {
        "old-integrity": { type: "string" },
        "new-integrity": { type: "string" },
      },
    });
    const [name, oldVersion, newVersion] = positionals;
    const oldHash = values["old-integrity"];
    const newHash = values["new-integrity"];
    if (
      positionals.length !== 3 ||
      !name ||
      !oldVersion ||
      !newVersion ||
      !oldHash ||
      !newHash
    )
      throw new Error(
        "Expected PACKAGE OLD_VERSION NEW_VERSION --old-integrity SRI --new-integrity SRI",
      );
    const before = inspect(
      await download(name, oldVersion),
      oldHash,
      name,
      oldVersion,
    );
    const after = inspect(
      await download(name, newVersion),
      newHash,
      name,
      newVersion,
    );
    return { status: "inspected", ...compare(before, after) };
  } catch (error) {
    return {
      status: "uninspected",
      reason: error instanceof Error ? error.message : String(error),
    };
  }
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  const result = await review(process.argv.slice(2));
  console.log(JSON.stringify(result, null, 2));
  if (result.status !== "inspected") process.exitCode = 1;
}
