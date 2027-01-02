import { isDeepStrictEqual } from "node:util";
import { CodexSecurityError } from "./errors.js";
import type { ExternalFindings } from "./external-findings.js";
import { validateExternalEvidence } from "./external-import-contract.js";
import type { ExternalFindingEvidence } from "./external-import-models.js";
import { asRecord, canonicalJson } from "./record.js";
import { SCAN_SEVERITIES } from "./scan-settings.js";
import {
  array,
  exclusionReason,
  manifestPath,
  optionalArray,
  parsePackageUrl,
  record,
  repositoryFilePath,
  requiredText,
  scannerJsonReader,
  scannerSeverity,
  stableId,
  strings,
  text,
} from "./scanner-import.js";
import { nameSeparator, pythonName } from "./validation/package.js";

export const grypeReportFormat = "grype-scan/v1";

// Syft PackageURLType aliases. Generic PURLs cannot identify a registry.
const registries = new Map([
  ["dart-pub", "pub"],
  ["dotnet", "nuget"],
  ["erlang-otp", "otp"],
  ["github-action", "github"],
  ["github-action-workflow", "github"],
  ["go-module", "golang"],
  ["java-archive", "maven"],
  ["jenkins-plugin", "maven"],
  ["lua-rocks", "luarocks"],
  ["php-composer", "composer"],
  ["php-pear", "pear"],
  ["php-pecl", "pear"],
  ["pod", "cocoapods"],
  ["python", "pypi"],
  ["r-package", "cran"],
  ["rust-crate", "cargo"],
]);
const windowsPath = /^(?:[a-z]:[\\/]|\\\\|\/\/[^/]+\/+[^/])/iu;
const javaBoundary = /!\/|:(?![\\/])/gu;
const memberBoundary = /!\//gu;

// Syft can report an extended-length path alongside an ordinary drive or
// UNC name. Strip only these two prefixes, before identifying the root.
function nativePath(path: string, windows: boolean) {
  if (!windows) return path;
  return path
    .replaceAll("\\", "/")
    .replace(/^\/\/\?\/(?=[a-z]:\/)/iu, "")
    .replace(/^\/\/\?\/UNC\/(?=[^/]+\/[^/]+)/iu, "//");
}

function windowsLocation(value: unknown) {
  const { path, accessPath, fullPath } = record(value, "Grype location");
  return [path, accessPath, fullPath].some((p) =>
    windowsPath.test(text(p) ?? ""),
  );
}

// Keep UNC roots and never collapse parent steps across a possible symlink.
function filesystemPath(path: string) {
  const prefix = path.startsWith("//") ? "//" : path.startsWith("/") ? "/" : "";
  const parts = path.split("/").filter((p) => p && p !== ".");
  const trailing = parts.length && path.endsWith("/") ? "/" : "";
  return prefix + parts.join("/") + trailing;
}

// Backslashes left after Windows normalization are literal POSIX characters.
function relative(path: string) {
  return path.includes("\\") ? null : repositoryFilePath(path);
}

// Archive ownership and occurrence identity use the same drive or UNC root.
function rootKey(path: string, windows: boolean) {
  if (!windows) return path;
  if (path.startsWith("//"))
    return path.replace(/^\/\/[^/]+\/[^/]+(?=\/)/u, (root) =>
      root.toLowerCase(),
    );
  return /^[a-z]:\//u.test(path)
    ? path[0]!.toUpperCase() + path.slice(1)
    : path;
}

function archiveBoundary(path: string, end: number, java = true) {
  return (
    !path[end] || (java && path[end] === ":") || path.startsWith("!/", end)
  );
}

function namesArchive(path: string, outer: string, java = true) {
  return path.startsWith(outer) && archiveBoundary(path, outer.length, java);
}

// A relative outer can itself contain "!/", but it must begin before
// the first possible member to avoid matching a file inside another archive.
function relativeArchiveEnd(path: string, outer: string, first: number) {
  if (first < 0) return 0;
  const parent = "/" + outer;
  const start = path.lastIndexOf(parent, first);
  if (start < 0) return 0;
  const end = start + parent.length;
  return archiveBoundary(path, end) ? end : 0;
}

// Find the longest relative metadata prefix ending at an absolute filename.
// KMP failure links avoid rescanning prefixes at every literal "!/" in a
// filename. Only the portion that fits in the outer name can match.
function suffixEnd(path: string, outer: string) {
  const prefix = "/" + path.slice(0, outer.length - 1);
  const fallback = new Uint32Array(prefix.length);
  function advance(length: number, char: string) {
    while (length && prefix[length] !== char) length = fallback[length - 1]!;
    return length + Number(prefix[length] === char);
  }
  for (let i = 1; i < prefix.length; i++)
    fallback[i] = advance(fallback[i - 1]!, prefix[i]!);
  let length = 0;
  for (let i = 0; i < outer.length; i++) length = advance(length, outer[i]!);
  while (length > 1) {
    const end = length - 1;
    if (archiveBoundary(path, end)) return end;
    length = fallback[length - 1]!;
  }
  return 0;
}

// Only a repository-relative name can identify a virtual path's owner.
// A native full path can instead shorten a known file outside the checkout.
function relativeVirtualEnd(path: string, outer: string) {
  const end = suffixEnd(path, outer);
  return end && relative(path.slice(0, end)) ? end : 0;
}

// A spelling can identify only one target. Undefined is unseen, null is ambiguous.
function uniqueAlias(previous: string | null | undefined, key: string) {
  return previous === undefined || previous === key ? key : null;
}

function parseSource(source: unknown) {
  const { type, target } = asRecord(source) ?? {};
  const directory = type === "directory";
  const local = directory || type === "file";
  let root = local ? (text(target) ?? "") : "";
  const windows = windowsPath.test(root);
  const absoluteRoot = windows || root.startsWith("/");
  root = filesystemPath(nativePath(root, windows));
  const checkout = directory && absoluteRoot;
  const fileTarget =
    type === "file" && absoluteRoot ? rootKey(root, windows) : "";
  const id = type === "image" && asRecord(target)?.["imageID"];
  const imageID =
    typeof id === "string" && id.length <= "sha256:".length + 64 ? id : null;
  // Windows roots are case-insensitive. Preserve filename and member spelling.
  const prefix = checkout ? root.replace(/\/?$/u, "/") : "";
  const folded = windows ? prefix.toLowerCase().split("/").slice(0, -1) : [];
  function unroot(name: string) {
    if (name.startsWith(prefix)) return name.slice(prefix.length);
    // Lowercasing can change the length. Slice only at original separators.
    let start = 0;
    for (const part of folded) {
      const end = name.indexOf("/", start);
      if (end < 0 || name.slice(start, end).toLowerCase() !== part) return name;
      start = end + 1;
    }
    return name.slice(start);
  }

  // Normalize only the filesystem part of a path. A known outer filename can
  // contain literal archive markers. Count those in the same spelling used
  // for matching, then take the member verbatim from the original name.
  function splitArchive(
    value: unknown,
    windowsNames: boolean,
    boundary: RegExp,
    known: string[],
  ) {
    const original = text(value) ?? "";
    const name = nativePath(original, windowsNames);
    if (!local) return { name };
    const clean = filesystemPath(name);
    if (name.search(boundary) < 0) return { name: clean };

    const localName = unroot(clean);
    const key = rootKey(localName, windowsNames);
    const absolute = windowsPath.test(key) || key.startsWith("/");
    const first = key.search(boundary);
    let longest = 0;
    for (const outer of known) {
      if (!outer) continue;
      const parent = rootKey(outer, windowsNames);
      if (namesArchive(key, parent)) longest = Math.max(longest, parent.length);
      else if (namesArchive(key, "/" + parent))
        longest = Math.max(longest, parent.length + 1);
      else if (!checkout) {
        const rooted = windowsPath.test(parent) || parent.startsWith("/");
        if (rooted && !absolute)
          longest = Math.max(longest, relativeVirtualEnd(key, parent));
        if (!rooted && absolute)
          longest = Math.max(longest, relativeArchiveEnd(key, parent, first));
      }
    }
    const outer =
      clean.slice(0, clean.length - localName.length) + key.slice(0, longest);
    const literals = outer.match(boundary)?.length ?? 0;
    const marker = name.matchAll(boundary).drop(literals).next().value;
    const end = marker?.index ?? name.length;
    // Windows namespace removal can shorten the outer path. The suffix
    // length stays the same, including any literal member backslashes.
    const offset = original.length - name.length;
    const member = marker
      ? marker[0] + original.slice(offset + end + marker[0].length)
      : "";
    return {
      name: filesystemPath(name.slice(0, end)) + member,
      member: longest ? member : undefined,
    };
  }

  function location(
    value: unknown,
    java: boolean,
    windowsNames: boolean,
    declaredFile: string | null,
    metadata: string,
    virtual: string,
  ) {
    const { path, accessPath, fullPath } = record(value, "Grype location");
    const physical = nativePath(text(path) ?? "", windowsNames);
    let raw = unroot(local ? filesystemPath(physical) : physical);
    const boundary = java ? javaBoundary : memberBoundary;
    const known = [raw, declaredFile ?? ""];
    const { name: fullName, member: fullMember } = splitArchive(
      fullPath,
      windowsNames,
      boundary,
      known,
    );
    const full = unroot(fullName);
    const accessParts = splitArchive(accessPath, windowsNames, boundary, known);
    let access = accessParts.name;
    // Drive and UNC paths are absolute, even for symlinks. A single "/"
    // may be scan-relative, so strip it only with resolved-path evidence.
    const resolved = checkout && relative(raw);
    const scanRelative = resolved && namesArchive(access, "/" + resolved, java);
    if (windows && windowsPath.test(access)) access = unroot(access);
    else if (resolved && !scanRelative) {
      const unrooted = unroot(access);
      if (namesArchive(unrooted, resolved)) access = unrooted;
    }
    const suffixOf = archivePaths(raw, access, java, windowsNames);
    const member = fullMember ?? suffixOf(full);
    const fullOuter = full.slice(0, full.length - member.length);
    // For a Unix symlink, the resolved path can be outside the checkout.
    // The full name can independently confirm the access path's outer file.
    if (
      full !== fullName &&
      fullOuter &&
      !scanRelative &&
      namesArchive(unroot(access), fullOuter)
    )
      access = unroot(access);
    // Java metadata can prove the complete chain when a renamed alias
    // or a nested member repeats the name of the parent archive.
    if (
      virtual &&
      fullMember &&
      accessParts.member === undefined &&
      access.includes(fullMember + "!/")
    ) {
      const chain = splitArchive(virtual, windowsNames, javaBoundary, [
        raw,
      ]).member;
      if (chain?.startsWith(fullMember + "!/") && access.endsWith(chain))
        accessParts.member = chain;
    }
    const tail = scanRelative
      ? access.slice(resolved.length + 1)
      : (accessParts.member ?? suffixOf(access, member, full));
    // Without accessPath, fullPath can name the symlink's outer file.
    let file = access
      ? access.slice(0, access.length - tail.length)
      : fullOuter;
    // Rooted Java metadata can also confirm an absolute access path,
    // unless another location field proves a repeated checkout folder.
    if (
      checkout &&
      access &&
      (!resolved || file !== "/" + resolved) &&
      file !== "/" + fullOuter &&
      namesArchive(metadata, file)
    )
      file = unroot(file);
    // Only a full path under the declared checkout proves a repository
    // location. A leading slash on accessPath can be scan-relative.
    const candidate = access
      ? file.replace(/^\//u, "")
      : full !== fullName &&
          !(resolved && namesArchive(fullName, "/" + resolved))
        ? file
        : "";
    // A colon at the root can introduce a URI or SCP address instead of a Java member.
    const ambiguous =
      (access ? tail : member).startsWith(":") &&
      !candidate.includes("/") &&
      !/^[^@]+\.(?:jar|war|ear|zip)$/iu.test(candidate);
    const checkoutPath =
      directory && ((!ambiguous && relative(candidate)) || relative(raw));
    raw = rootKey(raw, windowsNames);
    file = rootKey(file, windowsNames);
    const outer = checkoutPath || raw || file;
    if (!outer) return;
    const entry = extendMember(member, tail, java);
    return { path: checkoutPath, outer, raw: raw || outer, file, entry };
  }
  function locations(
    values: unknown[],
    virtual: string,
    java: boolean,
    paths: Set<string>,
  ) {
    // With no absolute root, a drive or UNC path establishes the syntax
    // for this artifact. Other matches may be excluded or replayed alone.
    const windowsNames =
      windows ||
      (local &&
        !absoluteRoot &&
        (windowsPath.test(virtual) || values.some(windowsLocation)));
    const file =
      type === "file"
        ? fileTarget || relative(filesystemPath(nativePath(root, windowsNames)))
        : null;
    const metadata = filesystemPath(nativePath(virtual, windowsNames));
    const rows = values
      .map((value) =>
        location(value, java, windowsNames, file, metadata, virtual),
      )
      .filter((v) => v !== undefined);
    // A file scan supplies its own outer path, even in a sparse SBOM.
    if (file && !rows.length)
      rows.push({ path: false, outer: file, raw: file, file, entry: "" });
    if (directory) {
      // Checkout aliases of the same resolved file share an archive.
      // Keep each location, but expand a shared virtual member only once.
      const aliases = new Map<string, string>();
      for (const row of rows) {
        if (!row.path) continue;
        paths.add(row.path);
        const previous = aliases.get(row.raw);
        if (!previous || row.outer < previous) aliases.set(row.raw, row.outer);
      }
      for (const row of rows) row.outer = aliases.get(row.raw) ?? row.outer;
    }
    let alias: string | null | undefined;
    if (file) {
      // The complete relative name must match exactly one absolute file
      // (or vice versa). Bind aliases before comparing archive owners.
      for (const row of rows) {
        for (const key of [row.outer, row.file]) {
          if (key.includes("\0") || key.split("/").includes("..")) continue;
          if (fileTarget) {
            const suffix = relative(key);
            if (suffix && fileTarget.endsWith("/" + suffix))
              alias = uniqueAlias(alias, key);
          } else if (
            (key.startsWith("/") || windowsPath.test(key)) &&
            key.endsWith("/" + file)
          )
            alias = uniqueAlias(alias, key);
        }
      }
      let linked: string | null | undefined;
      const conflicts = new Set<string>();
      for (const { outer: key, file: access } of rows) {
        if (!access || access === key || key === file || key.includes("\0"))
          continue;
        if (access !== file && access !== alias) conflicts.add(key);
        else if (key !== alias) linked = uniqueAlias(linked, key);
      }
      for (const row of rows)
        if (
          (row.outer === alias || row.outer === linked) &&
          !conflicts.has(row.outer)
        )
          row.outer = file;
    }
    if (!virtual) return { rows, unresolved: null };
    function name(s: string) {
      const unc = windowsNames && s.startsWith("//");
      return rootKey(unc ? s : s.replace(/^\.?\//u, ""), windowsNames);
    }
    const known = rows.flatMap((row) => [row.outer, row.raw, row.file]);
    const full = unroot(
      splitArchive(virtual, windowsNames, javaBoundary, known).name,
    );
    const path = name(full);
    // A virtual path still distinguishes installations when the locations
    // can't prove its owner. Never project it as a checkout file.
    const unbound = { rows, unresolved: rootKey(full, windowsNames) };
    const absolute =
      windowsPath.test(virtual) ||
      virtual.startsWith("/") ||
      (windowsNames && virtual.startsWith("\\"));
    // Java metadata names one archive. Resolve the longest complete outer
    // name (which may itself contain !/) before expanding the member once.
    let owner: string | undefined;
    let boundary = 0;
    for (const row of rows) {
      for (const alias of [row.outer, row.raw, row.file]) {
        const parent = name(alias);
        const end = parent.length;
        if (!end || end < boundary || !namesArchive(path, parent)) continue;
        // Ties between distinct outer files are ambiguous.
        if (end > boundary) owner = row.outer;
        else if (owner !== row.outer) owner = undefined;
        boundary = end;
      }
    }
    // Without a checkout root, relative Java metadata can identify one
    // absolute outer file, but cannot prove its repository location.
    if (
      !boundary &&
      !absolute &&
      (fileTarget || (directory && !absoluteRoot))
    ) {
      const outers = new Set(rows.map((row) => row.outer));
      if (fileTarget && (outers.size !== 1 || !outers.has(fileTarget)))
        return unbound;
      for (const outer of outers) {
        if (!outer.startsWith("/") && !windowsPath.test(outer)) continue;
        const end = relativeVirtualEnd(path, outer);
        if (!end) continue;
        if (owner) return unbound;
        owner = outer;
        boundary = end;
      }
    }
    // With no absolute target, match a complete relative outer path before
    // the first member.
    if (!boundary && local && !absoluteRoot && absolute) {
      const first = path.search(javaBoundary);
      if (first < 0) return unbound;
      for (const row of rows) {
        const outer = directory ? row.path : relative(row.outer);
        if (!outer) continue;
        // An observed absolute spelling outranks a suffix from another root.
        if (outer === file && alias !== undefined) continue;
        const end = relativeArchiveEnd(path, name(outer), first);
        if (!end || end === path.length) continue;
        if (owner && owner !== row.outer) return unbound;
        owner = row.outer;
        boundary = end;
      }
    }
    if (!owner) return unbound;
    // Redundant outer rows and known parents describe the same member.
    // Keep unrelated siblings, and interpret legacy separators only after
    // the longest known prefix (which can contain a literal colon).
    const tail = path.slice(boundary);
    if (!tail) return { rows, unresolved: null };
    const others: { outer: string; entry: string }[] = [];
    let best = { parent: "", end: 0 };
    for (const row of rows) {
      const prefix = row.outer === owner && memberPrefix(row.entry, tail, java);
      if (!prefix) {
        others.push(row);
        continue;
      }
      // A legacy spelling can match different modern parents. Do not
      // choose between a literal colon and a nested archive by row order.
      const [shorter, longer] =
        prefix.end > best.end ? [best, prefix] : [prefix, best];
      if (
        shorter.parent !== longer.parent &&
        !longer.parent.startsWith(shorter.parent + "!/")
      )
        return unbound;
      best = longer;
    }
    if (others.length === rows.length) return unbound;
    const entry = best.parent + modernMember(tail.slice(best.end));
    others.push({ outer: owner, entry });
    return { rows: others, unresolved: null };
  }
  return { imageID, locations };
}

// Keep legacy spelling until metadata has a chance to disambiguate it.
function extendMember(member: string, tail: string, java: boolean) {
  if (!member || !tail || member === tail) return member || tail;
  if (java && !member.includes("!/") && namesArchive(tail, member)) return tail;
  const prefix = memberPrefix(member, tail, java);
  return prefix ? prefix.parent + modernMember(tail.slice(prefix.end)) : member;
}

// Match a known parent before converting the remaining legacy suffix.
// A colon after a modern delimiter in either spelling can be literal.
function memberPrefix(entry: string, tail: string, java: boolean) {
  if (namesArchive(tail, entry, java))
    return { parent: modernMember(entry), end: entry.length };
  if (!java || !(entry.startsWith(":") || tail.startsWith(":"))) return;
  let end = 0;
  let parent = "";
  let modernEntry = false;
  let modernTail = false;
  for (const part of entry.split(/(!\/|:)/u)) {
    if (part !== "!/" && part !== ":") {
      if (!tail.startsWith(part, end)) return;
      parent += part;
      end += part.length;
      continue;
    }
    const next = tail.startsWith("!/", end) ? "!/" : tail[end];
    if (next !== "!/" && next !== ":") return;
    if (part !== next && (part === ":" ? modernEntry : modernTail)) return;
    modernEntry ||= part === "!/";
    modernTail ||= next === "!/";
    parent += part === next && (modernEntry || modernTail) ? part : "!/";
    end += next.length;
  }
  if (archiveBoundary(tail, end)) return { parent, end };
}

type Source = ReturnType<typeof parseSource>;

function parseMatch(value: unknown, source: Source) {
  const match = record(value, "Grype match");
  const vulnerability = record(match["vulnerability"], "Grype vulnerability");
  const advisory = requiredText(vulnerability["id"], "Grype vulnerability id");

  const artifact = record(match["artifact"], "Grype artifact");
  const { pkg, members, locations, arch, unresolved } = parseArtifact(
    artifact,
    source,
  );
  const registry = pkg.ecosystem;
  const fixed_versions = strings(asRecord(vulnerability["fix"])?.["versions"]);
  let name = pkg.name;
  if (registry === "pypi") name = pythonName(name);
  if (registry === "nuget" || registry === "github") name = name.toLowerCase();
  const identity = [registry, advisory, name, members];
  if (arch) identity.push(arch);
  if (unresolved) identity.push(["virtualPath", unresolved]);
  const aliases = new Set([advisory]);
  const related = match["relatedVulnerabilities"] ?? [];
  for (const row of array(related, "Grype advisories")) {
    const id = text(record(row, "Grype advisory")["id"]);
    if (id) aliases.add(id);
  }
  let severity = text(vulnerability["severity"])?.toLowerCase();
  if (severity === "negligible") severity = "informational";
  const links = strings(vulnerability["urls"]);
  links.unshift(text(vulnerability["dataSource"]) ?? "");
  const authority = /^https?:\/\/[^/\\@?#]+(?:[/?#]|$)/iu;
  const url = links.find((url) => authority.test(url) && URL.canParse(url));
  const { imageID } = source;
  const image = imageID !== null && {
    source: { type: "image", target: { imageID } },
  };
  return {
    id: stableId("grype", identity),
    evidence: {
      title: `${advisory} in ${pkg.name}`,
      severity: scannerSeverity(severity),
      description: text(vulnerability["description"]),
      url: url ?? null,
      locations,
      advisory_ids: [...aliases],
      packages: [{ ...pkg, fixed_versions }],
      source_data: { format: grypeReportFormat, match, ...image },
    } satisfies ExternalFindingEvidence,
  };
}

// A Syft name can include the checkout, a drive, or a symlink alias.
function archivePaths(
  raw: string,
  access: string,
  java: boolean,
  windows: boolean,
) {
  const nameOf = (path: string) =>
    "/" + rootKey(path, windows).replace(/^(?:\.?\/)?(?:[a-z]:\/?)?/iu, "");
  const resolved = nameOf(raw);
  const alias = access && nameOf(access);
  const literal = raw && (!alias || alias.startsWith(resolved));
  const separator = java ? javaBoundary : memberBoundary;
  return (path: string, member = "", full = "") => {
    if (!path) return "";
    const name = nameOf(path);
    const first = name.search(separator);
    if (first < 0) return "";
    // The literal outer filename may end in the same bytes as the member.
    if (resolved.endsWith(name)) return "";
    if (!literal && member) {
      // Anchor the full member chain, even when access uses a directory alias.
      const sameTail = name.endsWith(member);
      if (sameTail && resolved.endsWith(name.slice(0, -member.length)))
        return member;
      const parent = sameTail ? member : member + "!/";
      const outer = nameOf(full).slice(0, -member.length);
      if (namesArchive(name, outer)) return name.slice(outer.length);
      for (const prefix of [outer, outer.slice(outer.lastIndexOf("/"))]) {
        const start = name.indexOf(prefix + parent);
        if (start >= 0) return name.slice(start + prefix.length);
      }
      if (sameTail) return member;
      // An alias can rename the file itself, even below a literal "!/".
      const start = name.indexOf(parent);
      if (start >= 0) return name.slice(start);
    }
    // The checkout can contain a literal "!/", or the full name can
    // omit the resolved root (including in an image with no checkout).
    if (literal || resolved.search(separator) >= 0) {
      const start = name.indexOf(resolved);
      const end =
        start >= 0
          ? start + resolved.length
          : 1 + suffixEnd(name.slice(1), resolved);
      if (end > 1 && archiveBoundary(name, end, java)) return name.slice(end);
    }
    // A colon before !/ is a member boundary only after a known outer name.
    const outer = name.slice(0, first);
    const known =
      resolved.endsWith(outer) || outer.endsWith(resolved) || outer === alias;
    const modern = name.indexOf("!/");
    return name.slice(modern > first && !known ? modern : first);
  };
}

// A modern member can contain a literal colon. Convert only the legacy prefix.
function modernMember(suffix: string) {
  return suffix.replace(/^:.*?(?=!\/|$)/su, (legacy) =>
    legacy.replaceAll(":", "!/"),
  );
}

function parseArtifact(artifact: Record<string, unknown>, source: Source) {
  const paths = new Set<string>();
  const members = new Set<string>();
  const metadata = asRecord(artifact["metadata"]);
  const group = text(metadata?.["pomGroupID"]);
  const artifactId = text(metadata?.["pomArtifactID"]);
  const maven = group && artifactId ? group + ":" + artifactId : null;
  // Syft appended Maven coordinates for shaded packages.
  let virtual = text(metadata?.["virtualPath"]) ?? "";
  const shaded = [maven, artifactId].find(
    (id) => id && virtual.endsWith(":" + id),
  );
  if (shaded) virtual = virtual.slice(0, -shaded.length - 1);
  const java = artifact["type"] === "java-archive" || !!virtual;
  const artifactName = requiredText(artifact["name"], "Grype artifact name");
  // Binary metadata can include bytes past a NUL terminator.
  const installed = text(artifact["version"]);
  const version = installed?.includes("\0") ? null : installed;
  const purl = text(artifact["purl"]) ?? "";
  const coordinate = parsePackageUrl(purl);
  const type = text(artifact["type"]) ?? text(artifact["language"]);
  const native = maven ? "maven" : type;
  // A generic URL may add a vendor namespace. Keep both parts of the
  // native coordinate together so optional PURLs don't split occurrences.
  const identity =
    native && coordinate?.ecosystem === "generic" ? undefined : coordinate;
  const key = (identity?.ecosystem ?? native)?.toLowerCase() ?? null;
  const registry = key && (registries.get(key) ?? key);
  const locationId = installationKey(artifactName, version, registry);
  const all = array(artifact["locations"] ?? [], "Grype locations");
  const { rows, unresolved } = source.locations(all, virtual, java, paths);
  const aliases = new Set(paths);
  for (const { outer, entry } of rows) {
    aliases.delete(outer);
    const archive = locationId(outer);
    const chain =
      entry && modernMember(entry).split("!/").map(locationId).join("!/");
    members.add(chain ? archive + "\0" + chain : archive);
  }
  for (const alias of aliases) members.add(locationId(alias));
  const manifests = [...paths].filter(manifestPath);
  return {
    pkg: {
      name: identity?.name ?? maven ?? artifactName,
      ecosystem: registry,
      installed_version: version,
      manifest_path: manifests.length === 1 ? manifests[0]! : null,
    },
    // Grype derives architecture from native metadata before consulting the PURL.
    arch:
      text(artifact["architecture"]) ??
      text(metadata?.["architecture"]) ??
      (coordinate && text(URL.parse(purl)?.searchParams.get("arch"))),
    locations: [...paths].sort().map((path) => ({ path, line: null })),
    members: [...members].sort(),
    unresolved,
  };
}

// Ignore version changes in the package's own filename or Python metadata directory.
function installationKey(
  pkg: string,
  version: string | null,
  type: string | null,
) {
  const python = type === "pypi";
  const name = pythonName(pkg);
  const separator = nameSeparator("PyPI")!;
  const separators = name.split("-").length - 1;
  const marker = "-" + version;
  const nugetStem = (pkg + "." + version).toLowerCase();
  return (path: string) => {
    if (path.includes("\0")) throw new Error("Grype paths cannot contain NUL.");
    const parts = path.split("/");
    const file = parts.length - 1;
    // A metadata directory owns its descendants, even versioned filenames.
    const info = /\.(?:dist|egg)-info$/u;
    const metadata =
      python || !type
        ? parts.findLastIndex((s, i) => i < file && info.test(s))
        : -1;
    const egg = python && parts[metadata]?.match(/^(.+)\.egg-info$/u);
    if (egg && pythonName(egg[1]!) === name)
      return [...parts.slice(0, metadata), name + ".egg-info"].join("/");
    if (!version) return path;
    for (const [index, tail] of [
      [metadata, /^(?:-py\d[\d.]*)?\.(?:dist|egg)-info$/u],
      [file, /^(?:$|-|\.\D)/u],
    ] as const) {
      const part = parts[index];
      if (!part) continue;
      // Skip separators inside the package name and check just one version boundary.
      const [boundary] = part.matchAll(separator).drop(separators);
      if (!boundary || !part.startsWith(marker, boundary.index)) continue;
      const prefix = part.slice(0, boundary.index);
      if (pythonName(prefix) !== name) continue;
      const end = part.slice(boundary.index + marker.length);
      if (!tail.test(end)) continue;
      // Keep versioned and literal unversioned installations distinct.
      parts[index] = (index === file ? prefix : name) + "\0" + end;
      return parts.slice(0, index + 1).join("/");
    }
    // NuGet archives use <id>.<version> with a case-insensitive package ID.
    const nuget = /\.(?:symbols\.nupkg|s?nupkg)$/iu.exec(path);
    if (!nuget) return path;
    const stem = path.slice(path.lastIndexOf("/") + 1, nuget.index);
    return stem.toLowerCase() === nugetStem
      ? path.slice(0, nuget.index - version.length) + "\0" + nuget[0]
      : path;
  };
}

type Evidence = ReturnType<typeof parseMatch>["evidence"];
const severityOrder = [...SCAN_SEVERITIES, "unknown"];

function combine(matches: Evidence[]) {
  if (matches.length === 1) return matches[0]!;
  // Rank by severity then break ties deterministically across reordered exports.
  const byRank = Map.groupBy(matches, (row) => {
    const rank = severityOrder.indexOf(row.severity);
    const version = row.packages[0]!.installed_version;
    return canonicalJson([rank, version, row.source_data.match]);
  });
  const rows = [...byRank.keys()].sort().flatMap((key) => byRank.get(key)!);
  const packages = rows.flatMap((row) => row.packages);
  const unique = new Map(packages.map((pkg) => [JSON.stringify(pkg), pkg]));
  const first = rows[0]!;
  const paths = rows.flatMap((row) => row.locations.map(({ path }) => path));
  return {
    ...first,
    locations: [...new Set(paths)].sort().map((path) => ({ path, line: null })),
    advisory_ids: [...new Set(rows.flatMap((row) => row.advisory_ids))],
    packages: [...unique.values()],
    source_data: {
      ...first.source_data,
      additional_matches: rows.slice(1).map((row) => row.source_data.match),
    },
  };
}

/** Import native `grype -o json` SCA matches as dependency findings. Grype
 * records no source-control URL, so findings bind to the selected local checkout. */
export function normalizeGrypeFindings(input: unknown): ExternalFindings {
  const document = record(input, "Grype report");
  const matches = array(document["matches"], "Grype matches");
  const version = text(asRecord(document["descriptor"])?.["version"]);
  const source = structuredClone(asRecord(document["source"]));
  const context = parseSource(source);
  const excluded: ExternalFindings["excluded"] = [];
  const groups = new Map<string, Evidence[]>();
  for (const [index, match] of matches.entries()) {
    let id: string | null = null;
    try {
      const row = parseMatch(structuredClone(match), context);
      id = row.id;
      validateExternalEvidence(row.evidence, "local");
      const group = groups.get(id);
      if (group) group.push(row.evidence);
      else groups.set(id, [row.evidence]);
    } catch (error) {
      excluded.push({
        position: index + 1,
        source_finding_id: id,
        reason: exclusionReason(error),
      });
    }
  }
  return {
    read: matches.length,
    findings: Array.from(groups, ([id, rows]) => ({
      source_finding_id: id,
      evidence: combine(rows),
    })),
    excluded,
    report: {
      format: grypeReportFormat,
      ...(version && { grype_version: version }),
      native_match_count: matches.length,
      ...(source && { source }),
    },
  };
}

// Custom parsers can use the Grype provider name. A native preview must
// retain every occurrence ID, even when a finding has just one match.
export function groupedGrypeMatches(input: ExternalFindings) {
  const { read, report, findings } = input;
  if (report?.["format"] !== grypeReportFormat) {
    for (const { evidence } of findings)
      if (evidence.source_data?.["format"] === grypeReportFormat)
        throw new CodexSecurityError("Missing original Grype report header.");
    return 0;
  }
  if (report["native_match_count"] !== read)
    throw new CodexSecurityError("Inconsistent Grype native match count.");
  const source = parseSource(report["source"]);
  let count = 0;
  for (const { source_finding_id, evidence } of findings) {
    const data = evidence.source_data;
    if (data?.["format"] !== grypeReportFormat)
      throw new CodexSecurityError("Missing retained Grype evidence.");
    const { match, additional_matches } = data;
    const extra = optionalArray(additional_matches, "Grype additional matches");
    const rows = [match, ...extra].map((native) => {
      const row = parseMatch(native, source);
      if (row.id !== source_finding_id)
        throw new CodexSecurityError(
          "Retained Grype matches must identify the same finding.",
        );
      validateExternalEvidence(row.evidence, "local");
      return row.evidence;
    });
    if (!isDeepStrictEqual(evidence, combine(rows)))
      throw new CodexSecurityError(
        "Grype evidence must match the retained native records.",
      );
    count += extra.length;
  }
  return count;
}

export const readGrypeFindings = scannerJsonReader(normalizeGrypeFindings);
