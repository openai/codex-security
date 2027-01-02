import { basename } from "node:path";
import { isAlias, isMap, isScalar, parseDocument } from "yaml";
import { isRecord } from "../record.ts";
import type { TraceEntity, TraceEvidence } from "./types.ts";

const manifestNames = ["package.json", "Dockerfile", "Containerfile"];
export const dependencyManifestGlob = `{${manifestNames.join(",")}}`;
const dependencyMaps = [
  "dependencies",
  "optionalDependencies",
  "peerDependencies",
  "devDependencies",
];

export function isDependencyManifest(file: string): boolean {
  return manifestNames.includes(basename(file));
}

function dependsOn(
  from: TraceEntity,
  packageName: string,
  source: string,
  line: number,
): TraceEvidence {
  return {
    source,
    line,
    step: {
      from,
      relation: "depends_on",
      to: { kind: "package", name: packageName, scope: from.scope ?? source },
    },
  };
}

// JSON.parse has already verified the declaration. Locate its key without
// mistaking a similarly named script, nested key, or quoted text for it.
function declarationLine(contents: string, map: string, packageName: string) {
  const tokens = /"(?:[^"\\]|\\.)*"(?:\s*:)?|[{}[\]]/gu;
  let depth = 0;
  let inMap = false;
  let offset: number | undefined;
  for (const { 0: token, index } of contents.matchAll(tokens)) {
    if (token === "{" || token === "[") depth++;
    else if (token === "}" || token === "]") depth--;
    else if (depth <= 2 && token.endsWith(":")) {
      const key: unknown = JSON.parse(token.slice(0, -1));
      if (depth === 1) {
        inMap = key === map;
        // Like JSON.parse, take the last value for a duplicate key.
        if (inMap) offset = undefined;
      } else if (inMap && key === packageName) {
        offset = index;
      }
    }
  }
  return offset === undefined
    ? undefined
    : contents.slice(0, offset).split("\n").length;
}

function workspaceValue(
  workspace: ReturnType<typeof parseDocument>,
  path: readonly string[],
) {
  let node: unknown = workspace.contents;
  for (const key of path) {
    if (!isMap(node)) return undefined;
    node = node.get(key, true);
    if (isAlias(node)) node = node.resolve(workspace);
  }
  return isScalar(node) ? node.value : node;
}

// Yarn can resolve a bare tag as a directory. Check the first range term
// so a path like v8.js isn't mistaken for a version or wildcard.
const workspaceRange =
  /^(?:[*^~<>=]|v?\d+\.\d+\.\d+[-+]|(?:v?\d+|[xX])(?:\.(?:\d+|[xX*])){0,2}(?:$|[\s|]))/u;

function npmDeclaration(
  contents: string,
  file: string,
  packageName: string,
  readWorkspace?: () => string | undefined,
): TraceEvidence[] {
  let manifest: unknown;
  try {
    manifest = JSON.parse(contents.replace(/^\uFEFF/u, ""));
  } catch {
    return [];
  }
  if (!isRecord(manifest)) return [];
  // Resolve all catalog entries against the same workspace snapshot.
  let workspace: ReturnType<typeof parseDocument> | undefined;
  for (const name of dependencyMaps) {
    const map = manifest[name];
    if (!isRecord(map) || !Object.hasOwn(map, packageName)) continue;
    const request = map[packageName];
    if (typeof request !== "string") continue;
    let version = request.trim();
    if (version.startsWith("catalog:")) {
      workspace ??= parseDocument(readWorkspace?.() ?? "", {
        prettyErrors: false,
      });
      if (
        workspace.errors.length ||
        workspace.warnings.length ||
        (workspaceValue(workspace, ["catalog"]) != null &&
          workspaceValue(workspace, ["catalogs", "default"]) != null)
      )
        continue;
      const catalog = version.slice("catalog:".length).trim() || "default";
      let entry = workspaceValue(workspace, ["catalogs", catalog, packageName]);
      if (catalog === "default")
        entry ??= workspaceValue(workspace, ["catalog", packageName]);
      if (typeof entry !== "string") continue;
      version = entry.trim();
    }
    if (version.startsWith("workspace:")) {
      let range = version.slice("workspace:".length);
      if (range.startsWith(packageName + "@"))
        range = range.slice(packageName.length + 1);
      range = range.trimStart();
      // pnpm treats an omitted range as "*".
      if (range.includes("@") || (range && !workspaceRange.test(range)))
        continue;
      version = range;
    }
    // Aliases, paths, tarballs and URLs can name a different package.
    if (/[:/\\]|^\.{1,2}$|\.(?:tgz|tar(?:\.gz)?)$/iu.test(version)) continue;
    const line = declarationLine(contents, name, packageName);
    if (line !== undefined)
      return [dependsOn({ kind: "file", name: file }, packageName, file, line)];
  }
  return [];
}

// Both managers accept literal names such as g++. Alpine also publishes R.
const aptName = /^[a-z0-9](?:[a-z0-9.+_-]*[a-z0-9+])?$/;
const apkName = new RegExp(aptName, "i");
const aptFlags = ["-y", "--yes", "--assume-yes", "--no-install-recommends"];
const apkFlags = ["--no-cache"];

// Only recognize a shell-form RUN with a literal package list. Options with
// operands, substitutions and shell control flow need a different analysis.
function installsPackage(command: string[], packageName: string) {
  const apt = command[0] === "apt-get";
  if (!apt && command[0] !== "apk") return false;
  const flags = apt ? aptFlags : apkFlags;
  let index = 1;
  while (flags.includes(command[index])) index++;
  if (command[index] !== (apt ? "install" : "add")) return false;
  index++;
  while (flags.includes(command[index])) index++;

  const literal = apt ? aptName : apkName;
  let found = false;
  for (; index < command.length; index++) {
    const operand = command[index];
    if (operand.endsWith("-")) return false;
    // Both managers accept name=version. A version may end in a wildcard.
    const name = operand.replace(/=[A-Za-z0-9][A-Za-z0-9.+~:_-]*\*?$/u, "");
    if (!literal.test(name)) return false;
    if (name === packageName) found = true;
  }
  return found;
}

const officialDockerfileSyntax =
  /^#\s*syntax\s*=\s*docker\/dockerfile:1(?:\.\d+){0,2}(?:@sha256:[0-9a-f]{64})?$/iu;

function buildDeclarations(
  contents: string,
  file: string,
  packageName: string,
): TraceEvidence[] {
  const evidence: TraceEvidence[] = [];
  let stage: TraceEntity | undefined;
  for (const [index, raw] of contents.split("\n").entries()) {
    const line = raw.trim();
    // Alternate frontends, escape characters, continued instructions and
    // heredoc bodies can change which physical lines are instructions.
    if (officialDockerfileSyntax.test(line)) continue;
    if (/^#\s*(?:syntax|escape)\s*=/iu.test(line)) break;
    if (!line || line.startsWith("#")) continue;
    if (line.includes("<<") || line.endsWith("\\") || /^SHELL\b/iu.test(line))
      break;
    const [word, ...args] = line.split(/[ \t]+/u);
    const instruction = word.toUpperCase();
    if (instruction === "FROM") {
      // Flags are case-sensitive. Quotes and escapes must not consume the image.
      if (/^--platform=(["']?)[^"'\\\s]+\1$/u.test(args[0])) args.shift();
      const from =
        /^[a-z0-9][a-z0-9._:/@-]*(?: AS ([a-z][a-z0-9._-]*))?$/iu.exec(
          args.join(" "),
        );
      stage = from
        ? {
            kind: "build",
            name: from[1] ? `stage ${from[1]}` : `stage at line ${index + 1}`,
            scope: `${file}#FROM line ${index + 1}`,
          }
        : undefined;
    } else if (instruction === "RUN") {
      if (stage && installsPackage(args, packageName)) {
        evidence.push(dependsOn(stage, packageName, file, index + 1));
        // Repeated installs in a stage declare the same dependency.
        stage = undefined;
      }
    } else if (
      !/^(?:ADD|ARG|CMD|COPY|ENTRYPOINT|ENV|EXPOSE|HEALTHCHECK|LABEL|MAINTAINER|ONBUILD|STOPSIGNAL|USER|VOLUME|WORKDIR)$/u.test(
        instruction,
      )
    ) {
      // For example, do not treat a recipe embedded in Markdown as a build.
      break;
    }
  }
  return evidence;
}

export function dependencyEvidence(
  contents: string,
  file: string,
  packageName: string,
  readWorkspace?: () => string | undefined,
): TraceEvidence[] {
  if (!isDependencyManifest(file)) return [];
  return basename(file) === "package.json"
    ? npmDeclaration(contents, file, packageName, readWorkspace)
    : buildDeclarations(contents, file, packageName);
}
