import { posix } from "node:path";
import { SaxesParser } from "saxes";
import type { PackagePin } from "./validation/package.js";
import { mavenRelease } from "./installed-maven.js";
import { compareMavenVersions } from "./validation/maven-version.js";

interface Element {
  name: string;
  text: string;
  children: Element[];
}

interface Project {
  path: string;
  group: string;
  artifact: string;
  version: string;
  packaging: string;
  modules: string[];
  parent: Element | undefined;
  properties: Map<string, string>;
  profileProperties: Set<string>;
  managed: Element[];
  dependencies: Element[];
}

const child = (element: Element | undefined, name: string) =>
  element?.children.find((entry) => entry.name === name);
const field = (element: Element | undefined, name: string) =>
  child(element, name)?.text.trim() ?? "";

export function parseProject(path: string, text: string): Project {
  const document: Element = { name: "", text: "", children: [] };
  const open = [document];
  const parser = new SaxesParser();
  parser.on("opentag", ({ name }) => {
    const element = { name, text: "", children: [] };
    open.at(-1)!.children.push(element);
    open.push(element);
  });
  const append = (value: string) => {
    open.at(-1)!.text += value;
  };
  parser.on("text", append);
  parser.on("cdata", append);
  parser.on("closetag", () => void open.pop());
  parser.write(text).close();

  const project = child(document, "project");
  if (!project) throw new Error("Expected a Maven project.");
  const parent = child(project, "parent");
  return {
    path,
    group: field(project, "groupId") || field(parent, "groupId"),
    artifact: field(project, "artifactId"),
    version: field(project, "version") || field(parent, "version"),
    packaging: field(project, "packaging") || "jar",
    modules:
      child(project, "modules")
        ?.children.filter(({ name }) => name === "module")
        .map(({ text }) => text.trim()) ?? [],
    parent,
    properties: new Map(
      child(project, "properties")?.children.map(({ name, text }) => [
        name,
        text.trim(),
      ]),
    ),
    profileProperties: new Set(
      child(project, "profiles")?.children.flatMap(
        (profile) =>
          child(profile, "properties")?.children.map(({ name }) => name) ?? [],
      ),
    ),
    managed:
      child(child(project, "dependencyManagement"), "dependencies")?.children ??
      [],
    dependencies: child(project, "dependencies")?.children ?? [],
  };
}

function relativeProject(
  projects: ReadonlyMap<string, Project>,
  from: string,
  relative: string | undefined,
) {
  if (!relative) return;
  const target = posix.join(
    posix.dirname(from),
    relative.replaceAll("\\", "/"),
  );
  return projects.get(target) ?? projects.get(posix.join(target, "pom.xml"));
}

const pinned = /^\[([^,[\]()]+)\]$/u;
function parentVersionMatches(version: string, wanted: string) {
  if (version === wanted) return true;
  const compare = (bound: string) =>
    version === bound ? 0 : compareMavenVersions(version, bound);
  const exact = pinned.exec(wanted)?.[1]?.trim();
  if (exact) return compare(exact) === 0;
  const range = /^(\[|\()([^,[\]()]*),([^,[\]()]*)(\]|\))$/u.exec(wanted);
  if (!range) return false;
  const [, opening, min, max, closing] = range;
  const lower = min!.trim() ? compare(min!.trim()) : 1;
  const upper = max!.trim() ? compare(max!.trim()) : -1;
  return (
    lower !== undefined &&
    upper !== undefined &&
    (lower > 0 || (lower === 0 && opening === "[")) &&
    (upper < 0 || (upper === 0 && closing === "]"))
  );
}

// Follow parents inside the checkout only. As in Maven, a file at the
// expected path is the parent only if its coordinates match.
function lineage(
  project: Project,
  projects: ReadonlyMap<string, Project>,
  unresolvedParents: Set<string>,
) {
  const chain = [project];
  for (;;) {
    const { path, parent } = chain.at(-1)!;
    if (!parent) return chain;
    const relative = child(parent, "relativePath")?.text.trim() ?? "../pom.xml";
    const next = relativeProject(projects, path, relative);
    const group = field(parent, "groupId");
    const artifact = field(parent, "artifactId");
    const version = field(parent, "version");
    if (
      !next ||
      chain.includes(next) ||
      next.group !== group ||
      next.artifact !== artifact ||
      !parentVersionMatches(next.version, version)
    ) {
      if (/^[[(]/u.test(version))
        unresolvedParents.add(`${group}:${artifact}@${version}`);
      return chain;
    }
    chain.push(next);
  }
}

const propertyLimit = 256;

// Expand properties with the values the child project sees. A property that
// is unknown or refers to itself leaves the whole value undefined.
function interpolator(chain: readonly Project[], nestedLimit = propertyLimit) {
  const [project] = chain;
  const values = new Map<string, string>();
  for (const { properties } of chain)
    for (const [name, value] of properties)
      if (!values.has(name)) values.set(name, value);
  const { group, artifact, version, parent } = project!;
  const completeLineage = !chain.at(-1)!.parent;
  for (const [name, value] of [
    ["groupId", group],
    ["artifactId", artifact],
    ["version", version],
    ["parent.groupId", field(parent, "groupId")],
    ["parent.artifactId", field(parent, "artifactId")],
    ["parent.version", field(parent, "version")],
  ] as const) {
    values.set("project." + name, value);
    values.set("pom." + name, value);
    // A property from an unread parent or an active profile could override
    // a bare coordinate. Only fall back when the checkout rules that out.
    if (
      completeLineage &&
      !values.has(name) &&
      !chain.some((pom) => pom.profileProperties.has(name))
    )
      values.set(name, value);
  }

  const expanded = new Map<string, string>();
  const reference = /\$\{([^{}]+)\}/gu;
  const frame = (name: string, value: string) => ({
    name,
    value,
    offset: 0,
    result: "",
  });
  return function expand(value: string | undefined, resultLimit = nestedLimit) {
    if (!value?.includes("${")) return value || undefined;
    const pending = [frame("", value)];
    while (pending.length) {
      const current = pending.at(-1)!;
      const limit = current.name ? nestedLimit : resultLimit;
      reference.lastIndex = current.offset;
      const match = reference.exec(current.value);
      const end = match?.index ?? current.value.length;
      const size = current.result.length + end - current.offset;
      if (size > limit || (match && size === limit)) return;
      if (!match) {
        const result = current.result + current.value.slice(current.offset);
        if (!current.name) return result;
        expanded.set(current.name, result);
        pending.pop();
        continue;
      }
      const name = match[1]!;
      const raw = values.get(name);
      if (raw) {
        // Pending properties stay absent from both maps until resolved.
        values.delete(name);
        pending.push(frame(name, raw));
        continue;
      }
      const replacement = expanded.get(name);
      if (!replacement || size + replacement.length > limit) return;
      current.result += current.value.slice(current.offset, end) + replacement;
      current.offset = reference.lastIndex;
    }
  };
}

function extension(type: string | undefined) {
  if (type === "maven-plugin" || type === "ejb") return "jar";
  if (type && ["jar", "pom", "war", "ear", "rar"].includes(type)) return type;
}

function localArtifacts(
  projects: ReadonlyMap<string, Project>,
  contexts: ReadonlyMap<
    Project,
    { chain: readonly Project[]; expand: ReturnType<typeof interpolator> }
  >,
) {
  // Module paths may exceed coordinate length. Bound their growth by the
  // longest inventoried POM path, while allowing the original relative prefix.
  let longestPath = 0;
  for (const path of projects.keys())
    longestPath = Math.max(longestPath, path.length);
  const children = new Map<Project, Project[]>();
  const nested = new Set<Project>();
  const unresolvedModules = new Set<string>();
  for (const [project, { chain, expand }] of contexts) {
    if (!project.modules.length || expand(project.packaging) !== "pom")
      continue;
    // A property can hold the whole path, with an explicit "./" and one
    // "../" per directory back to the root. Cache it apart from coordinates.
    const depth = project.path.split("/").length - 1;
    const relativeLimit = "../".length * depth + longestPath;
    const pathLimit = Math.max(propertyLimit, "./".length + relativeLimit);
    const expandPath = interpolator(chain, pathLimit);
    const members: Project[] = [];
    for (const path of project.modules) {
      const member = relativeProject(
        projects,
        project.path,
        expandPath(path, Math.max(pathLimit, path.length + relativeLimit)),
      );
      if (member) {
        members.push(member);
        nested.add(member);
      } else unresolvedModules.add(`${project.path}: ${path}`);
    }
    children.set(project, members);
  }
  // A reactor supplies its POMs and main artifacts. Other builds can resolve
  // the same coordinates from a repository, including classified artifacts.
  const local = new Map<Project, Set<string>>();
  for (const root of projects.values()) {
    if (nested.has(root)) continue;
    const reactor = new Set([root]);
    const artifacts = new Set<string>();
    for (const project of reactor) {
      for (const member of children.get(project) ?? []) reactor.add(member);
      const { expand } = contexts.get(project)!;
      const [module] = mavenRelease(
        expand(project.group),
        expand(project.artifact),
        expand(project.version),
      );
      if (!module) continue;
      const release = `${module.name}@${module.version}`;
      artifacts.add(release + ":pom");
      const type = extension(expand(project.packaging));
      if (type) artifacts.add(release + ":" + type);
    }
    for (const member of reactor)
      local.set(
        member,
        local.get(member)?.intersection(artifacts) ?? artifacts,
      );
  }
  return { local, unresolvedModules: [...unresolvedModules].sort() };
}

/**
 * Read the direct dependencies that a checkout's own POMs declare. Remote
 * parents and BOMs are never downloaded. A dependency that takes its
 * version from one is returned as unresolved.
 */
export function projectDependencies(projects: ReadonlyMap<string, Project>) {
  const unresolvedParents = new Set<string>();
  const contexts = new Map(
    Array.from(projects.values(), (project) => {
      const chain = lineage(project, projects, unresolvedParents);
      return [project, { chain, expand: interpolator(chain) }] as const;
    }),
  );
  const { local, unresolvedModules } = localArtifacts(projects, contexts);
  const name = (element: Element, expand: ReturnType<typeof interpolator>) => {
    const group = expand(field(element, "groupId"));
    const artifact = expand(field(element, "artifactId"));
    return group && artifact && group + ":" + artifact;
  };
  // Both inheritance and version management distinguish type and classifier.
  const key = (element: Element, expand: ReturnType<typeof interpolator>) =>
    JSON.stringify([
      name(element, expand),
      expand(field(element, "type")) ?? "jar",
      expand(field(element, "classifier")),
    ]);
  const releases = Map.groupBy(projects.values(), (project) => {
    const { expand } = contexts.get(project)!;
    return `${expand(project.group)}:${expand(project.artifact)}@${expand(project.version)}`;
  });
  const management = new Map(
    Array.from(contexts, ([project, { chain, expand }]) => {
      const managed = new Map<string, Element>();
      for (const { managed: entries } of chain)
        for (const entry of entries) {
          const id = key(entry, expand);
          if (!managed.has(id)) managed.set(id, entry);
        }
      const imports: (Project | undefined)[] = [];
      for (const [id, entry] of managed) {
        if (
          expand(field(entry, "scope")) !== "import" ||
          expand(field(entry, "type")) !== "pom"
        )
          continue;
        managed.delete(id);
        const release = `${name(entry, expand)}@${expand(field(entry, "version"))}`;
        const boms = releases.get(release);
        imports.push(
          boms?.length === 1 && local.get(project)?.has(release + ":pom")
            ? boms[0]
            : undefined,
        );
      }
      // An unread parent can manage a dependency ahead of every import.
      if (chain.at(-1)!.parent) imports.unshift(undefined);
      return [project, { managed, imports, expand }] as const;
    }),
  );
  // A POM's own entries win, then its imports in order. Stop at a POM that is
  // not in the build because it may manage the dependency at another version.
  const managedBy = (project: Project, id: string) => {
    const pending: (Project | undefined)[] = [project];
    const seen = new Set<Project>();
    while (pending.length) {
      const next = pending.pop();
      if (!next) return;
      if (seen.has(next)) continue;
      seen.add(next);
      const { managed, imports, expand } = management.get(next)!;
      const entry = managed.get(id);
      if (entry) return { entry, expand };
      pending.push(...imports.toReversed());
    }
  };
  const packages = new Map<string, PackagePin[]>();
  const unresolved = new Set<string>();
  for (const [project, { chain, expand }] of contexts) {
    // Maven merges direct dependencies before expanding properties. The
    // nearest POM wins, and within a POM the last declaration wins.
    const literal = (value: string | undefined) => value || undefined;
    const dependencies = new Map<string, Element>();
    for (const pom of chain.toReversed())
      for (const entry of pom.dependencies)
        dependencies.set(key(entry, literal), entry);

    const pins: PackagePin[] = [];
    for (const dependency of dependencies.values()) {
      const dependencyName = name(dependency, expand);
      if (!dependencyName) {
        unresolved.add(
          field(dependency, "groupId") + ":" + field(dependency, "artifactId"),
        );
        continue;
      }
      const defaults = managedBy(project, key(dependency, expand));
      const value = (name: string) =>
        field(dependency, name)
          ? expand(field(dependency, name))
          : defaults?.expand(field(defaults.entry, name));
      const version = value("version");
      // "[1.0]" requires exactly 1.0. Other ranges need a repository.
      const exact = version?.replace(pinned, "$1").trim();
      const [group, artifact] = dependencyName.split(":");
      const [release] = mavenRelease(group, artifact, exact);
      if (!release) unresolved.add(dependencyName);
      else {
        const type = extension(expand(field(dependency, "type") || "jar"));
        if (
          field(dependency, "classifier") ||
          field(dependency, "systemPath") ||
          field(defaults?.entry, "systemPath") ||
          value("scope") === "system" ||
          !type ||
          !local.get(project)?.has(`${release.name}@${release.version}:${type}`)
        )
          pins.push(release);
      }
    }
    packages.set(project.path, pins);
  }
  return {
    packages,
    unresolvedModules,
    unresolved: [...unresolved].sort(),
    unresolvedParents: [...unresolvedParents].sort(),
  };
}
