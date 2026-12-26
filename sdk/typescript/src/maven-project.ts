import { posix } from "node:path";
import { SaxesParser } from "saxes";
import type { PackagePin } from "./dependency-leads.js";
import { mavenRelease } from "./installed-maven.js";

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
  parent: Element | undefined;
  properties: Map<string, string>;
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
    parent,
    properties: new Map(
      child(project, "properties")?.children.map(({ name, text }) => [
        name,
        text.trim(),
      ]),
    ),
    managed:
      child(child(project, "dependencyManagement"), "dependencies")?.children ??
      [],
    dependencies: child(project, "dependencies")?.children ?? [],
  };
}

// Follow parents inside the checkout only. As in Maven, a file at the
// expected path is the parent only if its coordinates match.
function lineage(project: Project, projects: ReadonlyMap<string, Project>) {
  const chain = [project];
  for (;;) {
    const { path, parent } = chain.at(-1)!;
    if (!parent) return chain;
    const relative = child(parent, "relativePath")?.text.trim() ?? "../pom.xml";
    const target = posix.join(posix.dirname(path), relative);
    const next =
      projects.get(target) ?? projects.get(posix.join(target, "pom.xml"));
    if (
      !next ||
      chain.includes(next) ||
      next.group !== field(parent, "groupId") ||
      next.artifact !== field(parent, "artifactId") ||
      next.version !== field(parent, "version")
    )
      return chain;
    chain.push(next);
  }
}

// Expand properties with the values the child project sees. A property that
// is unknown or refers to itself leaves the whole value undefined.
function interpolator(chain: readonly Project[]) {
  const [project] = chain;
  const values = new Map<string, string | undefined>();
  for (const { properties } of chain)
    for (const [name, value] of properties)
      if (!values.has(name)) values.set(name, value);
  const { group, artifact, version, parent } = project!;
  for (const prefix of ["project.", "pom."]) {
    values.set(prefix + "groupId", group);
    values.set(prefix + "artifactId", artifact);
    values.set(prefix + "version", version);
    values.set(prefix + "parent.groupId", field(parent, "groupId"));
    values.set(prefix + "parent.version", field(parent, "version"));
  }

  const expanded = new Map<string, string | undefined>();
  function property(name: string) {
    if (!expanded.has(name)) {
      expanded.set(name, undefined);
      expanded.set(name, expand(values.get(name)));
    }
    return expanded.get(name);
  }
  function expand(value: string | undefined): string | undefined {
    if (!value) return;
    let missing = false;
    const result = value.replace(/\$\{([^{}]+)\}/gu, (_, name: string) => {
      const replacement = property(name);
      // Coordinates are short. Nested properties can otherwise double in
      // length at every level.
      if (!replacement || replacement.length > 256) missing = true;
      return missing ? "" : replacement!;
    });
    return missing ? undefined : result;
  }
  return expand;
}

export interface ProjectDependencies {
  packages: Map<string, PackagePin[]>;
  unresolved: string[];
}

/**
 * Read the direct dependencies that a checkout's own POMs declare. Remote
 * parents and imported BOMs are never downloaded. A dependency that takes its
 * version from one is returned as unresolved.
 */
export function projectDependencies(
  projects: ReadonlyMap<string, Project>,
): ProjectDependencies {
  const contexts = Array.from(projects.values(), (project) => {
    const chain = lineage(project, projects);
    return { project, chain, expand: interpolator(chain) };
  });
  const name = (element: Element, expand: ReturnType<typeof interpolator>) => {
    const group = expand(field(element, "groupId"));
    const artifact = expand(field(element, "artifactId"));
    return group && artifact && group + ":" + artifact;
  };
  // A local module only supplies its own version of an artifact.
  const modules = new Set<string>();
  for (const { project, expand } of contexts) {
    const [module] = mavenRelease(
      expand(project.group),
      expand(project.artifact),
      expand(project.version),
    );
    if (module) modules.add(`${module.name}@${module.version}`);
  }

  const packages = new Map<string, PackagePin[]>();
  const unresolved = new Set<string>();
  for (const { project, chain, expand } of contexts) {
    // Both inheritance and version management distinguish type and classifier.
    const key = (element: Element, resolve = expand) =>
      JSON.stringify([
        name(element, resolve),
        resolve(field(element, "type")) ?? "jar",
        resolve(field(element, "classifier")),
      ]);
    const managed = new Map<string, string>();
    for (const { managed: entries } of chain)
      for (const entry of entries)
        if (!managed.has(key(entry)))
          managed.set(key(entry), field(entry, "version"));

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
      const version = expand(
        field(dependency, "version") || managed.get(key(dependency)),
      );
      // "[1.0]" requires exactly 1.0. Other ranges need a repository.
      const exact = version?.replace(/^\[([^,[\]()]+)\]$/u, "$1").trim();
      const [group, artifact] = dependencyName.split(":");
      const [release] = mavenRelease(group, artifact, exact);
      if (!release) unresolved.add(dependencyName);
      else if (!modules.has(`${release.name}@${release.version}`))
        pins.push(release);
    }
    packages.set(project.path, pins);
  }
  return { packages, unresolved: [...unresolved].sort() };
}
