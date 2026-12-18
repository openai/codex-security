import { posix } from "node:path";
import {
  githubPackages,
  type FrozenDependencyAdvisory,
} from "../../advisory.js";
import { pythonName, type DependencyPackage } from "../../package.js";
import type { Scope } from "./claims.js";

type PackageLead =
  | { kind: "package"; pkg: DependencyPackage }
  | { kind: "git"; repository: string; hint: string };

function issuePackages(
  advisories: FrozenDependencyAdvisory[],
  pkg?: DependencyPackage,
): PackageLead[] {
  if (pkg) return [{ kind: "package", pkg }];
  const affected = advisories.flatMap((a) => a.affected);
  const leads = new Map<string, PackageLead>();
  for (const { package: entry } of [
    ...affected,
    ...advisories.flatMap(githubPackages),
  ]) {
    if (!entry) continue;
    const name =
      entry.ecosystem === "PyPI" ? pythonName(entry.name) : entry.name;
    const key = JSON.stringify([entry.ecosystem, name]);
    if (leads.has(key)) continue;
    leads.set(key, {
      kind: "package",
      pkg: entry,
    });
  }
  // The basename is a search hint. Only the repository identifies a Git lead.
  for (const entry of affected) {
    if (entry.package) continue;
    for (const { type, repo } of entry.ranges ?? []) {
      if (type !== "GIT" || !repo) continue;
      const url = URL.parse(repo);
      if (!url?.host) continue;
      const hint = posix.basename(url.pathname, ".git");
      if (!hint) continue;
      url.username = url.password = url.search = url.hash = "";
      const repository = url.href;
      leads.set(repository, { kind: "git", repository, hint });
    }
  }
  return [...leads.values()];
}

export function issueScopes(
  advisories: FrozenDependencyAdvisory[],
  revision: string,
  pkg?: DependencyPackage,
): Scope[] {
  return issuePackages(advisories, pkg).map((lead, i) => ({
    id: `${i + 1}.1`,
    revision,
    ...(lead.kind === "package"
      ? { ecosystem: lead.pkg.ecosystem, component: lead.pkg.name }
      : {
          ecosystem: "GIT",
          component: lead.hint,
          gitRepository: lead.repository,
        }),
  }));
}
