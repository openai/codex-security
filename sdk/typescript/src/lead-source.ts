import { parse as toml } from "smol-toml";
import { normalizedScanRelativePath } from "./contract-values.js";
import {
  affectedByFrozenVersion,
  type FrozenDependencyAdvisory,
} from "./exploitability/advisory.js";
import {
  downloadDependencySource,
  type FetchSource,
} from "./exploitability/analyzers/repository/source-evidence.js";
import {
  type DependencyPackage,
  pythonName,
} from "./exploitability/package.js";
import { githubRepositoryParts } from "./github-identifiers.js";
import { asRecord } from "./record.js";

function github(url: unknown) {
  if (typeof url !== "string") return;
  const match =
    /^(?:git\+)?https:\/\/github\.com\/([\w.-]+\/[\w.-]+?)(?:\.git)?\/?$/u.exec(
      url,
    );
  return match && githubRepositoryParts(match[1]!)?.join("/");
}

async function releaseRevision(
  { name, ecosystem }: DependencyPackage,
  version: string,
  references: NonNullable<FrozenDependencyAdvisory["references"]>,
  json: (url: string) => Promise<Record<string, unknown> | undefined>,
) {
  if (
    ecosystem === "npm" &&
    /^(?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/u.test(name)
  ) {
    const revisionUrl = `https://registry.npmjs.org/${encodeURIComponent(name)}/${version}`;
    const data = await json(revisionUrl);
    if (data?.["name"] !== name || data["version"] !== version) return;
    const repo = github(asRecord(data["repository"])?.["url"]);
    return { revisionUrl, repo, commit: data["gitHead"] };
  }
  if (
    ecosystem === "Go" &&
    /^[\w.-]+(?:\/[\w.-]+)+$/u.test(name) &&
    normalizedScanRelativePath(name) === name
  ) {
    const tag = version.startsWith("v") ? version : "v" + version;
    const module = name.replace(/[A-Z]/gu, (ch) => "!" + ch.toLowerCase());
    const revisionUrl = `https://proxy.golang.org/${module}/@v/${tag}.info`;
    const data = await json(revisionUrl);
    const origin = asRecord(data?.["Origin"]);
    if (data?.["Version"] !== tag || origin?.["VCS"] !== "git") return;
    const subdir = origin["Subdir"] ?? "";
    if (
      typeof subdir !== "string" ||
      (subdir && normalizedScanRelativePath(subdir) !== subdir)
    )
      return;
    return {
      revisionUrl,
      repo: github(origin["URL"]),
      subdir,
      commit: origin["Hash"],
    };
  }
  if (ecosystem === "PyPI") {
    const repos = new Set(
      references
        .filter((r) => r.type === "PACKAGE")
        .map((r) => github(r.url))
        .filter(Boolean),
    );
    if (repos.size !== 1) return;
    const [repo] = repos;
    for (const tag of [version, "v" + version]) {
      const revisionUrl = `https://api.github.com/repos/${repo}/git/ref/tags/${tag}`;
      const ref = await json(revisionUrl);
      const target = asRecord(ref?.["object"]);
      if (
        ref?.["ref"] === "refs/tags/" + tag &&
        target?.["type"] === "commit"
      ) {
        return { revisionUrl, repo, commit: target["sha"] };
      }
    }
  }
}

// A repository tag can identify a different package in a monorepo.
function matchesProject(name: string, version: string, manifest?: string) {
  if (!manifest) return false;
  try {
    const project = asRecord(toml(manifest)["project"]);
    const projectName = project?.["name"];
    return (
      typeof projectName === "string" &&
      pythonName(projectName) === pythonName(name) &&
      (project?.["version"] === undefined || project["version"] === version)
    );
  } catch {
    return false;
  }
}

// For Go records with no linked files, look for files named after the receiver.
function* goFiles(name: string, records: FrozenDependencyAdvisory[]) {
  for (const entry of records.flatMap((r) => r.affected)) {
    const specific = entry.ecosystem_specific;
    if (!specific || !("imports" in specific) || entry.package?.name !== name)
      continue;
    for (const item of specific.imports) {
      if (item.path !== name && !item.path.startsWith(name + "/")) continue;
      const prefix = (item.path + "/").slice(name.length + 1);
      for (const symbol of item.symbols ?? []) {
        const receiver = /^(\w+)\./u.exec(symbol)?.[1];
        if (receiver) yield prefix + receiver.toLowerCase() + ".go";
      }
    }
  }
}

interface LeadSource {
  path: string;
  content: string;
  url: string;
  commit: string;
  revisionUrl: string;
}

// Use public advisory records and the affected release, never a URL from SARIF.
// A patch identifies candidate paths only. Its contents describe another version.
export async function lookupLeadSources(
  pkg: DependencyPackage,
  version: string,
  advisories: FrozenDependencyAdvisory[],
  signal?: AbortSignal,
  fetcher: FetchSource = fetch,
): Promise<LeadSource[]> {
  signal?.throwIfAborted();
  const records = advisories.filter(
    (entry) => affectedByFrozenVersion(pkg, version, [entry]) === true,
  );
  if (!records.length || !/^v?\d+(?:\.\d+)+$/u.test(version)) return [];
  const references = records.flatMap((a) => a.references ?? []);

  async function read(url: string) {
    signal?.throwIfAborted();
    try {
      const timeout = AbortSignal.timeout(15_000);
      const data = await downloadDependencySource(
        fetcher,
        url,
        signal ? AbortSignal.any([signal, timeout]) : timeout,
      );
      signal?.throwIfAborted();
      return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
        data,
      );
    } catch {
      // Missing release metadata or a renamed file doesn't invalidate an alert.
      signal?.throwIfAborted();
    }
  }

  async function json(url: string) {
    const body = await read(url);
    if (!body) return;
    try {
      return asRecord(JSON.parse(body));
    } catch {
      return;
    }
  }

  const revision = await releaseRevision(pkg, version, references, json);
  if (
    !revision?.repo ||
    typeof revision.commit !== "string" ||
    !/^[a-f0-9]{40}$/u.test(revision.commit)
  )
    return [];
  const { repo, commit, revisionUrl } = revision;
  const raw = `https://raw.githubusercontent.com/${repo}/${commit}/`;
  if (
    pkg.ecosystem === "PyPI" &&
    !matchesProject(pkg.name, version, await read(raw + "pyproject.toml"))
  )
    return [];
  const root = "https://github.com/" + repo + "/";
  const paths = new Set<string>();
  const links = new Set(references.map((r) => r.url));
  for (const { body = "" } of records) {
    for (const match of body.matchAll(
      /(?:^|[\s`])([\w.-]+(?:\/[\w.-]+)+\.py)\b/gu,
    ))
      paths.add(match[1]!);
    for (const [url] of body.matchAll(
      /https:\/\/github\.com\/[\w./-]+\/blob\/[\w./-]+/gu,
    ))
      links.add(url);
  }
  for (const url of links) {
    if (!url.startsWith(root)) continue;
    const relative = url.slice(root.length).split(/[?#]/u)[0]!;
    const blob = /^blob\/[^/]+\/(.+)$/u.exec(relative)?.[1];
    if (blob && normalizedScanRelativePath(blob) === blob) {
      paths.add(blob);
      // Older releases may predate a move under a workspace directory.
      const src = blob.indexOf("/src/");
      if (src >= 0) paths.add(blob.slice(src + 1));
    }
    const patch = /^commit\/([0-9a-f]{40})$/u.exec(relative)?.[1];
    if (!patch) continue;
    const diff = await json(
      `https://api.github.com/repos/${repo}/commits/${patch}`,
    );
    if (diff?.["sha"] !== patch || !Array.isArray(diff["files"])) continue;
    for (const entry of diff["files"]) {
      const file = asRecord(entry);
      const path = file?.["previous_filename"] ?? file?.["filename"];
      if (typeof path === "string") paths.add(path);
    }
  }
  if (pkg.ecosystem === "Go" && !paths.size)
    for (const path of goFiles(pkg.name, records))
      paths.add(revision.subdir ? revision.subdir + "/" + path : path);
  const sources: LeadSource[] = [];
  for (const path of paths) {
    if (
      !/^[\w./-]+\.(?:go|py|[cm]?[jt]sx?)$/u.test(path) ||
      normalizedScanRelativePath(path) !== path ||
      /(?:^|\/)(?:(?:tests?|examples?)\/|test_)|[._]test\./u.test(path)
    )
      continue;
    const url = raw + path;
    const content = await read(url);
    if (content) sources.push({ path, content, url, commit, revisionUrl });
  }
  return sources;
}
