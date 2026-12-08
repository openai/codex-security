import {
  canonicalNumber,
  validateExternalEvidence,
  type ExternalImportTarget,
} from "./external-import-contract.js";
import {
  snapshotSourceRepositories,
  type ExternalFinding,
  type ExternalFindings,
  type ExternalSourceRepository,
} from "./external-findings.js";
import type { ImportedPackage, Provider } from "./external-import-models.js";
import {
  isSnykRestFormat,
  SNYK_REST_ISSUES_FORMAT,
  snykRepositoryUrls,
} from "./snyk-findings.js";
import { isGitHubCloudHost } from "./git-remote.js";
import {
  gitPathToHttpPath,
  ambiguousGitIpHost,
  gitServiceHostname,
  gitTransportBytes,
  hostedRepositoryMatches,
  hostedRepositoryUrlKey,
  isPublicGitHost,
  normalizeHostedGitRepositoryUrl,
} from "./hosted-git-repository.js";
import {
  hostedNumberToken,
  hostedResponseRecord as record,
  stringifyHostedResponse,
  parseHostedScannerJson,
  stringifyHostedEvidence,
  hostedScannerHttp,
  hostedRepositoryUrl,
  type HostedScannerHttpOptions,
} from "./hosted-scanner-http.js";
import { isRecord } from "./record.js";
import { isSafeNonNegativeInteger } from "./value.js";
import { checkSnykTokenOrigin, snykApiToken } from "./snyk-token-origin.js";
import { regexes } from "zod/v4/core";
import {
  array,
  normalizeRecords,
  hostedRepositoryPath,
  repositoryFilePath,
  requiredText,
  scannerSeverity,
  stableId,
  strings,
  text,
} from "./scanner-import.js";

export interface SnykIssuesFindings extends ExternalFindings {
  sourceRepositoryUrl: string;
  sourceRepositoryPlatform?: "github" | "other";
  snykRestContext?: Record<string, unknown>;
}
export { isSnykRestFormat, SNYK_REST_ISSUES_FORMAT };
const issueTimestamp = new RegExp(
  regexes.datetime({ offset: true }).source,
  "i",
);
export const snykRestApiVersion = "2026-03-25";
const formatVersion = {
  format: SNYK_REST_ISSUES_FORMAT,
  apiVersion: snykRestApiVersion,
} as const;
const defaultOrigin = "https://api.snyk.io";
const origins = new Set([
  defaultOrigin,
  "https://api.us.snyk.io",
  "https://api.eu.snyk.io",
  "https://api.au.snyk.io",
]);
// Some project origins name a provider, while app integrations identify a deployment.
const githubDeployments = ["github-cloud", "github-server"];
const scmOrigins = new Map<string, readonly string[]>([
  ["azure-repos", ["azure-repos"]],
  ["bitbucket-cloud", ["bitbucket-cloud"]],
  ["bitbucket-connect-app", ["bitbucket-cloud"]],
  ["bitbucket-server", ["bitbucket-server"]],
  ["github", githubDeployments],
  ["github-app", githubDeployments],
  ["github-cloud-app", ["github-cloud"]],
  ["github-enterprise", githubDeployments],
  ["github-server-app", ["github-server"]],
  ["gitlab", ["gitlab"]],
]);
function concreteDeployment(deployments: readonly string[] | undefined) {
  return deployments?.length === 1 ? deployments[0] : undefined;
}

const openSourceProjects = new Set([
  "cargo",
  "cocoapods",
  "composer",
  "conan",
  "cpp",
  "golang",
  "golangdep",
  "gomodules",
  "govendor",
  "gradle",
  "hex",
  "maven",
  "npm",
  "nuget",
  "paket",
  "pip",
  "pipenv",
  "pnpm",
  "poetry",
  "pub",
  "rubygems",
  "sbt",
  "swift",
  "unmanaged",
  "uv",
  "yarn",
  "yarn-workspace",
]);
const issueTypes = {
  "open-source": "package_vulnerability",
  code: "code",
} as const;
export type SnykIssuesProduct = keyof typeof issueTypes;

interface SnykScope {
  organizationId: string;
  projectId: string;
  product: SnykIssuesProduct;
  sourceRepositoryUrl: string;
}

export interface CollectSnykIssuesOptions extends Omit<SnykScope, "product"> {
  product?: SnykIssuesProduct;
  token?: string;
  apiOrigin?: string;
  signal?: AbortSignal;
}

type Resource = Record<string, unknown>;

export interface SnykIssuesExport extends SnykScope {
  format: typeof SNYK_REST_ISSUES_FORMAT;
  apiVersion: typeof snykRestApiVersion;
  apiOrigin: string;
  complete: true;
  projectJson: string;
  targetJson: string;
  pages: { startingAfter: string | null; responseJson: string }[];
}

function isUuid(value: unknown): value is string {
  return (
    typeof value === "string" &&
    /^[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/iu.test(value)
  );
}

function uuid(value: unknown, label: string): string {
  if (!isUuid(value)) throw new Error(`${label} must be a UUID.`);
  return value.toLowerCase();
}

type Scope = SnykScope & { apiOrigin: string };

function scope(
  input: Resource | CollectSnykIssuesOptions,
  origin: unknown,
  product: unknown = input["product"],
): Scope {
  const apiOrigin = requiredText(origin, "Snyk API origin").replace(/\/$/u, "");
  if (!origins.has(apiOrigin))
    throw new Error("Select a documented Snyk regional HTTPS API origin.");
  if (product !== "open-source" && product !== "code")
    throw new Error("Snyk product must be open-source or code.");
  return {
    apiOrigin,
    product,
    sourceRepositoryUrl: hostedRepositoryUrl(
      input["sourceRepositoryUrl"],
      "Snyk source repository URL",
    ),
    organizationId: uuid(input["organizationId"], "Snyk organization ID"),
    projectId: uuid(input["projectId"], "Snyk project ID"),
  };
}

function endpoint(selected: Scope, route: string) {
  const url = new URL(
    `/rest/orgs/${selected.organizationId}/${route}`,
    selected.apiOrigin,
  );
  url.searchParams.set("version", snykRestApiVersion);
  return url;
}

function issuesEndpoint(selected: Scope) {
  const url = endpoint(selected, "issues");
  url.searchParams.set("scan_item.type", "project");
  url.searchParams.set("scan_item.id", selected.projectId);
  url.searchParams.set("type", issueTypes[selected.product]);
  url.searchParams.set("status", "open,resolved");
  url.searchParams.set("limit", "100");
  if (selected.product === "code")
    url.searchParams.set("include_code_flows", "true");
  return url;
}

function jsonApi(input: unknown, label: string) {
  const document = record(input, label);
  if ("errors" in document)
    throw new Error(
      `${label}: JSON:API errors: ${stringifyHostedResponse(document["errors"])}`,
    );
  return document;
}

function resourceIdentifier(resource: Resource, type: string) {
  if (resource["type"] !== type)
    throw new Error(`Expected a Snyk ${type} resource.`);
  return resource["id"];
}

function resourceId(resource: Resource, type: string) {
  return uuid(resourceIdentifier(resource, type), `Snyk ${type} ID`);
}

function relationship(relationships: Resource, name: string) {
  return record(
    record(relationships[name], `Snyk ${name} relationship`)["data"],
    `Snyk ${name} linkage`,
  );
}

function checkOrganization(
  relationships: Resource,
  selected: Scope,
  project = false,
) {
  const org = relationship(relationships, "organization");
  if (
    (org["type"] !== "organization" && !(project && org["type"] === "org")) ||
    uuid(org["id"], "Snyk organization relationship ID") !==
      selected.organizationId
  )
    throw new Error(
      "Snyk resource does not belong to the selected organization.",
    );
}

function scmUrl(
  binding: ExternalSourceRepository,
  remote: string,
): string | undefined {
  try {
    const hostname = new URL(binding.url).hostname;
    if (hostname === "dev.azure.com") {
      const uri =
        /^(?:ssh|git\+ssh|ssh\+git):\/\/git@([^/:]+)(?::22)?\/(v3\/.+)$/u.exec(
          remote,
        );
      const address = uri ?? /^git@([^/:]+):(v3\/.+)$/u.exec(remote);
      if (address && address[1]!.toLowerCase() === "ssh.dev.azure.com") {
        // Azure clone paths may already contain URL escapes in the upload-pack path.
        const path = gitPathToHttpPath(
          gitTransportBytes(address[2]!, uri === null),
        ).replace(/%25(?=[\da-f]{2})/giu, "%");
        const parts = /^v3\/([^/]+)\/([^/]+)\/([^/]+)$/u.exec(path);
        if (parts)
          return hostedRepositoryUrl(
            `https://dev.azure.com/${parts[1]}/${parts[2]}/_git/${parts[3]}`,
            "Snyk target URL",
          );
      }
    }
    const url = normalizeHostedGitRepositoryUrl(
      remote,
      binding.url,
      binding.platform === "github" || binding.platform === "gitlab",
    );
    return hostedRepositoryUrl(url, "Snyk target URL");
  } catch {
    return undefined;
  }
}

export function snykRestRepositoryMatches(
  binding: ExternalSourceRepository,
  remote: string,
): boolean {
  const candidate = scmUrl(binding, remote);
  if (
    !candidate ||
    ambiguousGitIpHost(candidate) ||
    ambiguousGitIpHost(binding.url)
  )
    return false;
  const key = (url: string) =>
    hostedRepositoryUrlKey(
      url,
      binding.platform === "github",
      binding.platform === "gitlab",
    );
  return key(binding.url) === key(candidate);
}

/** Git's HTTP checkout may use credentials or spell out the default port. */
export function snykRestCheckoutMatches(
  binding: ExternalSourceRepository,
  remote: string,
): boolean {
  const url = /^https?:\/\//iu.test(remote) ? remote : scmUrl(binding, remote);
  return url !== undefined && hostedRepositoryMatches(binding, url);
}

function trustedScmBinding(
  url: string,
  references: readonly ExternalSourceRepository[],
  allowed: { github: boolean; gitlab: boolean },
): ExternalSourceRepository {
  for (const hint of references) {
    const github = allowed.github && hint.platform === "github";
    const gitlab = allowed.gitlab && hint.platform === "gitlab";
    if (!github && !gitlab) continue;
    const candidate = { url, platform: github ? "github" : "gitlab" } as const;
    if (snykRestRepositoryMatches(candidate, hint.url)) return candidate;
  }
  return { url, platform: undefined };
}

function checkRemote(
  remote: unknown,
  { sourceRepositoryUrl, product }: Scope,
  { origin, scm }: ReturnType<typeof projectContext>,
  references: readonly ExternalSourceRepository[],
): {
  platform: ExternalSourceRepository["platform"] | "other";
  nativeUrl?: string;
} {
  const hasRemote = remote !== null && remote !== "";
  const host = gitServiceHostname(new URL(sourceRepositoryUrl).hostname);
  const publicGitHub = isGitHubCloudHost(host);
  const custom =
    !isPublicGitHost(host) &&
    host !== "dev.azure.com" &&
    !/^[a-z\d-]+\.visualstudio\.com$/u.test(host);
  const github =
    origin.startsWith("github") && (!hasRemote || custom || publicGitHub);
  const enterprise =
    hasRemote &&
    github &&
    (origin === "github-enterprise" || origin === "github-server-app");
  const gitlab = origin === "gitlab" && (custom || host === "gitlab.com");
  const reportedPlatform = enterprise
    ? "github"
    : gitlab
      ? "gitlab"
      : undefined;
  const platform = reportedPlatform ?? (scm && !github ? "other" : undefined);
  if (!hasRemote) return { platform };
  const url = requiredText(remote, "Snyk target URL");
  // Snyk monitor can render a local path and a Git server as the same HTTP target.
  if (origin === "cli" && product === "open-source" && /^http:\/\//iu.test(url))
    throw new Error(
      "Snyk CLI HTTP target URL cannot verify a repository. Set an explicit HTTPS URL with snyk monitor --remote-repo-url.",
    );
  const binding: ExternalSourceRepository =
    custom && (!scm || references.length > 0)
      ? trustedScmBinding(sourceRepositoryUrl, references, {
          github: !scm || github,
          gitlab: !scm || gitlab,
        })
      : {
          url: sourceRepositoryUrl,
          platform: publicGitHub ? "github" : reportedPlatform,
        };
  if (!snykRestRepositoryMatches(binding, url))
    throw new Error(
      "Snyk target URL does not match the selected source repository URL.",
    );
  // Recheck the exact target with the caller's platform mapping at import time.
  return { platform, nativeUrl: url };
}

function projectProduct(manager: unknown): SnykIssuesProduct | undefined {
  if (manager === "sast") return "code";
  if (typeof manager === "string" && openSourceProjects.has(manager))
    return "open-source";
}

function projectContext(project: Resource, selected: Scope) {
  if (resourceId(project, "project") !== selected.projectId)
    throw new Error(
      "Snyk returned a different project from the selected project.",
    );
  const attributes = record(project["attributes"], "Snyk project attributes");
  const manager = requiredText(attributes["type"], "Snyk project type");
  const origin = requiredText(attributes["origin"], "Snyk project origin");
  const scm = scmOrigins.has(origin);
  if (
    (!scm && origin !== "cli" && origin !== "api") ||
    projectProduct(manager) !== selected.product
  )
    throw new Error(
      `Snyk project type ${manager} from ${origin} is not a supported ${selected.product} project.`,
    );
  const relationships =
    project["relationships"] === undefined
      ? undefined
      : record(project["relationships"], "Snyk project relationships");
  if (relationships) checkOrganization(relationships, selected, true);
  const target = relationships?.["target"];
  const linkage =
    target === undefined
      ? null
      : record(target, "Snyk target relationship")["data"];
  const link =
    linkage === null ? undefined : record(linkage, "Snyk target linkage");
  const expandedUrl =
    link?.["attributes"] === undefined
      ? undefined
      : record(link["attributes"], "Snyk expanded target attributes")["url"];
  const targetId = link && resourceId(link, "target");
  return {
    manager,
    scm,
    origin,
    targetFile: scm ? attributes["target_file"] : null,
    targetId,
    integration: link && checkTargetRelationships(link, selected, origin),
    lookupTargetId:
      expandedUrl == null || expandedUrl === "" ? targetId : undefined,
    expandedUrl,
  };
}

function checkTarget(
  value: unknown,
  selected: Scope,
  context: ReturnType<typeof projectContext>,
  references: readonly ExternalSourceRepository[] = [],
) {
  const { origin, expandedUrl, lookupTargetId, integration } = context;
  let url: unknown = expandedUrl ?? null;
  let fetched;
  if (lookupTargetId !== undefined) {
    const target = record(value, "Snyk target resource");
    if (resourceId(target, "target") !== lookupTargetId)
      throw new Error(
        "Snyk target does not match the selected project's target.",
      );
    fetched = checkTargetRelationships(
      target,
      selected,
      origin,
      integration?.deployment,
    );
    if (integration?.id && fetched?.id && integration.id !== fetched.id)
      throw new Error(
        "The fetched Snyk target names a different integration than the project's target.",
      );
    url = record(target["attributes"], "Snyk target attributes")["url"];
  } else if (value !== null)
    throw new Error(
      "Unexpected separate Snyk target without a project target lookup.",
    );
  return {
    ...checkRemote(url, selected, context, references),
    integrationId: fetched?.id ?? integration?.id,
    deployment: fetched?.deployment ?? integration?.deployment,
  };
}

function checkTargetRelationships(
  target: Resource,
  selected: Scope,
  origin: string,
  linkedDeployment?: string,
) {
  if (target["relationships"] === undefined) return;
  const relationships = record(
    target["relationships"],
    "Snyk target relationships",
  );
  if (relationships["organization"] !== undefined)
    checkOrganization(relationships, selected, true);
  if (relationships["integration"] === undefined) return;
  const linkage = record(
    relationships["integration"],
    "Snyk integration relationship",
  )["data"];
  if (linkage === null && !scmOrigins.has(origin)) return;
  const integration = record(linkage, "Snyk integration linkage");
  if (integration["type"] !== "integration")
    throw new Error("Expected a Snyk integration resource.");
  const attributes = integration["attributes"];
  // The Targets API allows a null ID on an expanded integration.
  const id =
    attributes === undefined || integration["id"] !== null
      ? uuid(integration["id"], "Snyk integration ID")
      : undefined;
  if (attributes === undefined) return { id };
  const type = requiredText(
    record(attributes, "Snyk integration attributes")["integration_type"],
    "Snyk integration type",
  );
  const deployments = scmOrigins.get(origin);
  const claimed = scmOrigins.get(type);
  if (
    deployments &&
    !claimed?.some(
      (candidate) =>
        deployments.includes(candidate) &&
        (linkedDeployment === undefined || linkedDeployment === candidate),
    )
  ) {
    const source = linkedDeployment ? "target linkage" : `${origin} origin`;
    throw new Error(
      `Snyk target integration ${type} must be a supported SCM integration for the project's ${source}.`,
    );
  }
  return {
    id,
    deployment: deployments && concreteDeployment(claimed),
  };
}

function pageLinkCursor(
  link: unknown,
  endpoint: URL,
  label: string,
  cursorName = "starting_after",
) {
  const href = requiredText(isRecord(link) ? link["href"] : link, label);
  const url = new URL(
    href.startsWith("/orgs/") ? `/rest${href}` : href,
    endpoint,
  );
  if (
    url.origin !== endpoint.origin ||
    url.pathname !== endpoint.pathname ||
    url.username ||
    url.password ||
    url.hash
  )
    throw new Error(`${label} leaves the selected Issues endpoint.`);
  for (const [key, value] of url.searchParams) {
    if (
      url.searchParams.getAll(key).length !== 1 ||
      (key !== cursorName && endpoint.searchParams.get(key) !== value)
    )
      throw new Error(`${label} changes the selected Issues query.`);
  }
  return url.searchParams.get(cursorName);
}

function nextCursor(value: unknown, endpoint: URL, current: string | null) {
  if (value === undefined) return null;
  const links = record(value, "Snyk issue page links");
  if (links["prev"] != null) {
    if (current === null)
      throw new Error("The first Snyk issue page has a previous page link.");
    pageLinkCursor(
      links["prev"],
      endpoint,
      "Snyk previous page link",
      "ending_before",
    );
  }
  if (
    links["self"] != null &&
    pageLinkCursor(links["self"], endpoint, "Snyk self page link") !== current
  )
    throw new Error("Snyk self page link does not match the requested cursor.");
  if (links["next"] == null) return null;
  return requiredText(
    pageLinkCursor(links["next"], endpoint, "Snyk next page link"),
    "Snyk next page starting_after cursor",
  );
}

function scopedIssue(value: unknown, selected: Scope) {
  const issue = record(value, "Snyk issue");
  const relationships = record(
    issue["relationships"],
    "Snyk issue relationships",
  );
  checkOrganization(relationships, selected);
  const item = relationship(relationships, "scan_item");
  if (resourceId(item, "project") !== selected.projectId)
    throw new Error("Snyk issue does not belong to the selected project.");
  return issue;
}

function selectedIssueAttributes(issue: Resource, selected: Scope) {
  const attributes = record(issue["attributes"], "Snyk issue attributes");
  if (attributes["type"] !== issueTypes[selected.product])
    throw new Error(
      `Only ${issueTypes[selected.product]} issues are supported for this Snyk project selection.`,
    );
  return attributes;
}

function selectedIssue(issue: Resource, selected: Scope) {
  return {
    id: resourceId(issue, "issue"),
    attributes: selectedIssueAttributes(issue, selected),
  };
}

function sourceIdentity({
  apiOrigin,
  organizationId,
  projectId,
  product,
}: Scope) {
  return [apiOrigin, organizationId, projectId, product];
}

/** Infer the namespace before the destination verifies repository aliases. */
export function snykRestSourceKey(input: unknown) {
  if (!isRecord(input) || !isSnykRestFormat(input["format"])) return;
  return stableId(
    "snyk-rest",
    sourceIdentity(scope(input, input["apiOrigin"])),
  );
}

function snykIssueId(
  attributes: Resource,
  source: Scope,
  retainedKey?: unknown,
): string {
  const key = requiredText(attributes["key"], "Snyk issue key");
  if (retainedKey !== undefined && retainedKey !== key)
    throw new Error(
      "The retained Snyk issue key does not match the original issue.",
    );
  return stableId("snyk-rest", [...sourceIdentity(source), key]);
}

function issuePage(
  response: Resource,
  selected: Scope,
  url: URL,
  seen: Set<string>,
  current: string | null,
) {
  const issues = array(response["data"], "Snyk issue page data").map((value) =>
    scopedIssue(value, selected),
  );
  const next = nextCursor(response["links"], url, current);
  if (next !== null) {
    if (seen.has(next))
      throw new Error("Snyk Issues pagination repeated a cursor.");
    seen.add(next);
  }
  return { issues, next };
}

export async function collectSnykIssues(
  options: CollectSnykIssuesOptions,
  dependencies: HostedScannerHttpOptions & {
    sourceRepositories?: readonly ExternalSourceRepository[];
  } = {},
): Promise<SnykIssuesExport> {
  const environment = dependencies.environment ?? process.env;
  const { getJson, signal } = hostedScannerHttp(dependencies, options.signal);
  const { product = "open-source" } = options;
  const selected = scope(options, options.apiOrigin ?? defaultOrigin, product);
  const references = snapshotSourceRepositories(
    dependencies.sourceRepositories,
  );
  const token = requiredText(
    snykApiToken(environment, selected.apiOrigin, options.token),
    "Snyk API token (SNYK_TOKEN)",
  );
  checkSnykTokenOrigin(token, selected.apiOrigin);
  const get = async (url: URL, label: string) =>
    jsonApi(await getJson(url, `token ${token}`), label);
  const getResource = async (url: URL, kind: string) =>
    record(
      (await get(url, `Snyk ${kind} response`))["data"],
      `Snyk ${kind} resource`,
    );
  const projectUrl = endpoint(selected, `projects/${selected.projectId}`);
  projectUrl.searchParams.set("expand", "target");
  const project = await getResource(projectUrl, "project");
  const context = projectContext(project, selected);
  const target =
    context.lookupTargetId === undefined
      ? null
      : await getResource(
          endpoint(selected, `targets/${context.lookupTargetId}`),
          "target",
        );
  checkTarget(target, selected, context, references);
  const pages: SnykIssuesExport["pages"] = [];
  const base = issuesEndpoint(selected);
  const cursors = new Set<string>();
  const issueIds = new Set<string>();
  let startingAfter: string | null = null;
  do {
    const url = new URL(base);
    if (startingAfter !== null)
      url.searchParams.set("starting_after", startingAfter);
    const response = await get(url, "Snyk issue page");
    const page = issuePage(response, selected, base, cursors, startingAfter);
    for (const issue of page.issues) {
      const { id } = selectedIssue(issue, selected);
      if (issueIds.has(id))
        throw new Error(
          "Snyk Issues returned overlapping issue IDs. Retry the collection.",
        );
      issueIds.add(id);
    }
    pages.push({
      startingAfter,
      responseJson: stringifyHostedResponse(response),
    });
    startingAfter = page.next;
  } while (startingAfter !== null);
  signal?.throwIfAborted();
  return {
    ...formatVersion,
    ...selected,
    complete: true,
    projectJson: stringifyHostedResponse(project),
    targetJson: stringifyHostedResponse(target),
    pages,
  };
}

function savedContext(
  document: Resource,
  references: readonly ExternalSourceRepository[],
) {
  if (
    document["format"] !== SNYK_REST_ISSUES_FORMAT ||
    document["apiVersion"] !== snykRestApiVersion
  )
    throw new Error(
      `Expected ${SNYK_REST_ISSUES_FORMAT} for API version ${snykRestApiVersion}.`,
    );
  const selected = scope(document, document["apiOrigin"]);
  const projectJson = requiredText(
    document["projectJson"],
    "Snyk original project",
  );
  const project = record(
    parseHostedScannerJson(projectJson),
    "Snyk project resource",
  );
  const context = projectContext(project, selected);
  const targetJson = requiredText(
    document["targetJson"],
    "Snyk original target",
  );
  const target = parseHostedScannerJson(targetJson);
  const remote = checkTarget(target, selected, context, references);
  return {
    projectJson,
    targetJson,
    source: {
      ...formatVersion,
      ...selected,
      projectJson: stringifyHostedEvidence(project),
      targetJson: stringifyHostedEvidence(target),
    },
    context,
    repository: {
      scope: selected,
      scm: context.scm,
      targetId: context.targetId,
      url: selected.sourceRepositoryUrl,
      ...remote,
    },
  };
}

function savedReport(
  value: unknown,
  references: readonly ExternalSourceRepository[],
) {
  if (value === undefined) return;
  const asset = savedContext(record(value, "Snyk report context"), references);
  const fields = Object.entries({
    ...asset.source,
    projectJson: asset.projectJson,
    targetJson: asset.targetJson,
  });
  return { asset, fields };
}

const snykRestId = /^snyk-rest:[0-9a-f]{64}$/u;

function originalSnykResource(data: Resource, field: string, json: boolean) {
  const value = data[field + (json ? "Json" : "")];
  if (!json) return isRecord(value) ? value : undefined;
  if (typeof value !== "string") return;
  try {
    const parsed = parseHostedScannerJson(value);
    return isRecord(parsed) ? parsed : undefined;
  } catch {
    return;
  }
}

/** A Snyk Issues resource carries its own product and links to both its organization and project. */
function linkedSnykIssue(issue: unknown, hosted: boolean) {
  if (
    !isRecord(issue) ||
    issue["type"] !== "issue" ||
    (!hosted && !isUuid(issue["id"]))
  )
    return false;
  const attributes = issue["attributes"];
  const links = issue["relationships"];
  const relationType = (name: string) => {
    const link = isRecord(links) ? links[name] : undefined;
    const resource = isRecord(link) ? link["data"] : undefined;
    return isRecord(resource) && (hosted || isUuid(resource["id"]))
      ? resource["type"]
      : undefined;
  };
  return (
    isRecord(attributes) &&
    "key" in attributes &&
    (hosted ||
      attributes["type"] === issueTypes.code ||
      attributes["type"] === issueTypes["open-source"]) &&
    relationType("organization") === "organization" &&
    relationType("scan_item") === "project"
  );
}

function linkedSnykResources(data: Resource, json: boolean, hosted = false) {
  if (linkedSnykIssue(originalSnykResource(data, "issue", json), hosted))
    return true;
  if (!hosted && data["apiVersion"] !== snykRestApiVersion) return false;
  const project = originalSnykResource(data, "project", json);
  const attributes = project?.["attributes"];
  const nativeProject =
    project?.["type"] === "project" &&
    isUuid(project["id"]) &&
    isRecord(attributes) &&
    "origin" in attributes &&
    "type" in attributes;
  if (!nativeProject) {
    const target = originalSnykResource(data, "target", json);
    if (target?.["type"] !== "target" || !isUuid(target["id"])) return false;
  }
  if (!hosted) {
    // A project or target alone only identifies an unmarked row with the complete monitor scope.
    try {
      scope(data, data["apiOrigin"]);
    } catch {
      return false;
    }
  }
  return true;
}

function markedSnykIssue(finding: ExternalFinding) {
  return (
    snykRestId.test(finding.source_finding_id) ||
    isSnykRestFormat(finding.evidence.source_data?.["format"])
  );
}

export function isSnykRestFinding(finding: ExternalFinding): boolean {
  const data = finding.evidence.source_data;
  if (markedSnykIssue(finding)) return true;
  return Boolean(
    data &&
    (linkedSnykResources(data, true) || linkedSnykResources(data, false)),
  );
}

function bindSnykFinding(
  finding: ExternalFinding,
  references: readonly ExternalSourceRepository[],
  report: ReturnType<typeof savedReport>,
  retain?: (finding: ExternalFinding, source: Resource) => void,
) {
  const retained = record(
    finding.evidence.source_data,
    "Original Snyk REST issue evidence",
  );
  if (
    linkedSnykResources(retained, false, !!report || markedSnykIssue(finding))
  )
    throw new Error(
      "A Snyk REST finding must use the current collector's original JSON evidence.",
    );
  const format = retained["format"] ?? SNYK_REST_ISSUES_FORMAT;
  const document: Resource = { ...retained, format };
  const issue = parseHostedScannerJson(
    requiredText(document["issueJson"], "Snyk original issue"),
  );
  // A selected issue can retain any of its original monitor fields. Fill only those it omitted.
  const inherit = report && linkedSnykIssue(issue, true);
  let projected = false;
  let asset = report?.asset;
  for (const [field, value] of report?.fields ?? []) {
    if (document[field] === undefined && inherit) {
      document[field] = value;
      projected = true;
    } else if (document[field] !== value) {
      asset = undefined;
    }
  }
  asset ??= savedContext(document, references);
  const { source, repository } = asset;
  const { id: issueId, attributes } = selectedIssue(
    scopedIssue(issue, source),
    source,
  );
  const id = snykIssueId(attributes, source, retained["snykRestIssueKey"]);
  if (id !== finding.source_finding_id)
    throw new Error(
      "The normalized finding ID does not match the original Snyk issue key and project.",
    );
  projectSnykIssue(attributes, asset, { ...retained, format }, "local");
  if (retain) {
    retain(finding, {
      ...retained,
      ...(projected && source),
      format,
      snykRestIssueKey: attributes["key"],
      projectJson: source.projectJson,
      targetJson: source.targetJson,
      issueJson: stringifyHostedEvidence(issue),
    });
  }
  return { ...repository, issueId };
}

function readIssues(document: Resource, selected: Scope) {
  if (document["complete"] !== true)
    throw new Error("Expected a complete Snyk REST Issues export.");
  const url = issuesEndpoint(selected);
  const pages = array(document["pages"], "Snyk issue pages");
  if (!pages.length)
    throw new Error("Incomplete Snyk collection: no issue page.");
  const seen = new Set<string>();
  let cursor: string | null = null;
  const issues = pages.flatMap((value, index) => {
    const page = record(value, "Snyk saved page");
    if ((index !== 0 && cursor === null) || page["startingAfter"] !== cursor)
      throw new Error("Incomplete or inconsistent Snyk issue page sequence.");
    const parsed = issuePage(
      jsonApi(
        parseHostedScannerJson(
          requiredText(page["responseJson"], "Snyk original issue page"),
        ),
        "Snyk issue page",
      ),
      selected,
      url,
      seen,
      cursor,
    );
    cursor = parsed.next;
    return parsed.issues;
  });
  if (cursor !== null)
    throw new Error("Incomplete Snyk collection: missing next issue page.");
  return issues;
}

function records(parent: Resource, field: string) {
  const label = `Snyk ${field}`;
  return array(parent[field] ?? [], label).map((entry) => record(entry, label));
}

function problemIds(entries: Resource[], type?: string) {
  const ids = new Set<string>();
  for (const entry of entries) {
    if (type === undefined || entry["type"] === type)
      ids.add(requiredText(entry["id"], "Snyk problem or class ID"));
  }
  return [...ids];
}

function findingFilePath(value: unknown) {
  const path = hostedRepositoryPath(value);
  if (path?.endsWith("/.") || !repositoryFilePath(path)) return null;
  return path;
}

function packageEvidence(
  coordinates: Resource[],
  { manager, targetFile }: ReturnType<typeof projectContext>,
) {
  const manifest = findingFilePath(targetFile);
  const packages: ImportedPackage[] = [];
  for (const coordinate of coordinates) {
    const fixed = records(coordinate, "remedies").flatMap((remedy) => {
      const meta = remedy["meta"];
      return isRecord(meta) &&
        meta["schema_version"] === "package_vulnerability/v0"
        ? strings(record(meta["data"], "Snyk package remedy data")["fixed_in"])
        : [];
    });
    for (const representation of records(coordinate, "representations")) {
      if (!("dependency" in representation)) continue;
      const dependency = record(
        representation["dependency"],
        "Snyk dependency",
      );
      packages.push({
        name: requiredText(
          dependency["package_name"],
          "Snyk dependency package name",
        ),
        installed_version: requiredText(
          dependency["package_version"],
          "Snyk dependency package version",
        ),
        ecosystem: manager,
        manifest_path: manifest,
        fixed_versions: [...new Set(fixed)],
      });
    }
  }
  return packages;
}

function codeStartLine(region: unknown): number | null {
  const start = isRecord(region) ? region["start"] : undefined;
  const token = isRecord(start) ? hostedNumberToken(start["line"]) : undefined;
  const line = Number(token);
  return token &&
    isSafeNonNegativeInteger(line) &&
    line > 0 &&
    String(line) === canonicalNumber(token)
    ? line
    : null;
}

function codeEvidence(coordinates: Resource[], scm: boolean) {
  const locations: { path: string; line?: number | null }[] = [];
  const revisions = new Set<string | null>();
  for (const coordinate of coordinates) {
    for (const representation of records(coordinate, "representations")) {
      const value =
        representation["sourceLocation"] ?? representation["source_location"];
      if (value === undefined) continue;
      const location = record(value, "Snyk source location");
      revisions.add(text(location["commit_id"]));
      const path = findingFilePath(location["file"]);
      if (scm && path)
        locations.push({ path, line: codeStartLine(location["region"]) });
    }
  }
  return {
    locations,
    code_revision: revisions.size === 1 ? ([...revisions][0] ?? null) : null,
  };
}

function projectSnykIssue(
  attributes: Resource,
  { source, context }: ReturnType<typeof savedContext>,
  sourceData: Resource,
  target: ExternalImportTarget,
) {
  const code = source.product === "code";
  const status = attributes["status"];
  if (
    (status !== "open" && status !== "resolved") ||
    typeof attributes["ignored"] !== "boolean"
  )
    throw new Error(
      "Snyk issue must have a source status and an ignored flag.",
    );
  const updatedAt = requiredText(attributes["updated_at"], "Snyk updated_at");
  const updated = Date.parse(updatedAt);
  if (
    updatedAt.startsWith("0000") ||
    !issueTimestamp.test(updatedAt) ||
    !Number.isFinite(updated) ||
    updated < 0
  )
    throw new Error("Invalid Snyk issue updated_at.");
  const severity = requiredText(
    attributes["effective_severity_level"],
    "Snyk effective severity",
  );
  const problems = records(attributes, "problems");
  const rules = problemIds(problems, "rule");
  const activeCoordinates = records(attributes, "coordinates").filter(
    (coordinate) => status === "open" && coordinate["state"] === "open",
  );
  return validateExternalEvidence(
    {
      title: requiredText(attributes["title"], "Snyk issue title"),
      description: text(attributes["description"]),
      severity:
        severity === "info" ? "informational" : scannerSeverity(severity),
      advisory_ids: code ? [] : problemIds(problems),
      ...(code
        ? codeEvidence(activeCoordinates, context.scm)
        : {
            packages: packageEvidence(activeCoordinates, context),
          }),
      source_updated_at: Math.floor(updated / 1000),
      source_data: sourceData,
      ...(code && {
        details: {
          kind: "sast",
          repository: { url: source.sourceRepositoryUrl },
          scanner_origin: "Snyk Code",
          source_status: status,
          rule: rules.length === 1 ? { id: rules[0] } : null,
          weakness_ids: problemIds(records(attributes, "classes"), "weakness"),
        },
      }),
    },
    target,
  );
}

export function normalizeSnykIssues(
  input: unknown,
  target: ExternalImportTarget = "local",
  references: readonly ExternalSourceRepository[] = [],
): SnykIssuesFindings {
  const document = record(input, "Snyk REST Issues export");
  const asset = savedContext(document, references);
  const { source, repository } = asset;
  const issues = readIssues(document, source);
  // normalizeRecords identifies every row before projecting any evidence.
  const resourceCounts = new Map<string, number>();
  const result = normalizeRecords(
    issues,
    (issue) => {
      if (resourceCounts.get(resourceId(issue, "issue"))! > 1)
        throw new Error(
          "The saved Snyk report contains overlapping issue IDs.",
        );
      const attributes = record(issue["attributes"], "Snyk issue attributes");
      const sourceData = {
        ...source,
        snykRestIssueKey: attributes["key"],
        issueJson: stringifyHostedEvidence(issue),
      };
      return projectSnykIssue(attributes, asset, sourceData, target);
    },
    (issue) => {
      const identifier = resourceIdentifier(issue, "issue");
      const raw = issue["attributes"];
      const product = isRecord(raw) ? raw["type"] : undefined;
      // A missing product cannot establish that this resource belongs to another selection.
      if (
        isUuid(identifier) &&
        (!text(product) || product === issueTypes[source.product])
      ) {
        const id = identifier.toLowerCase();
        resourceCounts.set(id, (resourceCounts.get(id) ?? 0) + 1);
      }
      return snykIssueId(selectedIssueAttributes(issue, source), source);
    },
    target,
  );
  return {
    ...result,
    sourceRepositoryUrl: source.sourceRepositoryUrl,
    ...(repository.platform && {
      sourceRepositoryPlatform:
        repository.platform === "gitlab" ? "other" : repository.platform,
    }),
    snykRestContext: source,
  };
}

/** Reconcile the original records, normalized projections, and reader or destination URLs. */
export function snykRestImportRepository(
  input: ExternalFindings & Partial<SnykIssuesFindings>,
  provider: Provider,
  urls: Iterable<string> = [],
  trustedSources: readonly ExternalSourceRepository[] = [],
  retain?: (finding: ExternalFinding, source: Resource) => void,
  declaredCloudRepository?: string,
): ExternalSourceRepository | undefined {
  const report = savedReport(input.snykRestContext, trustedSources);
  const rows =
    report || input.findings.some(isSnykRestFinding)
      ? input.findings.map((finding) =>
          bindSnykFinding(finding, trustedSources, report, retain),
        )
      : [];
  const project = report?.asset.repository;
  const bindings = project ? [...rows, project] : rows;
  const first = bindings[0];
  const repositoryUrl = first?.url ?? declaredCloudRepository;
  if (!repositoryUrl) return;
  if (provider !== "snyk")
    throw new Error("Use the snyk provider for Snyk REST issues.");

  if (
    project &&
    rows.some(
      (row) =>
        (project.targetId && !row.targetId) ||
        (project.nativeUrl && !row.nativeUrl),
    )
  )
    throw new Error(
      "The selected Snyk finding is missing the report's native target. Keep its full project or omit the project to use the report context.",
    );
  for (const key of ["targetId", "integrationId", "deployment"] as const) {
    const ids = new Set(
      bindings.map((binding) => binding[key]).filter((id) => id !== undefined),
    );
    if (ids.size > 1)
      throw new Error(
        "The Snyk project scope names conflicting targets or integrations.",
      );
  }
  if (
    first &&
    bindings.some(
      ({ scm, scope }) =>
        scm !== first.scm ||
        scope.apiOrigin !== first.scope.apiOrigin ||
        scope.organizationId !== first.scope.organizationId ||
        scope.projectId !== first.scope.projectId ||
        scope.product !== first.scope.product,
    )
  )
    throw new Error(
      "The normalized finding does not match the retained Snyk project scope.",
    );

  const claims = new Set(bindings.map((binding) => binding.url));
  for (const binding of bindings)
    if (binding.nativeUrl) claims.add(binding.nativeUrl);
  if (input.sourceRepositoryUrl !== undefined)
    claims.add(input.sourceRepositoryUrl);
  for (const { evidence } of input.findings) {
    const typed = evidence.details?.repository?.url;
    if (typed) claims.add(typed);
    for (const native of snykRepositoryUrls(evidence.source_data, {
      normalizeGitRemote: false,
    }))
      claims.add(native);
  }
  if (new Set(rows.map(({ issueId }) => issueId)).size !== rows.length)
    throw new Error(
      "The normalized Snyk selection contains overlapping issue IDs.",
    );
  for (const url of urls) claims.add(url);
  // Saved SCM metadata can contradict a caller's mapping but cannot establish one.
  const allows = (platform: "github" | "gitlab") =>
    bindings.every((row) => !row.platform || row.platform === platform);
  const source = trustedScmBinding(repositoryUrl, trustedSources, {
    github: input.sourceRepositoryPlatform !== "other" && allows("github"),
    gitlab: input.sourceRepositoryPlatform !== "github" && allows("gitlab"),
  });
  for (const url of claims)
    if (!snykRestRepositoryMatches(source, url))
      throw new Error(
        "The normalized repository does not match the original Snyk project.",
      );
  return source;
}
