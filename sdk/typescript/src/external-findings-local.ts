import { wizRepositoryClaims } from "./wiz-findings.js";
import { hash } from "node:crypto";
import { lstat, stat } from "node:fs/promises";
import {
  tenableReportFormat,
  tenableSourceRepository,
} from "./tenable-findings.js";
import { join, relative, resolve, sep } from "node:path";
import { z } from "zod";
import { isDeepStrictEqual } from "node:util";
import {
  semgrepPlatformFindingBinding,
  semgrepPlatformReportScope,
  semgrepPlatformRepositoryReference,
  isSemgrepPlatformEvidence,
  semgrepReferenceMatches,
} from "./semgrep-platform-findings.js";
import {
  gitPathToHttpPath,
  gitServiceHostname,
  isPublicGitHost,
  gitTransportBytes,
  hostedRepositoryMatches,
  normalizeHostedGitRepositoryUrl,
} from "./hosted-git-repository.js";
import {
  checkRetainedTrivyProvider,
  checkTrivyReportProvider,
  localTrivySources,
  matchTrivyCheckout,
} from "./trivy-import.js";
import {
  readGitRemoteNames,
  readHostedGitRemotes,
} from "./hosted-git-remotes.js";
import {
  CodexSecurityError,
  InvalidTargetError,
  errorMessage,
} from "./errors.js";
import {
  externalImportDisposition,
  requireIdentity,
  sourcePositionCounter,
  validateSourceEnvelope,
  validateSourceRecords,
  NoPublishableFindingsError,
  cloneImportPreview,
  importSummary,
  reportForJson,
  sourceSummarySchema,
  snapshotImportOptions,
  snapshotNormalizedFindings,
  snapshotSourceRepositories,
  type ExternalFindings,
  type ExternalImportSummary,
  type ExternalSourceRepository,
} from "./external-findings.js";
import {
  cloudRepositoryUrlKey,
  type ExternalImportTarget,
  requireSafeJsonInteger,
  repositoryUrlKey,
  validateExternalEvidence,
} from "./external-import-contract.js";
import type {
  ExternalFindingEvidence,
  Provider,
} from "./external-import-models.js";
import {
  EXTERNAL_FINDINGS_PROVIDERS,
  EXTERNAL_FINDINGS_READERS,
  fileSourceDeclaration,
  localFindingRepositories,
  semgrepSarifRepositories,
  LOCAL_ONLY_PROVIDERS,
  requireCloudReader,
  type LocalFindingProvider,
} from "./external-findings-read.js";
import {
  crowdstrikeCheckout,
  crowdstrikeReportFormat,
  projectCrowdStrikeFinding,
} from "./crowdstrike-findings.js";
import {
  guardianFindingRepository,
  guardianSelectionFormat,
} from "./semgrep-guardian-findings.js";
import {
  hasGitMetadata,
  commandGitProtectionRoots,
} from "./local-git-metadata.js";
import {
  blackDuckReportRepositories,
  projectedBlackDuckRepositoryUrl,
} from "./blackduck-findings.js";
import {
  azureReposHttpsUrl,
  isGitHubCloudHost,
  isGitHubSshOverHttps,
  isGitSsh,
  parseGitRemote,
} from "./git-remote.js";
import { checkmarxSelection } from "./checkmarx-repository.js";
import { continuumReportRepositories } from "./continuum-findings.js";
import { veracodeReportRepositories } from "./veracode-findings.js";
import { inspectorReportRepository } from "./inspector-findings.js";
import { declaredScannerRepositoryUrl } from "./scanner-repository-url.js";
import { armorCodeRepositoryUrls } from "./armorcode-findings.js";
import { hasNativeApiiroData } from "./apiiro-findings.js";
import { sonarRepositoryUrls } from "./sonar-findings.js";
import { isRecord } from "./record.js";
import { dependabotRepository } from "./github-dependabot-findings.js";
import { retainedGitHubRepository } from "./github-findings.js";
import {
  type SnykIssuesFindings,
  snykRestImportRepository,
  snykRestCheckoutMatches,
} from "./snyk-rest-findings.js";
import {
  bundledPluginRoot,
  canonicalConfigPath,
  resolveInputPath,
  resolveParentTraversal,
  resolveWorkbenchStateDirectory,
  requireOutputOutsideRepositories,
  runWorkbench,
  sameInode,
  workbenchEnvironment,
  type WorkbenchCommandOptions,
} from "./runtime.js";
import {
  abortable,
  nullIfMissingFile,
  enclosingGitWorktreeRoot,
  gitMarkerRoot,
  gitOutput,
  normalizeRepository,
  nullIfMissingPath,
  readGitPointer,
} from "./targets.js";

const identity = z.string().min(1);
const count = z.int().nonnegative();
const revision = { id: identity, version: z.int().positive() };
const source = { provider: identity, sourceKey: identity, createdAt: identity };
const provenance = z.object({
  sourceRepositories: z
    .array(
      z.object({
        url: identity,
        platform: z.enum(["github", "gitlab"]).exactOptional(),
      }),
    )
    .exactOptional(),
  inspectorProjectMap: z.array(z.tuple([identity, identity])).exactOptional(),
});

export interface ExternalFindingProvenance extends z.infer<typeof provenance> {}

const storedFinding = z.object({
  ...revision,
  ...source,
  repository: identity,
  sourceFindingId: identity,
  // The evidence validator adds defaults. Preserve the exact stored projection.
  evidence: z.unknown().refine((value): value is ExternalFindingEvidence => {
    validateExternalEvidence(structuredClone(value), "local");
    return true;
  }),
  assessment: z.object({ state: z.literal("not_assessed") }),
  updatedAt: identity,
  provenance: provenance.exactOptional(),
});

/** A scanner source record, independent of a Codex assessment or completed scan. */
export interface StoredExternalFinding extends z.infer<typeof storedFinding> {
  /** Reader context required to publish this version without the original file. */
  provenance?: ExternalFindingProvenance;
}

export type StoredFindingVersion = Pick<
  StoredExternalFinding,
  "id" | "version"
>;

type LocalFindingPins =
  | {
      importId: string;
      findings?: never;
      /** Return an empty selection if the import is missing or any pinned version has changed. */
      ifCurrent?: boolean;
    }
  | {
      findings: readonly StoredFindingVersion[];
      importId?: never;
    };

export type LocalExternalFindingSelection = {
  repository: string;
} & LocalFindingPins;

export interface SelectedLocalExternalFindings extends Omit<
  ExternalFindings,
  "findings"
> {
  findings: StoredExternalFinding[];
}

const storedImport = z.object({
  ...source,
  importId: identity,
  count,
});
export interface StoredExternalImport extends z.infer<typeof storedImport> {}

const receipt = z.object({
  ...revision,
  receiptId: identity,
  outcome: z.enum(["created", "updated", "unchanged", "private_job"]),
  cloudFindingId: identity.exactOptional(),
});
export interface LocalFindingReceipt extends z.infer<typeof receipt> {}

const destination = z.object({
  cloudApiUrl: identity,
  accountId: identity,
  destinationId: identity,
});

const publication = receipt.extend({
  ...destination.shape,
  createdAt: identity,
});
export interface StoredFindingPublication extends z.infer<typeof publication> {}

export interface NormalizedLocalImportOptions {
  /** Local checkout or source directory to associate with these records. */
  repository: string;
  provider: string;
  /** Stable scanner organization/project/branch namespace across imports. */
  sourceKey: string;
  /** Verified Git repository URL for readers that bind a finding to a checkout. */
  sourceRepositoryUrl?: string;
  /** Full Inspector project ARNs mapped to independently verified repository URLs. */
  inspectorProjectMap?: ReadonlyMap<string, string>;
}

export interface LocalExternalImportDependencies {
  environment?: NodeJS.ProcessEnv;
  signal?: AbortSignal;
  runWorkbench?: typeof runWorkbench;
  /** Repository references supplied by a reader outside its projected evidence. */
  sourceRepositories?: readonly ExternalSourceRepository[];
  /** @internal Original checkout selection, shared across detection, preview and write. */
  verifyRepository?: (repository: string) => Promise<void>;
}

export interface LocalExternalImportPreview extends ExternalFindings {
  repository: string;
  source: {
    provider: string;
    source_key: string;
  };
}

export interface LocalExternalImportResult extends ExternalImportSummary {
  /** Present when the import saved a nonempty selection, including unchanged rows. */
  importId?: string;
  repository: string;
  findings: StoredExternalFinding[];
  counts: { created: number; updated: number; unchanged: number };
}

export interface PreparedLocalExternalImport {
  /** Every declared source matched a configured Git remote of the checkout. */
  matchesRepositoryRemote: boolean;
  preview: LocalExternalImportPreview;
  import(): Promise<LocalExternalImportResult>;
}

// Older Tenzai previews preserve the original UUID spelling.
function findingKey(provider: string | undefined, id: string) {
  return provider === "tenzai" ? id.toLowerCase() : id;
}

function validateLocalFindings(current: ExternalFindings, selected?: string) {
  checkNativeProvider(current.report?.["format"], selected, "local");
  const identities = new Set<string>();
  for (const finding of current.findings) {
    requireIdentity(finding.source_finding_id, "Source finding id");
    const id = finding.source_finding_id;
    const key = findingKey(selected, id);
    if (identities.has(key))
      throw new CodexSecurityError(
        `Duplicate source finding id ${JSON.stringify(id)}.`,
      );
    identities.add(key);
    if (!isRecord(finding.evidence))
      throw new CodexSecurityError("Imported evidence must be an object.");
    if (
      typeof finding.evidence.title !== "string" ||
      typeof finding.evidence.severity !== "string"
    )
      throw new CodexSecurityError(
        "Imported evidence requires a title and severity.",
      );
    checkNativeProvider(
      finding.evidence.source_data?.["format"],
      selected,
      "local",
    );
  }
}

function checkStoredNumber(value: number): void {
  if (!Number.isFinite(value))
    throw new TypeError(
      "Stored finding JSON cannot contain non-finite numbers.",
    );
  requireSafeJsonInteger(value, "Stored finding JSON");
}

const gitTransportPorts: Readonly<Record<string, string>> = {
  "http:": "80",
  "https:": "443",
  "ssh:": "22",
  "git+ssh:": "22",
  "ssh+git:": "22",
  "git:": "9418",
  "ftp:": "21",
  "ftps:": "990",
};

/** Compare transport forms without changing retained scanner evidence. */
interface RemoteRepositoryIdentity {
  key: string;
  account?: string;
  homeRelative?: boolean;
}

function sonarHostedHostname(hostname: string) {
  const name = gitServiceHostname(hostname.toLowerCase());
  return isPublicGitHost(name) ||
    ["ssh.github.com", "ssh.dev.azure.com", "dev.azure.com"].includes(name)
    ? name
    : undefined;
}

function remoteRepository(
  value: string,
  provider: Provider,
  bound: boolean,
  platform: Provider = provider,
  possibleSshHost?: string,
): RemoteRepositoryIdentity | undefined {
  if (/^[A-Za-z]:[\\/]/u.test(value)) return undefined;
  const transport = bound
    ? /^(?:ssh|git\+ssh|ssh\+git|git):\/\/([^/]*)(.*)$/isu.exec(value)
    : null;
  const authority = transport?.[1];
  const http = bound && /^https?:\/\//iu.test(value.trimStart());
  // Git decodes the authority before locating its path. An encoded delimiter
  // cannot prove a match to another spelling through WHATWG URL's hostname.
  if (
    authority &&
    (/%2f|[?#]/iu.test(authority) ||
      authority.slice(authority.lastIndexOf("@") + 1).includes("%"))
  )
    return { key: value };
  let remote;
  try {
    remote = parseGitRemote(value);
  } catch {
    return transport || http ? { key: "\0" + value } : undefined;
  }
  if (!remote || !Object.hasOwn(gitTransportPorts, remote.url.protocol))
    return undefined;
  const { url, path, scpStyle } = remote;
  const ssh = isGitSsh(url.protocol);
  const protocol = url.protocol === "http:" ? "http:" : "https:";
  const hosted = sonarHostedHostname(url.hostname);
  if (provider === "sonar" && hosted) url.hostname = hosted;
  const githubSshOverHttps = isGitHubSshOverHttps(url);
  let hostname = githubSshOverHttps ? "github.com" : url.hostname;
  // An unresolved SSH name can be a local Host alias. Only substitute the
  // supplied hostname when checking the path of an unverified manual mapping.
  if (possibleSshHost && ssh && (!hosted || hosted === "dev.azure.com"))
    hostname = sonarHostedHostname(possibleSshHost) ?? possibleSshHost;
  const port =
    githubSshOverHttps || url.port === gitTransportPorts[url.protocol]
      ? ""
      : url.port;
  // A GitHub source identifies a case-insensitive repository on custom Enterprise
  // hosts too; other providers can refer to VCS hosts with case-sensitive paths.
  const key = platform === "github" ? cloudRepositoryUrlKey : repositoryUrlKey;
  const origin = `${protocol}//${hostname}${port ? `:${port}` : ""}/`;
  if (!bound) return { key: key(origin + path) };

  if (!ssh && url.protocol !== "git:") {
    if (url.protocol === "http:" || url.protocol === "https:") {
      // libcurl and WHATWG differ on backslashes and encoded dot segments.
      const raw = /^https?:\/\/[^/\\?#\s]+(\/[^\\?#]*)?(?:[?#].*)?$/iu.exec(
        value,
      );
      if (!raw || /\/(?:%2e|\.%2e|%2e\.|%2e%2e)(?:\/|$)/iu.test(raw[1] ?? ""))
        return { key: "\0" + value };
    }
    const suffix = /[?#].*$/su.exec(value)?.[0] ?? "";
    // HTTP sends the query and omits fragment text from repository requests.
    if (suffix && !["http:", "https:"].includes(url.protocol))
      return { key: key(origin + path) + "\0" };
    return {
      key:
        key(origin + path) + suffix.replace(/#.*$/su, "#").replace(/\/$/u, ""),
    };
  }

  // Git passes the original path (including dot segments, '?' and '#') to upload-pack.
  if (!scpStyle && !transport) return { key: value };
  const gitPath = gitTransportBytes(transport?.[2] ?? path, scpStyle);
  const login = scpStyle
    ? /^([^@/:\s?#]+)@/u.exec(value)?.[1]
    : /^(.*)@/u.exec(authority ?? "")?.[1];
  const homeRelative =
    /^\/?~(?:\/|$)/u.test(gitPath) || (scpStyle && !/^[~/]/u.test(gitPath));
  const suffix = /[?#].*$/su.exec(gitPath);
  // Express upload-pack bytes as a URL path for comparison with the HTTP source.
  const name = gitPathToHttpPath(gitPath.slice(0, suffix?.index));
  // Azure's generated SCP clone URL spells spaces as %20, even though Git sends SCP paths literally.
  const azure =
    (provider === "sonar" || provider === "checkmarx") &&
    !(scpStyle && path.startsWith("/"))
      ? azureReposHttpsUrl(
          url,
          scpStyle ? name.replace(/%2520/gu, "%20") : name,
        )
      : undefined;
  // Keep the separator inside the path during normalization. A .git before
  // a literal ? or # is still part of the name Git sends to upload-pack.
  const repository = suffix
    ? key(origin + name + "\0") +
      suffix[0].replace(/\/$/u, "").replace(/\.git$/u, "")
    : key(azure ?? origin + name);
  return {
    key: repository,
    account: ssh && login ? gitTransportBytes(login, scpStyle) : undefined,
    // GitHub serves the same repository path through its SCP and SSH URLs.
    homeRelative:
      ssh && platform !== "github" && !isGitHubCloudHost(hostname.toLowerCase())
        ? homeRelative
        : undefined,
  };
}

function matchingRemote(
  left: RemoteRepositoryIdentity,
  right: RemoteRepositoryIdentity,
) {
  return (
    left.key === right.key &&
    (left.homeRelative === undefined ||
      right.homeRelative === undefined ||
      left.homeRelative === right.homeRelative) &&
    ((left.homeRelative === false && right.homeRelative === false) ||
      left.account === undefined ||
      right.account === undefined ||
      left.account === right.account)
  );
}

// Within one fetch key and home-relative mode, matchingRemote can use any
// account, the requested login, or an unspecified login.
function fetchAliasMatcher(
  rows: readonly { fetch: RemoteRepositoryIdentity }[],
) {
  const homes = Map.groupBy(rows, ({ fetch }) => fetch.homeRelative);
  const accounts = Array.from(
    homes.values(),
    (group) => new Map(group.map(({ fetch }) => [fetch.account, fetch])),
  );
  return (fetch: RemoteRepositoryIdentity) =>
    accounts.some((group) =>
      [
        group.values().next().value,
        group.get(fetch.account),
        group.get(undefined),
      ].some(
        (candidate) =>
          candidate !== undefined && matchingRemote(fetch, candidate),
      ),
    );
}

function fetchAliasMatchers<
  Row extends { fetch: RemoteRepositoryIdentity },
  Key,
>(rows: readonly Row[], key: (row: Row) => Key) {
  return new Map(
    Array.from(
      Map.groupBy(rows, key),
      ([name, group]) => [name, fetchAliasMatcher(group)] as const,
    ),
  );
}

/** A credential-free Sonar repository binding from a supported Git fetch transport. */
export function sonarRepositoryForRemote(origin: string): string | undefined {
  try {
    if (/[\s\\\p{Cc}?#]/u.test(origin)) return;
    const remote = parseGitRemote(origin);
    if (!remote) return;
    const { url } = remote;
    // Git dispatches remote helpers by the literal scheme, while URL lowercases it.
    if (!remote.scpStyle && !origin.startsWith(url.protocol + "//")) return;
    // Git passes literal SSH paths to upload-pack. URL.pathname collapses dot segments.
    const path = remote.scpStyle
      ? remote.path
      : /^[^:/]+:\/\/[^/]+\/(.+)$/u.exec(origin)?.[1];
    if (!path) return;
    const hostname = url.hostname.toLowerCase();
    let candidate: string | undefined;
    if (url.protocol === "http:" || url.protocol === "https:") {
      candidate = `${url.origin}/${path}`;
    } else if (url.username === "git" && isGitHubSshOverHttps(url)) {
      candidate = `https://github.com/${path}`;
    } else if (
      isGitSsh(url.protocol) &&
      url.username === "git" &&
      (!url.port || url.port === "22") &&
      isPublicGitHost(hostname)
    ) {
      candidate = `https://${hostname}/${path}`;
    } else {
      candidate = azureReposHttpsUrl(url, path);
    }
    if (!candidate) return;
    const source = declaredScannerRepositoryUrl(
      candidate.replace(/\.git$/iu, ""),
      "Sonar",
      "local",
    );
    const candidateRemote = remoteRepository(origin, "sonar", true);
    const target = remoteRepository(source, "sonar", true);
    if (isGitSsh(url.protocol) && candidateRemote?.account !== "git") return;
    return candidateRemote && target && matchingRemote(candidateRemote, target)
      ? source
      : undefined;
  } catch {
    return undefined;
  }
}

/** Use the same executable and configuration boundaries for every Git query proving a binding. */
export function boundGitWorktree(
  repository: string,
  protectedRoots: string | readonly string[],
  environment: NodeJS.ProcessEnv | undefined,
  signal?: AbortSignal,
) {
  return enclosingGitWorktreeRoot(repository, signal, {
    requireIfPresent: true,
    readGit: (directory, args) =>
      gitOutput(directory, args, signal, {
        protectedRoots,
        sourceEnvironment: environment,
      }),
  });
}

function localRepositoryResolver(
  provider: Provider,
  sources: readonly ExternalSourceRepository[],
  bound: boolean,
  defaultPlatform: Provider = provider,
) {
  const asGitHub = (url: string) =>
    remoteRepository(url, provider, bound, "github");
  const githubKeys = new Set<string>();
  sources.forEach((source) => {
    if (source.platform !== "github") return;
    const remote = asGitHub(source.url);
    if (remote) githubKeys.add(remote.key);
  });
  function knownGitHub(url: string) {
    if (!githubKeys.size) return;
    const remote = asGitHub(url);
    return remote && githubKeys.has(remote.key) ? remote : undefined;
  }
  return {
    platformFor: (source: ExternalSourceRepository) =>
      source.platform === "github" || knownGitHub(source.url)
        ? "github"
        : defaultPlatform,
    identify: (url: string) =>
      knownGitHub(url) ??
      remoteRepository(url, provider, bound, defaultPlatform) ?? { key: url },
  };
}

function sameScannerRepositories(
  remotes: Iterable<RemoteRepositoryIdentity>,
): boolean {
  let known: RemoteRepositoryIdentity | undefined;
  for (const remote of remotes) {
    if (known && !matchingRemote(known, remote)) return false;
    // HTTPS does not specify the login or path interpretation carried by SSH.
    known = {
      key: remote.key,
      account: remote.account ?? known?.account,
      homeRelative: remote.homeRelative ?? known?.homeRelative,
    };
  }
  return true;
}

/** @internal */
export interface ConfiguredFetchRemote {
  name: string;
  url: string;
}

type CheckoutOptions = {
  protectedRoot: readonly string[];
  environment: WorkbenchCommandOptions["environment"];
  signal?: AbortSignal;
};

function canonicalCallerDirectory(signal?: AbortSignal) {
  return abortable(() => canonicalConfigPath(process.cwd()), signal);
}

/** @internal Effective fetch URLs from the selected, protected checkout. */
export async function configuredFetchRemotes(
  repository: string,
  provider: Provider,
  { protectedRoot, environment, signal }: CheckoutOptions,
): Promise<ConfiguredFetchRemote[]> {
  if (!(await hasGitMetadata(repository, signal))) return [];
  const gitProtectedRoots = [...protectedRoot];
  // The Sonar caller includes the discovered Git roots for both checkouts.
  if (provider !== "sonar")
    gitProtectedRoots.push(await canonicalCallerDirectory(signal));
  if (
    provider === "sonar" &&
    !(await boundGitWorktree(
      repository,
      gitProtectedRoots,
      environment,
      signal,
    ))
  )
    return [];
  const readGit = (args: readonly string[]) =>
    abortable(
      () =>
        gitOutput(repository, args, signal, {
          overrides: { LC_ALL: "C" },
          protectedRoots: gitProtectedRoots,
          sourceEnvironment: environment,
        }),
      signal,
    );
  const remoteNames = await readGitRemoteNames(readGit, signal);
  if (remoteNames === undefined) return [];
  const remotes: ConfiguredFetchRemote[] = [];
  const firstUrlOnly = provider === "sonar" || provider === "checkmarx";
  for (const name of remoteNames.split(/\r?\n/u).filter(Boolean)) {
    if (firstUrlOnly) {
      // Git fetches from only the first URL, after insteadOf rewrites.
      const url = await readGit(["remote", "get-url", "--", name]);
      if (/[\r\n]/u.test(url))
        throw new CodexSecurityError(
          "A configured Git remote URL contains a line break. Configure each fetch URL as a separate Git value.",
        );
      remotes.push({ name, url });
    } else {
      const urls = await readGit(["remote", "get-url", "--all", "--", name]);
      for (const url of urls.split(/\r?\n/u)) remotes.push({ name, url });
    }
  }
  return remotes;
}

async function inspectHostedCheckout(
  repository: string,
  { protectedRoot, environment, signal }: CheckoutOptions,
) {
  if (!(await hasGitMetadata(repository, signal)))
    return { hasMetadata: false };
  const remotes = await readHostedGitRemotes(
    repository,
    [...protectedRoot, await canonicalCallerDirectory(signal)],
    environment,
    signal,
  );
  return { hasMetadata: true, remotes };
}

/** @internal Check imported source claims against the selected checkout. */
export async function requireMatchingRepository(
  repository: string,
  provider: Provider,
  options: CheckoutOptions & {
    sources: readonly ExternalSourceRepository[];
    strictSources?: ReadonlyMap<string, Provider>;
    independentUrls?: ReadonlySet<string>;
    hosted?: readonly ExternalSourceRepository[];
    platformFor?: (
      source: ExternalSourceRepository,
      bound: boolean,
    ) => Provider;
    snyk?: ReturnType<typeof snykRestImportRepository>;
    possibleSshHost?: string;
    fetchRemotes?: readonly ConfiguredFetchRemote[];
    isCheckmarxSource?: (url: string) => boolean;
  },
): Promise<boolean> {
  const { sources, snyk, isCheckmarxSource } = options;
  const hosted = snyk ? [snyk] : (options.hosted ?? []);
  if (!sources.length && !hosted.length) return false;
  const mismatch = (url: string) =>
    new CodexSecurityError(
      `Imported repository ${JSON.stringify(url)} does not match a configured remote of ${repository}. Select the matching local repository.`,
    );
  let allSourcesMatched = true;
  if (hosted.length) {
    const { remotes } = await inspectHostedCheckout(repository, options);
    allSourcesMatched = remotes !== undefined;
    if (remotes) {
      for (const source of hosted) {
        const matches = (remote: string) =>
          snyk
            ? snykRestCheckoutMatches(snyk, remote)
            : hostedRepositoryMatches(source, remote);
        if (!remotes.some(matches)) throw mismatch(source.url);
      }
    }
    if (snyk || !sources.length) return allSourcesMatched;
  }
  const remoteProvider = (checkmarx?: boolean) =>
    checkmarx && provider !== "sonar" ? "checkmarx" : provider;
  const remotes =
    options.fetchRemotes ??
    (await configuredFetchRemotes(
      repository,
      remoteProvider(Boolean(isCheckmarxSource)),
      options,
    ));
  const boundProvider =
    provider === "sonar" ||
    provider === "checkmarx" ||
    provider === "continuum" ||
    provider === "inspector" ||
    provider === "blackduck" ||
    provider === "veracode";
  const comparable: string[] = [];
  const unverified: string[] = [];
  for (const { url: remote } of remotes) {
    const verified =
      provider === "sonar" ? sonarRepositoryForRemote(remote) : remote;
    if (verified) comparable.push(verified);
    else if (!/[\s\\\p{Cc}?#]/u.test(remote)) unverified.push(remote);
  }
  for (const source of sources) {
    const strict = options.strictSources?.get(source.url);
    const bound = boundProvider || strict !== undefined;
    const platform = options.independentUrls?.has(source.url)
      ? provider
      : (strict ?? options.platformFor?.(source, bound) ?? provider);
    const sourceProvider = remoteProvider(isCheckmarxSource?.(source.url));
    const identity = (url: string, fallbackHost?: string) =>
      remoteRepository(url, sourceProvider, bound, platform, fallbackHost);
    const targets = comparable.flatMap((remote) => identity(remote) ?? []);
    const target = identity(source.url);
    if (target && targets.some((remote) => matchingRemote(remote, target)))
      continue;
    allSourcesMatched = false;
    // A custom SSH upstream can agree with a manual mapping even when a
    // recognized HTTPS remote points at a fork. It cannot prove a Cloud binding.
    const configured = unverified.flatMap(
      (remote) => identity(remote, options.possibleSshHost) ?? [],
    );
    if (target && configured.some((remote) => matchingRemote(remote, target)))
      continue;
    if (targets.length || configured.length) throw mismatch(source.url);
  }
  return allSourcesMatched;
}

/** @internal Bind previews and deferred writes to the selected checkout. */
export async function selectLocalImportRepository(
  requested: string,
  signal?: AbortSignal,
) {
  const inspect = (path: string) =>
    abortable(
      () => stat(path, { bigint: true }).catch(nullIfMissingPath),
      signal,
    );
  const selected = await inspect(requested);
  if (!selected?.isDirectory())
    throw new InvalidTargetError(`Repository is not a directory: ${requested}`);
  // A different checkout can reuse the directory, or just replace its Git
  // metadata. Linked worktrees point to their metadata through a regular file.
  async function gitIdentity(path: string) {
    const root = await gitMarkerRoot(path, signal, "nearest");
    if (!root) return;
    const marker = join(root, ".git");
    const entry = await inspect(marker);
    if (!entry) return;
    const { dev, ino, birthtimeNs } = entry;
    const pointer = entry.isFile()
      ? await abortable(() => readGitPointer(marker, signal, "latin1"), signal)
      : undefined;
    return { dev, ino, birthtimeNs, pointer };
  }
  const git = await gitIdentity(requested);
  const verifyRepository = async (repository: string) => {
    const destination = await inspect(repository);
    // Filesystems can immediately recycle a deleted directory's inode.
    if (
      !destination?.isDirectory() ||
      !sameInode(selected, destination) ||
      selected.birthtimeNs !== destination.birthtimeNs ||
      !isDeepStrictEqual(git, await gitIdentity(repository))
    )
      throw new InvalidTargetError(
        `Repository path changed while reading external findings: ${requested}`,
      );
  };
  // A saved review must identify the same physical checkout across processes.
  verifyRepository.identity = hash(
    "sha256",
    JSON.stringify(
      [requested, selected.dev, selected.ino, selected.birthtimeNs, git],
      (_, value: unknown) =>
        typeof value === "bigint" ? String(value) : value,
    ),
  );
  return verifyRepository;
}

/** @internal Resolve and protect the local checkout and workbench state directory. */
async function localContext<Mode extends "read" | "import">(
  selectedRepository: string,
  dependencies: LocalExternalImportDependencies,
  mode: Mode,
) {
  const { signal, runWorkbench: execute = runWorkbench } = dependencies;
  signal?.throwIfAborted();
  const environment = workbenchEnvironment(
    dependencies.environment ?? process.env,
  );
  const requested = resolveInputPath(
    selectedRepository,
    process.cwd(),
    environment,
  );
  const path = await abortable(() => resolveParentTraversal(requested), signal);
  const repository =
    mode === "read"
      ? await abortable(() => canonicalConfigPath(path), signal)
      : await normalizeRepository(path, signal);
  const verify =
    mode === "import"
      ? (dependencies.verifyRepository ??
        (await selectLocalImportRepository(repository, signal)))
      : undefined;
  const lexicalPath = resolve(requested);
  const lexicalRepository =
    lexicalPath === resolve(path)
      ? repository
      : await abortable(() => canonicalConfigPath(lexicalPath), signal);
  const resolveState = () =>
    abortable(
      () =>
        resolveWorkbenchStateDirectory(environment.CODEX_SECURITY_STATE_DIR),
      signal,
    );
  const state = await resolveState();
  function protect(paths: readonly string[]) {
    const roots = [...new Set(paths)];
    requireOutputOutsideRepositories(roots, state.canonical, "runtime");
    return roots;
  }
  const gitRoots = await abortable(
    () =>
      commandGitProtectionRoots(path, environment, signal, {
        requestedPaths: [lexicalPath, lexicalRepository],
      }),
    signal,
  );
  const protectedRoot = protect([
    repository,
    ...(mode === "read" ? [lexicalRepository] : []),
    ...gitRoots,
  ]);
  const options = {
    pluginRoot: await abortable(() => bundledPluginRoot(), signal),
    environment,
    stateDirectory: state.stateDirectory,
    protectedRoot,
    signal,
    failureMessage: "Could not access imported local findings",
  };
  // Capture bytes now. Recheck the working directory when a deferred import actually runs.
  function prepare<
    K extends (Mode extends "import"
      ? "store-checked-external-findings" | "read-external-versions"
      : Exclude<keyof LocalFindingCommands, "store-checked-external-findings">),
  >(
    command: K,
    input: LocalFindingCommands[K],
    recheck?: (options: CheckoutOptions) => Promise<void>,
  ) {
    const payload = JSON.stringify({ repository, ...input });
    async function verifyDestination() {
      signal?.throwIfAborted();
      if (!verify) return protectedRoot;
      await verify(repository);
      const current = await abortable(
        () => commandGitProtectionRoots(repository, environment, signal),
        signal,
      );
      const roots = protect([...protectedRoot, ...current]);
      await recheck?.({ environment, protectedRoot: roots, signal });
      if (!isDeepStrictEqual(await resolveState(), state))
        throw new InvalidTargetError(
          "The workbench state directory changed after preview. Review the import again.",
        );
      await verify(repository);
      return roots;
    }
    return async () => {
      if (!verify)
        return abortable(() => execute(options, [command], payload), signal);
      const roots = await verifyDestination();
      signal?.throwIfAborted();
      if (command === "read-external-versions")
        return abortable(
          () =>
            execute({ ...options, protectedRoot: roots }, [command], payload),
          signal,
        );
      // After the helper receives commit approval, await its actual result.
      return execute(
        {
          ...options,
          protectedRoot: roots,
          verifyImport: async () => {
            await verifyDestination();
          },
        },
        [command],
        payload,
      );
    };
  }
  return { repository, selectedPath: path, options, prepare };
}

/** Prepare scanner evidence without writing state or performing a security assessment. */
export async function prepareNormalizedLocalImport(
  input: ExternalFindings,
  options: NormalizedLocalImportOptions,
  dependencies: LocalExternalImportDependencies = {},
): Promise<PreparedLocalExternalImport> {
  const { signal } = dependencies;
  signal?.throwIfAborted();
  const settings = snapshotImportOptions(options);
  const reader = EXTERNAL_FINDINGS_READERS.find(
    (name) => name === settings.provider,
  );
  // Existing custom parsers may also use the modelscan name.
  if (reader && reader !== "modelscan")
    return prepareLocalImport(
      input,
      { ...settings, provider: EXTERNAL_FINDINGS_PROVIDERS[reader] },
      dependencies,
    );

  const references = snapshotSourceRepositories(
    dependencies.sourceRepositories,
  );
  requireIdentity(settings.provider, "Provider");
  requireIdentity(settings.sourceKey, "Source key");
  const current = snapshotNormalizedFindings(input, checkStoredNumber);
  validateSourceEnvelope(current);
  return prepareCustomLocalImport(current, settings, dependencies, references);
}

async function prepareCustomLocalImport(
  current: ExternalFindings,
  settings: NormalizedLocalImportOptions,
  dependencies: LocalExternalImportDependencies,
  references: readonly ExternalSourceRepository[],
) {
  validateLocalFindings(current);
  validateSourceRecords(current, "custom");

  const platform = references.find((ref) => ref.platform)?.platform;
  const urls = new Set(references.map(({ url }) => url));
  if (settings.sourceRepositoryUrl !== undefined)
    urls.add(settings.sourceRepositoryUrl);
  for (const finding of current.findings) {
    finding.evidence = validateExternalEvidence(finding.evidence, "local");
    const repository = finding.evidence.details?.repository;
    if (repository) urls.add(repository.url);
  }
  const sources = Array.from(urls, (url) => ({
    url: declaredScannerRepositoryUrl(url, settings.provider, "local"),
    platform,
  }));
  const [source] = sources;
  const context = await localContext(
    settings.repository,
    dependencies,
    "import",
  );
  async function matches(options: CheckoutOptions) {
    if (!source) return false;
    if (
      references.some((ref) => ref.platform && ref.platform !== platform) ||
      sources.some(({ url }) => !hostedRepositoryMatches(source, url))
    )
      throw new CodexSecurityError(
        "The findings declare conflicting source repositories.",
      );
    const { remotes } = await inspectHostedCheckout(
      context.repository,
      options,
    );
    const matched =
      remotes?.some((remote) => hostedRepositoryMatches(source, remote)) ??
      false;
    if (
      !matched &&
      remotes?.some((remote) =>
        /^https?:\/\//iu.test(
          normalizeHostedGitRepositoryUrl(
            remote,
            undefined,
            platform !== undefined,
          ),
        ),
      )
    )
      throw new CodexSecurityError(
        `Imported repository ${JSON.stringify(source.url)} does not match a configured fetch remote of ${context.repository}.`,
      );
    return matched;
  }
  return preparedLocalStorage(
    current,
    settings,
    context,
    await matches(context.options),
    {
      sourceRepositories: sources,
    },
    matches,
  );
}

// A scanner can repeat the same repository reference for every finding in a run.
export function distinctSourceRepositories(
  sources: readonly ExternalSourceRepository[],
) {
  const seen = new Map<ExternalSourceRepository["platform"], Set<string>>();
  return sources.filter(({ url, platform }) => {
    const urls = seen.get(platform) ?? new Set<string>();
    if (urls.has(url)) return false;
    urls.add(url);
    seen.set(platform, urls);
    return true;
  });
}

const checkoutReaders = {
  ...LOCAL_ONLY_PROVIDERS,
  tenable: {
    name: "Tenable",
    format: tenableReportFormat,
    checkout: tenableSourceRepository.bind(null, "local"),
  },
  crowdstrike: {
    name: "CrowdStrike",
    format: crowdstrikeReportFormat,
    checkout: crowdstrikeCheckout,
  },
} as const;

function needsCheckout(
  provider: string,
): provider is keyof typeof checkoutReaders {
  return Object.hasOwn(checkoutReaders, provider);
}

const providersByFormat = new Map<unknown, keyof typeof checkoutReaders>(
  Object.keys(checkoutReaders)
    .filter(needsCheckout)
    .map((provider) => [checkoutReaders[provider].format, provider]),
);

export function checkNativeProvider(
  format: unknown,
  selected: string | undefined,
  target: ExternalImportTarget,
) {
  const provider = providersByFormat.get(format);
  if (!provider) return;
  if (target === "cloud") requireCloudReader({ provider });
  if (provider !== selected)
    throw new CodexSecurityError(
      provider === "modelscan"
        ? "ModelScan evidence requires the native JSON report to verify model paths."
        : `Retained ${checkoutReaders[provider].name} evidence requires the ${provider} provider.`,
    );
}

async function bindScannerCheckout(
  source: ExternalSourceRepository,
  name: string,
  { repository, options }: { repository: string; options: CheckoutOptions },
  allowPlainDirectory = false,
) {
  const { hasMetadata, remotes } = await inspectHostedCheckout(
    repository,
    options,
  );
  // Local FCS verifies individual file hashes and can scan a plain directory.
  if (!hasMetadata && allowPlainDirectory) return false;
  if (!remotes?.some((remote) => hostedRepositoryMatches(source, remote)))
    throw new CodexSecurityError(
      `${name}'s source repository must match a configured Git fetch remote of the selected checkout.`,
    );
  return true;
}

/** Verify the native FCS paths, then project Cloud locations and IDs from the Git root. */
export async function prepareCrowdStrikeCloudReport(
  input: ExternalFindings,
  declared: string | undefined,
  references: readonly ExternalSourceRepository[],
  checkout: string,
  dependencies: Pick<LocalExternalImportDependencies, "environment" | "signal">,
  localSourceIds = new Map<string, string>(),
) {
  const context = await localContext(checkout, dependencies, "import");
  const root = await boundGitWorktree(
    context.repository,
    context.options.protectedRoot,
    context.options.environment,
    dependencies.signal,
  );
  if (!root)
    throw new CodexSecurityError(
      "CrowdStrike Cloud imports require a Git worktree for the selected checkout.",
    );
  const prefix = relative(root, context.repository).split(sep).join("/");
  const source = await crowdstrikeCheckout(
    input,
    declared,
    references,
    context,
    dependencies.signal,
    prefix,
  );
  if (!source)
    throw new CodexSecurityError(
      "CrowdStrike Cloud imports require a verified source repository URL.",
    );
  await bindScannerCheckout(source, checkoutReaders.crowdstrike.name, context);
  const report: ExternalFindings = {
    ...input,
    findings: [],
    excluded: [...input.excluded],
  };
  const nextPosition = sourcePositionCounter(input.excluded);
  for (const finding of input.findings) {
    const position = nextPosition();
    const projected = projectCrowdStrikeFinding(finding, prefix);
    const id = projected.source_finding_id;
    if (localSourceIds.has(id))
      throw new CodexSecurityError(
        `Duplicate source finding id ${JSON.stringify(id)}.`,
      );
    localSourceIds.set(id, finding.source_finding_id);
    // The Git prefix can push a previously valid path or row over a Cloud limit.
    try {
      validateExternalEvidence(projected.evidence);
      report.findings.push(projected);
    } catch (error) {
      report.excluded.push({
        position,
        source_finding_id: finding.source_finding_id,
        reason: errorMessage(error),
      });
    }
  }
  report.excluded.sort((a, b) => a.position - b.position);
  if (!report.findings.length) throw new NoPublishableFindingsError(report);
  return { source, report, localSourceIds };
}

type FileRepositories = {
  sourceRepositories: readonly ExternalSourceRepository[];
  githubInventoryIds?: ReadonlySet<string>;
};
type LocalRow = ExternalFindings["findings"][number];

// Capture claims before pooling the references needed to save the selection.
// A custom GitHub host may be declared by the caller, a row's own asset or
// its joined inventory entry. A sibling cannot authorize case folding.
function captureLocalRepositories(
  provider: Provider,
  findings: readonly LocalRow[],
  projected: ReadonlySet<LocalRow>,
  readerSources: readonly ExternalSourceRepository[],
  file?: FileRepositories,
  declared?: string,
) {
  const nativeSources = new Map<LocalRow, ExternalSourceRepository[]>();
  const parsed = [...(file?.sourceRepositories ?? [])];
  const independentUrls = new Set<string>();
  const intrinsic =
    provider === "wiz" ||
    (!file && (provider === "endor" || provider === "snyk"));
  const inspectAll =
    !!declared || (projected.size > 0 && readerSources.length > 0);
  const reader = localRepositoryResolver(provider, readerSources, false);
  const declaration = localRepositoryResolver(provider, readerSources, true);
  for (const row of findings) {
    if (!intrinsic && !inspectAll && !projected.has(row)) continue;
    if (
      provider === "endor" &&
      !isRecord(row.evidence.source_data?.["runContext"])
    )
      continue;
    const mode =
      inspectAll || file || projected.has(row) ? "native" : "normalized";
    if (provider !== "wiz") {
      const native = localFindingRepositories(provider, row, mode);
      if (native.length) nativeSources.set(row, native);
      if (intrinsic) for (const source of native) parsed.push(source);
      continue;
    }
    const wiz = wizRepositoryClaims(row, mode, file?.githubInventoryIds);
    const native = wiz.native ? [wiz.native] : [];
    if (wiz.native) {
      nativeSources.set(row, native);
      parsed.push(wiz.native);
    }
    const claims = wiz.typed ? [...native, wiz.typed] : native;
    const own = localRepositoryResolver(provider, native, false);
    for (const claim of claims) {
      if (
        own.platformFor(claim) === "github" ||
        reader.platformFor(claim) === "github"
      )
        continue;
      independentUrls.add(claim.url);
      if (
        declared &&
        !matchingRemote(
          declaration.identify(claim.url),
          declaration.identify(declared),
        )
      )
        throw new CodexSecurityError(
          "The declared repository does not match the normalized finding source.",
        );
    }
  }
  return {
    nativeSources,
    parsedSources: distinctSourceRepositories(parsed),
    independentUrls,
  };
}

/** @internal Prepare evidence using settings captured by either local import entrypoint. */
export async function prepareLocalImport(
  input: ExternalFindings & Partial<SnykIssuesFindings>,
  options: NormalizedLocalImportOptions & { provider: LocalFindingProvider },
  dependencies: LocalExternalImportDependencies,
  readerSources = distinctSourceRepositories(
    snapshotSourceRepositories(dependencies.sourceRepositories),
  ),
  parsedInput?: FileRepositories,
  fetchRemotes?: readonly ConfiguredFetchRemote[],
  chooseVersions?: ChooseVersions,
): Promise<PreparedLocalExternalImport> {
  requireIdentity(options.sourceKey, "Source key");
  const { provider, sourceRepositoryUrl } = options;
  // Snyk REST binds declarations with its own SCM rules below.
  const normalizedSource =
    sourceRepositoryUrl !== undefined &&
    (parsedInput === undefined ||
      (provider === "snyk" && !input.snykRestContext))
      ? declaredScannerRepositoryUrl(sourceRepositoryUrl, provider, "local")
      : fileSourceDeclaration(provider, sourceRepositoryUrl, "local");
  const current = snapshotNormalizedFindings(
    input,
    checkStoredNumber,
    "local",
    options.provider,
  );
  if (parsedInput === undefined) {
    validateSourceEnvelope(current);
    // Custom parsers used this name before the native reader existed.
    if (provider === "apiiro" && !hasNativeApiiroData(current))
      return prepareCustomLocalImport(
        current,
        options,
        dependencies,
        readerSources,
      );
  }
  validateLocalFindings(current, options.provider);
  checkTrivyReportProvider(options.provider, current.report);
  let dependabotSource: string | undefined;
  for (const finding of current.findings) {
    checkRetainedTrivyProvider(options.provider, finding, "local");
    if (options.provider !== "github") continue;
    const native = dependabotRepository(finding);
    if (!native) continue;
    const claimed = finding.evidence.details?.repository?.url;
    if (
      claimed &&
      cloudRepositoryUrlKey(claimed) !== cloudRepositoryUrlKey(native)
    )
      throw new CodexSecurityError(
        "The normalized repository does not match the original Dependabot alert.",
      );
    if (dependabotSource && dependabotSource !== native)
      throw new CodexSecurityError(
        "Select Dependabot alerts from only one GitHub host and repository.",
      );
    dependabotSource = native;
  }
  if (parsedInput === undefined) validateSourceRecords(current, "reader");
  const context = await localContext(
    options.repository,
    dependencies,
    "import",
  );
  if (needsCheckout(provider)) {
    const local = checkoutReaders[provider];
    const source = await local.checkout(
      current,
      options.sourceRepositoryUrl,
      [
        ...readerSources,
        ...distinctSourceRepositories(parsedInput?.sourceRepositories ?? []),
      ],
      { repository: context.repository, sourceKey: options.sourceKey },
      dependencies.signal,
    );
    const matches = (options: CheckoutOptions) =>
      source
        ? bindScannerCheckout(
            source,
            local.name,
            { repository: context.repository, options },
            provider === "crowdstrike",
          )
        : Promise.resolve(false);
    return preparedLocalStorage(
      current,
      options,
      context,
      await matches(context.options),
      source ? { sourceRepositories: [source] } : {},
      matches,
      chooseVersions,
    );
  }
  const { repository, options: workbenchOptions } = context;
  const sources = new Map<string, ExternalSourceRepository>();
  const inspector = inspectorReportRepository(
    provider,
    current.findings,
    "local",
    options.inspectorProjectMap,
  );
  const checkmarx = checkmarxSelection(
    provider,
    current.findings,
    current.report,
    "local",
  );
  const projected = current.findings.filter(
    (finding) =>
      (provider !== "blackduck" &&
        projectedBlackDuckRepositoryUrl(finding, "local")) ||
      checkmarx.projections.has(finding),
  );
  const mixed = projected.length > 0 && readerSources.length > 0;
  const { nativeSources, parsedSources, independentUrls } =
    captureLocalRepositories(
      provider,
      current.findings,
      new Set(projected),
      readerSources,
      parsedInput,
      normalizedSource,
    );
  const references = [...readerSources, ...parsedSources];
  const scoped = localRepositoryResolver(
    provider,
    options.inspectorProjectMap
      ? []
      : [
          ...references,
          ...Array.from(nativeSources.values()).flat(),
          ...(inspector ? [inspector] : []),
        ],
    true,
  );
  const { platformFor, identify } = scoped;
  // A hint from an independent reader applies across projected rows. A native
  // GitHub asset in one row only identifies the platform of that row's claims.
  const reader = localRepositoryResolver(provider, readerSources, true);
  const nativeGitHub = localRepositoryResolver(provider, [], true, "github");
  const sameRepositories = (urls: Iterable<string>) =>
    sameScannerRepositories(Array.from(urls, identify));
  const bound = blackDuckReportRepositories(
    provider,
    current.findings,
    "local",
    sameRepositories,
  );
  const checkmarxRepository = checkmarx.repositories(sameRepositories);
  for (const repositories of [
    veracodeReportRepositories,
    continuumReportRepositories,
  ]) {
    for (const source of repositories(
      provider,
      current.findings,
      "local",
      sameRepositories,
    ).values()) {
      sources.set(source.url, source);
    }
  }
  const strictSources = new Map<string, Provider>();
  const checkmarxKeys = new Set<string>();
  const hostedSources = new Map<string, ExternalSourceRepository>();
  const semgrepReportScope = semgrepPlatformReportScope(
    current,
    provider,
    readerSources,
  );
  const semgrepPlatformRepositoryUrl = semgrepReportScope?.url;
  function addSemgrepSource(url: string) {
    if (provider !== "semgrep")
      throw new CodexSecurityError(
        "Use the semgrep provider for Semgrep Platform findings.",
      );
    const source = semgrepPlatformRepositoryReference(url, readerSources);
    if (
      semgrepPlatformRepositoryUrl &&
      semgrepPlatformRepositoryUrl !== url &&
      !semgrepReferenceMatches(source, semgrepPlatformRepositoryUrl)
    )
      throw new CodexSecurityError(
        "The Semgrep report repository does not match the native finding's project.",
      );
    hostedSources.set(source.url, source);
  }
  function addGuardianSource(value: unknown) {
    if (provider !== "semgrep")
      throw new CodexSecurityError(
        "Use the semgrep provider for Guardian findings.",
      );
    const url = declaredScannerRepositoryUrl(value, "Guardian", "local");
    const source =
      hostedSources.get(url) ??
      semgrepPlatformRepositoryReference(url, readerSources);
    hostedSources.set(url, source);
    return source;
  }
  const guardianReport =
    current.report?.["format"] === guardianSelectionFormat
      ? addGuardianSource(current.report["repositoryUrl"])
      : undefined;
  if (semgrepPlatformRepositoryUrl)
    addSemgrepSource(semgrepPlatformRepositoryUrl);
  const known = new Set<string>(parsedSources.map(({ url }) => url));
  const hasPlatformEvidence =
    provider === "semgrep" &&
    (semgrepReportScope !== undefined ||
      current.findings.some((row) => isSemgrepPlatformEvidence(row, provider)));
  let hasOrdinaryRows = false;
  let ordinaryRowNeedsReferences = false;
  for (const finding of current.findings) {
    const retained =
      bound.get(finding.source_finding_id) ?? checkmarxRepository(finding);
    const native = nativeSources.get(finding) ?? [];
    const sarif =
      hasPlatformEvidence || (normalizedSource && provider === "semgrep")
        ? semgrepSarifRepositories(finding)
        : [];
    if (normalizedSource) for (const source of sarif) known.add(source.url);
    const semgrep = semgrepPlatformFindingBinding(
      finding,
      provider,
      readerSources,
      semgrepReportScope,
      [retained, ...native, ...sarif],
    );
    if (semgrep) {
      addSemgrepSource(semgrep.url);
      if (semgrep.sourceData) finding.evidence.source_data = semgrep.sourceData;
      if (semgrep.migration) Object.assign(finding.evidence, semgrep.migration);
    }
    const { evidence } = finding;
    if (provider === "armorcode") {
      for (const url of armorCodeRepositoryUrls(evidence.source_data, "local"))
        sources.set(url, { url });
    }
    if (provider === "github") {
      const source = retainedGitHubRepository(
        finding,
        (url) => identify(url).key,
      );
      if (source) sources.set(source, { url: source, platform: "github" });
    }
    const guardian = guardianFindingRepository(finding, "local");
    const url = evidence.details?.repository?.url;
    if (guardian) {
      const source = addGuardianSource(guardian);
      if (
        (guardianReport &&
          !semgrepReferenceMatches(guardianReport, source.url)) ||
        (url &&
          !semgrepReferenceMatches(
            source,
            declaredScannerRepositoryUrl(url, "Guardian", "local"),
          ))
      )
        throw new CodexSecurityError(
          "The Guardian finding repository does not match its recorded selection.",
        );
    } else if (!semgrep) {
      hasOrdinaryRows = true;
      if (url) sources.set(url, { url });
    }
    if (
      hasPlatformEvidence &&
      !semgrep &&
      !guardian &&
      !retained &&
      !native.length
    ) {
      for (const source of sarif) sources.set(source.url, source);
      if (!url && !sarif.length) ordinaryRowNeedsReferences = true;
      if (!url && references.length) {
        for (const source of sarif) {
          const claim = identify(source.url);
          if (
            !references.some((ref) => matchingRemote(claim, identify(ref.url)))
          )
            throw new CodexSecurityError(
              `The reader must supply the projected Semgrep SARIF repository ${JSON.stringify(source.url)} for the configured remote.`,
            );
        }
      }
    }
    const projectedCheckmarx = checkmarx.projections.has(finding);
    if (retained || (projectedCheckmarx && native.length)) {
      const rowSources = retained ? [retained, ...native] : native;
      const claims = [
        ...rowSources.map((ref) => ref.url),
        ...(url ? [url] : []),
      ];
      const rowResolver =
        provider !== "wiz"
          ? scoped
          : native.some((source) => source.platform === "github")
            ? nativeGitHub
            : reader;
      if (!sameScannerRepositories(claims.map(rowResolver.identify)))
        throw new CodexSecurityError(
          "The retained scanner repository does not match the original provider finding.",
        );
      for (const source of rowSources) sources.set(source.url, source);
      for (const claim of claims) {
        if (projectedCheckmarx) checkmarxKeys.add(identify(claim).key);
        const platform = rowResolver.platformFor({ url: claim });
        if (!strictSources.has(claim) || platform !== "github")
          strictSources.set(claim, platform);
      }
    }
    for (const source of native) known.add(source.url);
  }
  // Match references for native Platform rows using their hosted Git identity.
  const hosted = Array.from(hostedSources.values());
  // An ordinary row may share a hosted alias or require that particular
  // spelling to prove its checkout identity.
  const hostedReferences = new Map<
    ExternalSourceRepository,
    "hosted-only" | "shared" | "required"
  >();
  for (const ref of references)
    if (hosted.some((source) => semgrepReferenceMatches(source, ref.url)))
      hostedReferences.set(ref, "hosted-only");
  if (hostedReferences.size) {
    const { identify: ordinaryIdentity } = localRepositoryResolver(
      provider,
      [...sources.values(), ...references],
      false,
    );
    const aliases = references.map((ref) => ({
      ref,
      fetch: identify(ref.url),
      ordinary: ordinaryIdentity(ref.url).key,
    }));
    const claims = Map.groupBy(
      Array.from(sources.keys(), (url) => ({
        fetch: identify(url),
        ordinary: strictSources.has(url)
          ? undefined
          : ordinaryIdentity(url).key,
      })),
      (claim) => claim.fetch.key,
    );
    for (const [key, refs] of Map.groupBy(
      aliases,
      (alias) => alias.fetch.key,
    )) {
      const hosted = refs.filter(({ ref }) => hostedReferences.has(ref));
      const group = claims.get(key);
      if (!hosted.length || !group) continue;
      const shared = fetchAliasMatcher(group);
      const readers = fetchAliasMatchers(refs, (alias) => alias.ordinary);
      // Keep a sole fetch alias subject to checkout validation. A redundant
      // Platform spelling can be dropped when another reference serves the reader.
      const required = fetchAliasMatchers(group, ({ fetch, ordinary }) =>
        ordinary !== undefined && readers.get(ordinary)?.(fetch)
          ? ordinary
          : undefined,
      );
      for (const alias of hosted) {
        if (!shared(alias.fetch)) continue;
        const needed =
          required.get(undefined)?.(alias.fetch) ||
          required.get(alias.ordinary)?.(alias.fetch);
        hostedReferences.set(alias.ref, needed ? "required" : "shared");
      }
    }
  }
  if (mixed) {
    // Other caller references must identify an ordinary row or one of its Git aliases.
    const rows = [...sources.keys(), ...known].map(identify);
    const byKey = Map.groupBy(rows, (remote) => remote.key);
    const represented = new Set(rows.map((remote) => JSON.stringify(remote)));
    const aliases = readerSources
      .filter((ref) => hostedReferences.get(ref) !== "hosted-only")
      .map(({ url }) => identify(url))
      .filter((remote) => !represented.has(JSON.stringify(remote)));
    for (const [key, group] of Map.groupBy(aliases, (remote) => remote.key)) {
      const candidates = byKey.get(key);
      if (!candidates || !sameScannerRepositories([...candidates, ...group]))
        throw new CodexSecurityError(
          "Reader repository does not match a source in the normalized findings.",
        );
    }
  }
  if (strictSources.size && provider !== "blackduck") {
    const keys = new Set(
      Array.from(strictSources.keys(), (url) => identify(url).key),
    );
    for (const source of references)
      if (
        !strictSources.has(source.url) &&
        keys.has(identify(source.url).key)
      ) {
        strictSources.set(source.url, platformFor(source));
        if (hostedReferences.get(source) === "shared")
          hostedReferences.set(source, "required");
      }
  }
  if (inspector) {
    const platform = inspector.platform === "github" ? "github" : provider;
    const native = remoteRepository(inspector.url, provider, true, platform);
    for (const url of sources.keys()) {
      if (
        !native ||
        remoteRepository(url, provider, true, platform)?.key !== native.key
      )
        throw new CodexSecurityError(
          `Imported repository ${JSON.stringify(url)} does not match the retained Inspector repository ${JSON.stringify(inspector.url)}.`,
        );
    }
  }
  if (
    readerSources.length &&
    hosted.length &&
    ((!hasOrdinaryRows &&
      !readerSources.every((ref) => hostedReferences.has(ref))) ||
      hosted.some(
        (source) =>
          !readerSources.some((ref) =>
            semgrepReferenceMatches(source, ref.url),
          ),
      ))
  )
    throw new CodexSecurityError(
      "The reader's source repository does not match the selected Semgrep project.",
    );
  for (const source of [...(inspector ? [inspector] : []), ...references]) {
    const role = hostedReferences.get(source);
    if (
      !ordinaryRowNeedsReferences &&
      role !== undefined &&
      role !== "required"
    )
      continue;
    // A reader's platform must not loosen an operator-supplied Inspector map.
    if (sources.get(source.url)?.platform !== "github")
      sources.set(
        source.url,
        options.inspectorProjectMap ? { url: source.url } : source,
      );
  }
  const reportUrl = checkmarx.reportUrl;
  if (reportUrl) {
    const source = sources.get(reportUrl) ?? { url: reportUrl };
    sources.set(reportUrl, source);
    checkmarxKeys.add(identify(reportUrl).key);
    if (!strictSources.has(reportUrl))
      strictSources.set(reportUrl, platformFor(source));
  }
  if (
    ((provider === "checkmarx" || reportUrl) &&
      !sameRepositories(sources.keys())) ||
    (reportUrl &&
      hosted.some((source) => !semgrepReferenceMatches(source, reportUrl)))
  )
    throw new Error(
      "The retained Checkmarx report repository does not match the finding repository.",
    );
  if (provider === "armorcode") {
    if (options.sourceRepositoryUrl !== undefined) {
      const url = declaredScannerRepositoryUrl(
        options.sourceRepositoryUrl,
        "ArmorCode",
        "local",
      );
      sources.set(url, { url });
    }
    if (!sameRepositories(sources.keys()))
      throw new CodexSecurityError(
        "ArmorCode findings must belong to a single source repository.",
      );
  }
  const sonarSources = sonarRepositoryUrls(
    provider,
    current.findings,
    current.report,
    "local",
  );
  const manualSource =
    provider === "sonar" && options.sourceRepositoryUrl
      ? declaredScannerRepositoryUrl(
          options.sourceRepositoryUrl,
          "Sonar",
          "local",
        )
      : undefined;
  if (manualSource) sonarSources.add(manualSource);
  for (const url of sonarSources)
    if (!sources.has(url)) sources.set(url, { url });
  if (sonarSources.size && !sameRepositories(sources.keys()))
    throw new CodexSecurityError(
      manualSource
        ? "The Sonar evidence does not match the declared source repository."
        : "The retained Sonar repository does not match the other source repository claims.",
    );
  if (
    provider === "blackduck" &&
    current.findings.length &&
    sources.size > 1 &&
    !sameScannerRepositories(Array.from(sources.keys(), identify))
  )
    throw new CodexSecurityError(
      "Black Duck occurrences must belong to the same project version and source repository.",
    );
  if (dependabotSource)
    sources.set(dependabotSource, {
      url: dependabotSource,
      platform: "github",
    });
  const snyk = snykRestImportRepository(
    current,
    provider,
    [
      ...sources.keys(),
      ...(options.sourceRepositoryUrl === undefined
        ? []
        : [options.sourceRepositoryUrl]),
    ],
    readerSources,
    (finding, source) => {
      finding.evidence.source_data = source;
    },
  );
  if (snyk) {
    // Preserve reader display fields while validating their complete native evidence.
    for (const { evidence } of current.findings)
      validateExternalEvidence(structuredClone(evidence), "local");
  } else if (provider === "snyk" && current.sourceRepositoryUrl) {
    const declared = { url: current.sourceRepositoryUrl };
    const native = current.findings.flatMap((finding) =>
      localFindingRepositories("snyk", finding),
    );
    for (const source of [declared, ...native])
      if (!sources.has(source.url)) sources.set(source.url, source);
    if (!sameRepositories(sources.keys()))
      throw new CodexSecurityError(
        "The normalized repository does not match the Snyk reader's repository.",
      );
  }
  if (normalizedSource && !snyk) {
    if (
      !sameRepositories([normalizedSource, ...sources.keys(), ...known]) ||
      hosted.some(
        (source) => !semgrepReferenceMatches(source, normalizedSource),
      )
    )
      throw new CodexSecurityError(
        "The declared repository does not match the normalized finding source.",
      );
    if (!hosted.length && !sources.size)
      sources.set(normalizedSource, { url: normalizedSource });
  }
  const ordinarySources = [...sources.values()];
  // A reader can identify the VCS for both a hosted project and an ordinary row.
  const { platformFor: loosePlatformFor } = localRepositoryResolver(
    provider,
    [...ordinarySources, ...hostedReferences.keys()],
    false,
  );
  const selected = manualSource ? new URL(manualSource) : undefined;
  const trivySources =
    provider === "trivy" ? localTrivySources(current, references) : undefined;
  const checkmarxSource = checkmarx.projections.size
    ? (url: string) => checkmarxKeys.has(identify(url).key)
    : undefined;
  // Recheck only the captured source claims. Neither preview mutations nor
  // a previously cached list of fetch URLs can authorize the final write.
  const matches = (
    checkout: CheckoutOptions,
    initial?: ExternalFindings,
    cached?: readonly ConfiguredFetchRemote[],
  ) =>
    trivySources
      ? matchTrivyCheckout(repository, trivySources, checkout, initial)
      : requireMatchingRepository(repository, provider, {
          ...checkout,
          sources: ordinarySources,
          independentUrls,
          strictSources,
          hosted,
          snyk,
          platformFor: (source, bound) =>
            bound ? platformFor(source) : loosePlatformFor(source),
          possibleSshHost:
            selected?.protocol === "https:" ? selected.hostname : undefined,
          fetchRemotes: cached,
          isCheckmarxSource: checkmarxSource,
        });
  const matchesRepositoryRemote = await matches(
    workbenchOptions,
    current,
    fetchRemotes,
  );
  let storedSources = [...references, ...ordinarySources, ...hosted];
  const [project] = hosted;
  if (
    provider === "semgrep" &&
    !hasOrdinaryRows &&
    !ordinarySources.length &&
    hosted.length === 1 &&
    project &&
    references.every(({ url }) => url === project.url)
  ) {
    // A typed hint and a bare URL can be two witnesses for the same native
    // project. Keep the hint if any stored occurrence needs it to verify its scope.
    storedSources = [project];
    const native = semgrepPlatformRepositoryReference(project.url, []);
    if (native.platform !== project.platform) {
      try {
        if (
          current.findings.every((finding) => {
            const binding = semgrepPlatformFindingBinding(finding, "semgrep", [
              native,
            ]);
            return (
              binding?.url === native.url &&
              !binding.migration &&
              isDeepStrictEqual(
                binding.sourceData,
                finding.evidence.source_data,
              )
            );
          })
        )
          storedSources = [native];
      } catch {
        // A private SCM alias or SSH mapping can require the reader's platform.
      }
    }
  }
  if (snyk) storedSources.push(snyk);
  return preparedLocalStorage(
    current,
    options,
    context,
    matchesRepositoryRemote,
    {
      sourceRepositories: distinctSourceRepositories(storedSources),
      inspectorProjectMap:
        inspector?.projectArn && options.inspectorProjectMap
          ? [
              [
                inspector.projectArn,
                options.inspectorProjectMap.get(inspector.projectArn)!,
              ],
            ]
          : undefined,
    },
    matches,
    chooseVersions,
  );
}

type ChooseVersions = (
  observe: () => Promise<VersionList>,
  sourceIds: string[],
  proposal: string,
) => Promise<unknown>;

/** @internal Prepare the transactional write after validating the report and repository. */
async function preparedLocalStorage(
  current: ExternalFindings,
  { provider, sourceKey }: NormalizedLocalImportOptions,
  {
    repository,
    options: { environment, signal },
    prepare,
  }: Awaited<ReturnType<typeof localContext<"import">>>,
  matchesRepositoryRemote: boolean,
  provenance: ExternalFindingProvenance,
  matches: (options: CheckoutOptions) => Promise<boolean>,
  chooseVersions?: ChooseVersions,
): Promise<PreparedLocalExternalImport> {
  signal?.throwIfAborted();
  // prepare captures the evidence as JSON. Give the preview the owned rows
  // and keep only their keys and the summary inputs for later acknowledgments.
  const disposition = externalImportDisposition(current);
  const keys = current.findings.map(({ source_finding_id }) =>
    findingKey(provider, source_finding_id),
  );
  const metadata = { ...current, findings: [] };
  const preview = {
    ...cloneImportPreview(metadata),
    findings: current.findings,
    repository,
    source: { provider, source_key: sourceKey },
  };
  const sourceIds = current.findings.map((f) => f.source_finding_id);
  const observe = async (): Promise<VersionList> =>
    sourceIds.length === 0 ||
    !(await abortable(
      () =>
        lstat(environment.CODEX_SECURITY_STATE_DIR).catch(nullIfMissingFile),
      signal,
    ))
      ? sourceIds.map((key) => ({ key, expected: null }))
      : versionsReply.parse(
          await prepare("read-external-versions", {
            provider,
            sourceKey,
            sourceIds,
          })(),
        ).versions;
  const proposal = {
    provider,
    sourceKey,
    read: current.read,
    excluded: current.excluded,
    report: reportForJson(current.report),
    provenance,
    findings: current.findings.map(({ source_finding_id, evidence }) => ({
      source_finding_id,
      evidence,
    })),
  };
  const versions = chooseVersions
    ? versionsReply.parse({
        versions: await chooseVersions(
          observe,
          sourceIds,
          JSON.stringify({ repository, ...proposal }),
        ),
      }).versions
    : await observe();
  if (
    versions.length !== sourceIds.length ||
    versions.some((row, index) => row.key !== sourceIds[index])
  )
    throw invalidSelection();
  const store =
    disposition === "ready" &&
    prepare(
      "store-checked-external-findings",
      { ...proposal, versions },
      async (options) => {
        if ((await matches(options)) !== matchesRepositoryRemote)
          throw new InvalidTargetError(
            "The checkout's Git remotes changed after preview. Review the import again.",
          );
      },
    );
  return {
    matchesRepositoryRemote,
    preview,
    async import() {
      signal?.throwIfAborted();
      if (disposition === "failed")
        throw new NoPublishableFindingsError(cloneImportPreview(metadata));
      const { excluded, ...details } = importSummary(metadata);
      const summary = { repository, ...details, ready: keys.length, excluded };
      if (!store) {
        return {
          ...summary,
          findings: [],
          counts: { created: 0, updated: 0, unchanged: 0 },
        };
      }
      const { importId, findings, counts } = storeReply.parse(await store());
      checkRows(findings, repository);
      if (
        findings.length !== keys.length ||
        counts.created + counts.updated + counts.unchanged !==
          findings.length ||
        findings.some(
          (row, index) =>
            row.provider !== provider ||
            row.sourceKey !== sourceKey ||
            findingKey(provider, row.sourceFindingId) !== keys[index],
        )
      )
        throw new CodexSecurityError(
          "Workbench did not acknowledge the imported findings.",
        );
      return { ...summary, importId, findings, counts };
    },
  };
}

/** Read imported source records, including evidence that has not been assessed by Codex. */
export async function listLocalExternalFindings(
  selection: { repository: string; id?: string },
  dependencies: LocalExternalImportDependencies = {},
): Promise<StoredExternalFinding[]> {
  return (await readLocalExternalFindings(selection, dependencies)).findings;
}

export async function readLocalExternalFindings(
  selection: { repository: string; id?: string },
  dependencies: LocalExternalImportDependencies,
) {
  dependencies.signal?.throwIfAborted();
  const { id } = selection;
  if (id !== undefined) requireIdentity(id, "Finding id");
  const { repository, selectedPath, prepare } = await localContext(
    selection.repository,
    dependencies,
    "read",
  );
  const read = prepare("read-external-findings", { id });
  const { findings } = readReply.parse(await read());
  checkRows(findings, repository);
  if (id !== undefined && findings.some((row) => row.id !== id))
    throw invalidSelection();
  return { repository: selectedPath, findings };
}

/** Read the precise versions selected by the caller or captured by an earlier import. */
export async function selectLocalExternalFindings(
  selection: LocalExternalFindingSelection,
  dependencies: LocalExternalImportDependencies = {},
): Promise<SelectedLocalExternalFindings> {
  const { repository, importId, findings } = selection;
  let pins: LocalFindingPins;
  if (importId !== undefined && findings === undefined)
    pins = { importId, ifCurrent: selection.ifCurrent };
  else if (findings !== undefined && importId === undefined)
    pins = { findings: findings.map(({ id, version }) => ({ id, version })) };
  else
    throw new CodexSecurityError(
      "Select one import ID or a list of versioned findings.",
    );
  const context = await localContext(repository, dependencies, "read");
  const read = context.prepare("read-external-findings", pins);
  const selected = selectionReply.parse(await read());
  checkRows(selected.findings, context.repository);
  validateSourceRecords(selected, "reader");
  if (pins.findings) {
    if (
      selected.findings.length !== pins.findings.length ||
      pins.findings.some(({ id, version }, index) => {
        const row = selected.findings[index];
        return row?.id !== id || row.version !== version;
      })
    )
      throw invalidSelection();
  } else if (
    !selected.findings.length &&
    !(pins.ifCurrent && selected.read === 0)
  )
    throw invalidSelection();
  return selected;
}

/** List this checkout's nonempty imports, most recent first. */
export async function listLocalExternalImports(
  { repository }: { repository: string },
  dependencies: LocalExternalImportDependencies = {},
): Promise<StoredExternalImport[]> {
  const { prepare } = await localContext(repository, dependencies, "read");
  const list = prepare("list-external-imports", {});
  return importsReply.parse(await list()).imports;
}

/** @internal Attach Cloud acknowledgements to the versions that were submitted. */
export async function recordExternalFindingPublications(
  input: PublicationReceipts & { repository: string },
  dependencies: LocalExternalImportDependencies = {},
): Promise<void> {
  const { repository, ...receipt } = input;
  const { prepare } = await localContext(repository, dependencies, "read");
  const record = prepare("record-external-finding-publications", receipt);
  recordedReply.parse(await record());
}

/** Read the destination and receipt for each acknowledged finding version. */
export async function listLocalFindingPublications(
  { repository, id }: { repository: string; id?: string },
  dependencies: LocalExternalImportDependencies = {},
): Promise<StoredFindingPublication[]> {
  const { prepare } = await localContext(repository, dependencies, "read");
  const list = prepare("list-external-finding-publications", { id });
  const { publications } = publicationsReply.parse(await list());
  if (id !== undefined && publications.some((row) => row.id !== id))
    throw invalidSelection();
  return publications;
}

type PublicationReceipts = z.infer<typeof destination> & {
  entries: LocalFindingReceipt[];
};

const readReply = z.object({ findings: z.array(storedFinding) });
const selectionReply = sourceSummarySchema.extend(readReply.shape);
const storeReply = readReply.extend({
  importId: identity,
  counts: z.object({ created: count, updated: count, unchanged: count }),
});
const importsReply = z.object({ imports: z.array(storedImport) });
const publicationsReply = z.object({ publications: z.array(publication) });
const recordedReply = z.object({ recorded: count });

function invalidSelection() {
  return new CodexSecurityError(
    "Workbench returned findings outside the requested selection.",
  );
}

function checkRows(rows: StoredExternalFinding[], repository: string) {
  const ids = new Set<string>();
  for (const row of rows) {
    if (row.repository !== repository || ids.has(row.id))
      throw invalidSelection();
    ids.add(row.id);
  }
}

const versionsReply = z.object({
  versions: z.array(
    z.object({
      key: identity,
      expected: z
        .object({
          id: identity,
          version: z.int().positive(),
          digest: z.string().regex(/^[0-9a-f]{64}$/u),
        })
        .nullable(),
    }),
  ),
});
type VersionList = z.infer<typeof versionsReply>["versions"];
type LocalFindingCommands = {
  "read-external-versions": {
    provider: string;
    sourceKey: string;
    sourceIds: string[];
  };
  "read-external-findings":
    | { id?: string; importId?: never; findings?: never }
    | (LocalFindingPins & { id?: never });
  "store-checked-external-findings": {
    versions: VersionList;
  } & ExternalFindings &
    Pick<NormalizedLocalImportOptions, "provider" | "sourceKey"> & {
      provenance: ExternalFindingProvenance;
    };
  "list-external-imports": Record<string, never>;
  "record-external-finding-publications": PublicationReceipts;
  "list-external-finding-publications": { id?: string };
};
