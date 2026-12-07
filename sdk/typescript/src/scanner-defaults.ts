import { hash } from "node:crypto";
import { lstat, mkdir, readFile, realpath } from "node:fs/promises";
import { join, posix, sep } from "node:path";
import { CodexSecurityError } from "./errors.js";
import {
  boundGitWorktree,
  configuredFetchRemotes,
  sonarRepositoryForRemote,
} from "./external-findings-local.js";
import {
  readExternalFindings,
  type ExternalFindingsReaderOptions,
} from "./external-findings-read.js";
import { repositoryUrlKey } from "./external-import-contract.js";
import { commandGitProtectionRoots } from "./local-git-metadata.js";
import { writeAtomicJson } from "./publication-state.js";
import { isRecord } from "./record.js";
import {
  canonicalizeModelSafePath,
  codexSecurityStateDirectory,
  requireOutputOutsideRepositories,
  validatePreparedOutputDir,
} from "./runtime.js";
import { sarifRunRepositories, stableId, text } from "./scanner-import.js";
import { validScannerRepositoryUrl } from "./scanner-repository-url.js";
import {
  normalizeSemgrepFindings,
  readSemgrepReport,
} from "./semgrep-findings.js";
import { semgrepPlatformReportScope } from "./semgrep-platform-findings.js";
import { abortable, gitOutput, nullIfMissingFile } from "./targets.js";
import { trivyRemoteKey, trivyRepositoryUrl } from "./trivy-findings.js";

interface Selection extends ExternalFindingsReaderOptions {
  file: string;
  checkout: string;
  sourceKey?: string;
  rememberSource?: boolean;
}

interface Defaults {
  sourceKey: string;
  sourceRepositoryUrl?: string;
  trivyScanRoot?: string;
  remember?: () => Promise<void>;
}

async function checkoutScope(
  checkout: string,
  environment: NodeJS.ProcessEnv,
  signal?: AbortSignal,
) {
  signal?.throwIfAborted();
  const directory = await realpath(checkout);
  const protectedRoot = [
    directory,
    ...(await commandGitProtectionRoots(directory, environment, signal)),
  ];
  const root = await boundGitWorktree(
    directory,
    protectedRoot,
    environment,
    signal,
  );
  const remotes = root
    ? await configuredFetchRemotes(root, "github", {
        protectedRoot,
        environment,
        signal,
      })
    : [];
  return { directory, protectedRoot, remotes, root };
}

/** Only the checkout can suggest a destination. The authenticated catalog still resolves it. */
export async function resolveScannerRepository(
  checkout: string,
  signal?: AbortSignal,
  environment: NodeJS.ProcessEnv = process.env,
): Promise<string> {
  const { remotes } = await checkoutScope(checkout, environment, signal);
  const urls = remotes.map(({ url }) => sonarRepositoryForRemote(url));
  const origin = urls[remotes.findIndex(({ name }) => name === "origin")];
  if (
    !origin ||
    !validScannerRepositoryUrl(origin, "cloud") ||
    urls.some(
      (url) => !url || repositoryUrlKey(url) !== repositoryUrlKey(origin),
    )
  )
    throw new CodexSecurityError(
      "Could not identify one Cloud repository from the checkout's Git remotes. Pass --repository with its connected URL or ID.",
    );
  return origin;
}

/** A SARIF claim alone cannot supply a verified source URL. Match every run to the checkout. */
async function semgrepDefaults(
  selection: Selection,
  environment: NodeJS.ProcessEnv,
  signal?: AbortSignal,
) {
  const input = await readSemgrepReport(selection.file);
  let sourceRepositoryUrl = selection.sourceRepositoryUrl;
  if (
    isRecord(input) &&
    input["version"] === "2.1.0" &&
    Array.isArray(input["runs"])
  ) {
    const refs = input["runs"].map((run) =>
      sarifRunRepositories(run, "Semgrep"),
    );
    const first = refs[0]?.[0];
    if (
      first &&
      refs.every(
        (run) =>
          run.length === 1 &&
          repositoryUrlKey(run[0]!.url) === repositoryUrlKey(first.url),
      )
    ) {
      if (!sourceRepositoryUrl) {
        const origin = await resolveScannerRepository(
          selection.checkout,
          signal,
          environment,
        );
        if (repositoryUrlKey(origin) !== repositoryUrlKey(first.url))
          throw new CodexSecurityError(
            "The Semgrep SARIF repository differs from the checkout. Verify --source-repository-url.",
          );
        sourceRepositoryUrl = origin;
      }
      const branch = first.branch;
      if (branch?.trim() && refs.every((run) => run[0]?.branch === branch))
        return {
          sourceRepositoryUrl,
          inferred: stableId("semgrep-sarif", [
            repositoryUrlKey(first.url),
            branch,
          ]),
        };
    }
    return { sourceRepositoryUrl };
  }
  const scope = semgrepPlatformReportScope(
    normalizeSemgrepFindings(input, { sourceRepositoryUrl }, "local"),
  );
  return {
    sourceRepositoryUrl,
    inferred:
      scope &&
      stableId("semgrep-platform", [
        scope.deployment,
        scope.projectId,
        scope.ref,
        scope.product,
      ]),
  };
}

/** Reuse validated reader identities and preserve collection scope across replay and retries. */
async function reportKey(selection: Selection): Promise<string | undefined> {
  const { provider, file } = selection;
  if (!["github", "sonar", "snyk", "continuum", "trivy"].includes(provider))
    return;
  const { findings: parsed } = await readExternalFindings(
    file,
    selection,
    "local",
  );
  const { report, findings } = parsed;
  switch (provider) {
    case "github": {
      const families = new Set(
        findings.map(
          ({ source_finding_id }) =>
            /^([^/]+\/(?:[^/]+\/[^/]+|global)\/(?:code-scanning|dependabot|security-advisory))\//u.exec(
              source_finding_id,
            )?.[1],
        ),
      );
      if (families.size === 1) return families.values().next().value;
      break;
    }
    case "sonar": {
      if (report?.["server"] && report["organization"] && report["project"])
        return stableId("sonar", [
          report["server"],
          report["organization"],
          report["project"],
          report["branch"] ?? null,
          report["pullRequest"] ?? null,
        ]);
      break;
    }
    case "snyk": {
      const scope =
        "snykRestContext" in parsed ? parsed.snykRestContext : undefined;
      if (isRecord(scope))
        return stableId("snyk-rest", [
          scope["apiOrigin"],
          scope["organizationId"],
          scope["projectId"],
          scope["product"],
        ]);
      break;
    }
    case "continuum": {
      const url =
        text(report?.["sourceRepositoryUrl"]) ?? selection.sourceRepositoryUrl;
      const scopes = new Set(
        findings.map(
          ({ source_finding_id }) =>
            /^(.*:environments\/[a-z0-9]+)\/code-(?:findings|issues)\//u.exec(
              source_finding_id,
            )?.[1],
        ),
      );
      const scope = scopes.values().next().value;
      if (url && scope && scopes.size === 1)
        return stableId("continuum", [scope, repositoryUrlKey(url)]);
      break;
    }
    case "trivy": {
      const url = trivyRepositoryUrl(report);
      const metadata = report?.["Metadata"];
      const branch = isRecord(metadata) && text(metadata["Branch"]);
      // The reader has already required a scan root or corroborating whole-repo metadata.
      if (url && branch)
        return stableId("trivy", [
          trivyRemoteKey(url),
          branch,
          posix
            .normalize((selection.trivyScanRoot ?? ".").split(sep).join("/"))
            .replace(/\/$/u, ""),
        ]);
    }
  }
}

export async function resolveScannerDefaults(
  selection: Selection,
  {
    environment = process.env,
    signal,
  }: { environment?: NodeJS.ProcessEnv; signal?: AbortSignal } = {},
): Promise<Defaults> {
  signal?.throwIfAborted();
  const { sourceKey, rememberSource, provider, trivyScanRoot } = selection;
  let { sourceRepositoryUrl } = selection;
  if (
    sourceKey !== undefined &&
    !rememberSource &&
    (provider !== "semgrep" || sourceRepositoryUrl !== undefined)
  )
    return { sourceRepositoryUrl, trivyScanRoot, sourceKey };
  if (rememberSource && !sourceKey?.trim())
    throw new CodexSecurityError(
      "Use --remember-source with an explicit --source-key.",
    );
  let inferred: string | undefined;
  if (provider === "semgrep") {
    ({ sourceRepositoryUrl, inferred } = await abortable(
      () => semgrepDefaults(selection, environment, signal),
      signal,
    ));
    if (sourceKey !== undefined && !rememberSource)
      return { sourceRepositoryUrl, trivyScanRoot, sourceKey };
  } else {
    inferred = await abortable(() => reportKey(selection), signal);
  }
  const options = { sourceRepositoryUrl, trivyScanRoot };
  const state = join(
    codexSecurityStateDirectory(environment),
    "scanner-sources",
  );
  if (rememberSource || (await lstat(state).catch(nullIfMissingFile))) {
    const { directory, protectedRoot, remotes, root } = await checkoutScope(
      selection.checkout,
      environment,
      signal,
    );
    const validate = (path: string) =>
      requireOutputOutsideRepositories(protectedRoot, path, "runtime");
    validate(await canonicalizeModelSafePath(state));
    const branch =
      root && !inferred
        ? await gitOutput(
            root,
            ["branch", "--show-current"],
            signal,
            undefined,
            undefined,
            "utf8",
            protectedRoot,
            environment,
          )
        : undefined;
    // Never store the report path, remote URLs, credentials or evidence in the mapping.
    const id = hash(
      "sha256",
      JSON.stringify([
        directory,
        remotes,
        branch,
        provider,
        await realpath(selection.file),
        sourceRepositoryUrl,
        trivyScanRoot,
        inferred,
      ]),
    );
    const path = join(state, id + ".json");
    if (rememberSource && sourceKey)
      return {
        ...options,
        sourceKey,
        async remember() {
          signal?.throwIfAborted();
          await mkdir(state, { recursive: true, mode: 0o700 });
          await validatePreparedOutputDir(state, validate, true);
          await writeAtomicJson(path, { sourceKey });
        },
      };
    await validatePreparedOutputDir(state, validate, true);
    const metadata = await lstat(path).catch(nullIfMissingFile);
    if (metadata) {
      if (!metadata.isFile())
        throw new CodexSecurityError(
          "Expected a regular scanner source mapping file.",
        );
      const saved: unknown = JSON.parse(await readFile(path, "utf8"));
      if (
        !isRecord(saved) ||
        typeof saved["sourceKey"] !== "string" ||
        !saved["sourceKey"].trim()
      )
        throw new CodexSecurityError(
          "Invalid saved scanner source. Pass --source-key to override it.",
        );
      return { ...options, sourceKey: saved["sourceKey"] };
    }
  }
  if (inferred) return { ...options, sourceKey: inferred };
  throw new CodexSecurityError(
    "This report does not identify a single stable source. Pass --source-key and optionally --remember-source to reuse it for this report path and checkout.",
  );
}
