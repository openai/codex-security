import { hash } from "node:crypto";
import {
  lstat,
  open,
  readFile,
  readlink,
  realpath,
  stat,
} from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { resolveConfigPath } from "./config-path.js";
import { collectSonarIssues } from "./sonar-collector.js";
import { normalizeSonarFindings, parseSonarCapture } from "./sonar-findings.js";
import {
  configuredFetchRemotes,
  type ConfiguredFetchRemote,
  prepareLocalImport,
} from "./external-findings-local.js";
import { prepareStoredFindingsPublication } from "./stored-findings-publication.js";
import { commandGitProtectionRoots } from "./local-git-metadata.js";
import {
  cloudReviewDigest,
  ExternalPublicationError,
  externalPublicationStateDirectory,
  prepareNormalizedPublication,
  writeAtomicJson,
  type ExternalPublicationDependencies,
  type ExternalPublicationPreview,
} from "./external-findings-publish.js";
import { readScannerJson, stableId } from "./scanner-import.js";
import { declaredScannerRepositoryUrl } from "./scanner-repository-url.js";
import {
  canonicalConfigPath,
  codexSecurityStateDirectory,
  preparePersistentOutputRoot,
  requirePrivateOutputDirectory,
  requireSecureOutputAncestry,
  requireOutputOutsideRepositories,
  workbenchEnvironment,
} from "./runtime.js";
import {
  gitMarkerRoot,
  normalizeRepository,
  nullIfMissingFile,
} from "./targets.js";
import { errorMessage } from "./errors.js";
import { canonicalDigest, canonicalJson } from "./record.js";
import {
  repositoryUrlKey,
  validateExternalReport,
} from "./external-import-contract.js";
import { notify } from "./value.js";

interface SonarImportOptions {
  cwd: string;
  capture?: string | undefined;
  project?: string | undefined;
  branch?: string | undefined;
  pullRequest?: string | undefined;
  issueKeys: string[];
  sourceRepositoryUrl?: string | undefined;
  to: "local" | "cloud";
  dryRun: boolean;
  yes: boolean;
}

async function readCapture(input: string) {
  if (!(await stat(input)).isFile())
    return { path: input, raw: await readScannerJson(input) };
  if (process.platform === "linux") {
    const file = await open(input, "r");
    try {
      // Use the same open file for its bytes and its retained evidence name.
      // An unlinked descriptor is still readable, even if its name is reused.
      const name = await readlink(`/proc/self/fd/${file.fd}`).catch(
        async (error: unknown) => {
          const opened = await file.stat({ bigint: true });
          if (opened.nlink === 0n)
            throw new Error(
              `Could not verify the unlinked Sonar capture's name: ${errorMessage(error)}. Select a named JSON file and retry.`,
              { cause: error },
            );
          const path = await realpath(input);
          const named = await stat(path, { bigint: true });
          if (named.ino !== opened.ino || named.dev !== opened.dev)
            throw new Error(
              "The selected Sonar capture changed while being opened. Preview it again.",
              { cause: error },
            );
          return path;
        },
      );
      let path = name;
      const deletedSuffix = " (deleted)";
      if (name.endsWith(deletedSuffix)) {
        // The suffix can also be literal. Only ascribe the former name to
        // this descriptor when the displayed name does not identify it.
        const opened = await file.stat({ bigint: true });
        const named =
          opened.nlink > 0n
            ? await stat(name, { bigint: true }).catch(() => undefined)
            : undefined;
        if (named?.ino !== opened.ino || named.dev !== opened.dev)
          path = name.slice(0, -deletedSuffix.length);
      }
      return { path, raw: await readScannerJson(file) };
    } finally {
      await file.close();
    }
  }
  const path = await realpath(input);
  return { path, raw: await readScannerJson(path) };
}

export async function prepareSonarImport(
  options: SonarImportOptions,
  dependencies: ExternalPublicationDependencies & {
    collect?: typeof collectSonarIssues;
    onCapture?: (path: string) => void;
  },
) {
  const { signal } = dependencies;
  const environment = { ...(dependencies.environment ?? process.env) };
  signal?.throwIfAborted();
  if (
    options.capture &&
    (options.project ||
      options.branch ||
      options.pullRequest ||
      options.issueKeys.length)
  )
    throw new Error(
      "A saved capture already identifies the selected Sonar project, ref and issues. Omit the live selection options.",
    );
  const repository =
    (await gitMarkerRoot(options.cwd, signal, "nearest")) ??
    (await normalizeRepository(options.cwd, signal));
  const selectedPath =
    options.capture && resolveConfigPath(options.cwd, options.capture);
  // Resolve directory aliases while keeping the evidence and approval digests
  // in the filename selected by the caller.
  const input =
    selectedPath &&
    join(await realpath(dirname(selectedPath)), basename(selectedPath));
  const captureData = input ? await readCapture(input) : undefined;
  const raw = captureData
    ? captureData.raw
    : await (dependencies.collect ?? collectSonarIssues)({
        cwd: options.cwd,
        project: options.project,
        sourceRepositoryUrl: options.sourceRepositoryUrl,
        branch: options.branch,
        pullRequest: options.pullRequest,
        issueKeys: options.issueKeys.length ? options.issueKeys : undefined,
        environment,
        signal,
      });
  let report = parseSonarCapture(raw);
  validateExternalReport(report);
  const configuredState = codexSecurityStateDirectory(environment);
  const protectedRoots = [
    repository,
    ...(await commandGitProtectionRoots(options.cwd, environment, signal)),
  ];
  requireOutputOutsideRepositories(protectedRoots, configuredState, "runtime");
  const state = await canonicalConfigPath(configuredState);
  const destination = await canonicalConfigPath(
    join(state, "imports", "sonar"),
  );
  requireOutputOutsideRepositories(protectedRoots, state, "runtime");
  requireOutputOutsideRepositories(protectedRoots, destination, "runtime");
  await requireSecureOutputAncestry(destination);
  const root = await preparePersistentOutputRoot(state, "imports", "sonar");
  requirePrivateOutputDirectory(await lstat(root), root);
  const retainedName = (path: string | undefined) =>
    path && dirname(path) === root
      ? /^([a-f0-9]{64})(?:\.(r?[a-f0-9]{64})(?:\.([a-f0-9]{64}))?)?\.json$/u.exec(
          basename(path),
        )
      : undefined;
  const retained = retainedName(input);
  const target = retainedName(captureData?.path);
  if (retained || target) {
    const digest = hash("sha256", JSON.stringify(raw));
    if (
      (retained && retained[1] !== digest) ||
      (target && target[1] !== digest)
    )
      throw new Error(
        "The saved Sonar capture has changed. Preview a fresh copy of the Sonar evidence.",
      );
  }
  if (!report.repositoryUrl && options.sourceRepositoryUrl) {
    report = parseSonarCapture({
      ...report,
      repositoryUrl: declaredScannerRepositoryUrl(
        options.sourceRepositoryUrl,
        "Sonar",
        "local",
      ),
    });
  }
  const evidenceDigest = hash("sha256", JSON.stringify(report));
  async function recoverLiveSelection(error: unknown): Promise<never> {
    if (!input) {
      // Keep the collected bytes replayable without marking them reviewed.
      const recovery = join(root, `${evidenceDigest}.json`);
      try {
        await writeAtomicJson(recovery, report);
      } catch (recoveryError) {
        throw new Error(
          `${errorMessage(error)}. Could not save the Sonar capture: ${errorMessage(recoveryError)}`,
          { cause: error },
        );
      }
      notify(() => dependencies.onCapture?.(recovery));
    }
    throw error;
  }
  const confirming = options.yes && !options.dryRun && !!input;
  const reviewAgain = `Sonar approval changed or is missing. Review this capture again with --to ${options.to} --dry-run.`;
  let approvals: string;
  try {
    const approvalRoot = join(state, "imports", "sonar-approvals");
    requireOutputOutsideRepositories(
      protectedRoots,
      await canonicalConfigPath(approvalRoot),
      "runtime",
    );
    await requireSecureOutputAncestry(approvalRoot);
    approvals = await preparePersistentOutputRoot(
      state,
      "imports",
      "sonar-approvals",
    );
    requirePrivateOutputDirectory(await lstat(approvals), approvals);
  } catch (error) {
    return recoverLiveSelection(error);
  }
  const principal = hash(
    "sha256",
    canonicalJson([state, process.geteuid?.() ?? null]),
  );
  const profile = hash(
    "sha256",
    canonicalJson([environment["CODEX_HOME"] ?? null]),
  );
  const original = retained?.[2];
  let reviewed:
    | { checkout: string; proposal: string; profile: string; versions: unknown }
    | undefined;
  if (original?.startsWith("r")) {
    const path = join(approvals, original);
    const file = await lstat(path).catch(nullIfMissingFile);
    if (file?.isFile()) {
      requirePrivateOutputDirectory(file, path);
      const bytes = await readFile(path, "utf8");
      if ("r" + hash("sha256", bytes) === original) {
        const descriptor = JSON.parse(bytes);
        if (
          descriptor.principal === principal &&
          descriptor.evidence === evidenceDigest
        )
          reviewed = descriptor;
      }
    }
    if (confirming && (!reviewed || reviewed.profile !== profile))
      throw new Error(reviewAgain);
  }
  const retainedCheckout = original?.startsWith("r")
    ? reviewed?.checkout
    : original;
  let checkout = hash("sha256", repository);
  let sourceRepositoryUrl = options.sourceRepositoryUrl;
  let fetchRemotes: ConfiguredFetchRemote[] | undefined;
  // A portable report can name a repository. Only a reviewed capture can
  // restore the operator's mapping to this checkout's effective fetch URLs.
  const mappedUrl =
    sourceRepositoryUrl ??
    (retained?.[1] === evidenceDigest &&
    retainedCheckout &&
    retainedCheckout !== checkout
      ? report.repositoryUrl
      : undefined);
  if (mappedUrl) {
    fetchRemotes = await configuredFetchRemotes(repository, "sonar", {
      protectedRoot: protectedRoots,
      environment: workbenchEnvironment(environment),
      signal,
    }).catch(recoverLiveSelection);
    const mapped = canonicalDigest([
      repository,
      repositoryUrlKey(mappedUrl),
      fetchRemotes,
    ]);
    if (sourceRepositoryUrl || mapped === retainedCheckout) {
      sourceRepositoryUrl = mappedUrl;
      checkout = mapped;
    }
  }
  const localCapture = join(root, `${evidenceDigest}.${checkout}.json`);
  if (
    options.to === "local" &&
    options.yes &&
    !options.dryRun &&
    input &&
    (retained?.[1] !== evidenceDigest || retainedCheckout !== checkout)
  ) {
    throw new Error(
      "This Sonar capture has not been reviewed for this checkout. Run import sonar with this capture and --dry-run here, then confirm the returned capture.",
    );
  }
  let capture =
    input && retained ? input : join(root, evidenceDigest + ".json");
  let savedCapture = !!retained;
  let binding = checkout;
  let replay: string | undefined;
  try {
    const repositoryUrl = report.repositoryUrl ?? options.sourceRepositoryUrl;
    if (!repositoryUrl) {
      throw new Error(
        "Sonar did not supply a repository binding. Verify the project's repository and rerun with the saved capture and --source-repository-url.",
      );
    }
    const findings = normalizeSonarFindings(
      report,
      options.sourceRepositoryUrl ?? "",
      "local",
    );
    const { branch, pullRequest } = findings.report;
    const sourceKey = stableId("sonar", [
      report.server,
      report.organization,
      report.project,
      branch ?? null,
      pullRequest ?? null,
    ]);
    const source = { provider: "sonar", sourceKey } as const;
    const local = await prepareLocalImport(
      findings,
      { repository, ...source, sourceRepositoryUrl },
      { environment, signal },
      [{ url: repositoryUrl }],
      { sourceRepositories: [] },
      fetchRemotes,
      async (observe, sourceIds, proposed) => {
        const proposal = hash("sha256", proposed);
        if (confirming) {
          binding = original ?? checkout;
          if (reviewed) {
            if (reviewed.proposal !== proposal) throw new Error(reviewAgain);
            return reviewed.versions;
          }
          // A pre-version approval permits creation or identical evidence only.
          return sourceIds.map((key) => ({ key, expected: null }));
        }
        const observed = await observe();
        if (
          original &&
          reviewed?.proposal === proposal &&
          reviewed.checkout === checkout &&
          reviewed.profile === profile
        ) {
          replay = original;
          if (canonicalJson(reviewed.versions) === canonicalJson(observed)) {
            binding = original;
            return observed;
          }
        }
        const descriptor = {
          principal,
          profile,
          checkout,
          evidence: evidenceDigest,
          proposal,
          versions: observed,
        };
        binding = "r" + hash("sha256", JSON.stringify(descriptor));
        await writeAtomicJson(join(approvals, binding), descriptor);
        return observed;
      },
    );
    if (!confirming) {
      const proposedCapture = join(root, `${evidenceDigest}.${binding}.json`);
      if (proposedCapture !== input)
        await writeAtomicJson(proposedCapture, report);
      capture = proposedCapture;
      savedCapture = true;
    }
    // Record the selection before submitting so a lost response can be replayed
    // with the workbench checkpoint for these exact finding versions.
    const selectionPath = `${localCapture}.import`;
    const storedPublication = async (importId: string, ifCurrent = false) =>
      (
        await prepareStoredFindingsPublication(
          { repository, importId, ifCurrent },
          { repository: repositoryUrl },
          dependencies,
        )
      ).groups[0];
    let cloud: ExternalPublicationPreview | undefined;
    let cloudError: string | undefined;
    const reviewedCapturePath = (preview: ExternalPublicationPreview) =>
      join(
        root,
        `${evidenceDigest}.${binding}.${cloudReviewDigest(preview, repository)}.json`,
      );
    if (options.to === "cloud" && local.preview.read > 0) {
      const reviewedCheckout =
        retainedCheckout === checkout && Boolean(retained?.[3]);
      const reviewError =
        "Cloud publication requires the reviewed capture for this checkout, account, repository and environment. Run import sonar with this capture and --to cloud --dry-run, then pass the returned capture path with --to cloud --yes.";
      if (options.yes && !options.dryRun && !reviewedCheckout)
        throw new Error(reviewError);
      try {
        requireOutputOutsideRepositories(
          protectedRoots,
          await canonicalConfigPath(
            externalPublicationStateDirectory(environment),
          ),
          "runtime",
        );
        const confirmedRepository =
          local.matchesRepositoryRemote || sourceRepositoryUrl;
        const bindingError =
          "This checkout has no matching Git remote. Verify the Sonar project's repository and pass --source-repository-url to preview Cloud publication.";
        if (!confirmedRepository && !reviewedCheckout)
          throw new Error(bindingError);
        const savedId = await readFile(selectionPath, "utf8").catch(
          nullIfMissingFile,
        );
        let previous;
        if (savedId !== null) {
          const id: unknown = JSON.parse(savedId);
          if (typeof id !== "string")
            throw new Error("Invalid stored Sonar import ID.");
          previous = await storedPublication(id, true);
        }
        const prepared =
          previous ??
          (await prepareNormalizedPublication(
            normalizeSonarFindings(
              report,
              options.sourceRepositoryUrl ?? "",
              "cloud",
            ),
            { repository: repositoryUrl, ...source },
            dependencies,
            "preview",
          ));
        // The original approval may have created or updated these rows.
        // Keep its pins when resuming that still-current Cloud selection.
        if (previous?.preview.resumed && replay) binding = replay;
        const reviewedCapture = reviewedCapturePath(prepared.preview);
        if (input !== reviewedCapture) {
          if (!confirmedRepository) throw new Error(bindingError);
          if (options.yes && !options.dryRun) throw new Error(reviewError);
          await writeAtomicJson(reviewedCapture, report);
        }
        capture = reviewedCapture;
        cloud = prepared.preview;
      } catch (error) {
        signal?.throwIfAborted();
        cloudError = errorMessage(error);
      }
    }
    const info = {
      capture,
      repository,
      repositoryUrl,
      sourceKey,
      server: report.server,
      organization: report.organization,
      project: report.project,
      branch,
      pullRequest,
    };
    return {
      info,
      local: local.preview,
      cloud,
      cloudError,
      async import() {
        signal?.throwIfAborted();
        const { counts, ready, excluded, importId } = await local.import();
        const saved = { ...info, local: { counts, ready, excluded, importId } };
        if (!cloud) return { ...saved, cloudError, cloud: undefined };
        try {
          if (!importId) throw new Error("No stored Sonar import to publish.");
          const publication = await storedPublication(importId);
          if (
            !publication ||
            reviewedCapturePath(publication.preview) !== capture
          )
            throw new Error(
              "The stored findings or Cloud destination have changed. Preview the Sonar capture again with --to cloud --dry-run.",
            );
          await writeAtomicJson(selectionPath, importId);
          return {
            ...saved,
            cloud: await publication.publish(publication.reviewId),
            cloudError: undefined,
          };
        } catch (error) {
          return {
            ...saved,
            cloudError: errorMessage(error),
            cloud:
              error instanceof ExternalPublicationError
                ? error.result
                : undefined,
          };
        }
      },
    };
  } finally {
    if (!savedCapture) await writeAtomicJson(capture, report);
    notify(() => dependencies.onCapture?.(capture));
  }
}
