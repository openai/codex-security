import { execFile as execFileCallback } from "node:child_process";
import { promisify } from "node:util";
import { z } from "zod";
import { prepareContinuumAws } from "./continuum-aws.js";
import {
  continuumIssueFormat,
  findingIdentity,
  issueIdentity,
  readPatch,
} from "./continuum-findings.js";
import {
  linkedIssueIds,
  selectFindingValidationArtifact,
  singleFindingValidationIssue,
} from "./continuum-validation-evidence.js";
import { CodexSecurityError } from "./errors.js";
import { array, record } from "./scanner-import.js";
import { declaredScannerRepositoryUrl } from "./scanner-repository-url.js";

const execFile = promisify(execFileCallback);
export const continuumId = z
  .string()
  .regex(
    /^[a-z0-9]{1,64}$/u,
    "Use a short Continuum ID with lowercase letters and digits.",
  );
// AWS also allows hyphens in integration IDs. A leading one would look like an
// option to the AWS CLI.
const continuumIntegrationId = z
  .string()
  .regex(
    /^[a-z0-9][a-z0-9-]{0,63}$/u,
    "Use a short Continuum integration ID that starts with a lowercase letter or digit and contains only lowercase letters, digits and hyphens.",
  );
export const continuumEnvironmentId = continuumId.describe(
  "Short Continuum environment ID.",
);
export const continuumFindingId = continuumId.describe(
  "Short Continuum finding ID.",
);
const nativeRecord = z.record(z.string(), z.unknown());
const continuumIssueExport = z.object({
  format: z.literal(continuumIssueFormat),
  environmentId: continuumEnvironmentId,
  sourceRepositoryUrl: z.string(),
  issues: z.array(
    z.object({
      issue: z.looseObject({ artifacts: z.array(nativeRecord) }),
      findings: z.array(nativeRecord),
    }),
  ),
});

export const continuumImportOutput = z.union([
  continuumIssueExport,
  nativeRecord,
]);

interface ContinuumCollectionOptions {
  environmentId: string;
  profile?: string;
  region?: string;
  cwd: string;
  sourceRoot?: string;
  environment: NodeJS.ProcessEnv;
  utf8Input?: boolean;
  signal?: AbortSignal;
  resolveHostPaths?: Parameters<typeof prepareContinuumAws>[4];
}

type AwsCommand = (args: string[]) => Promise<Record<string, unknown>>;

const environmentSources = z.object({
  configuration: z
    .object({
      codeConfiguration: z
        .object({
          sourceConfiguration: z
            .object({
              repositorySources: z.array(z.unknown()).optional(),
              s3Sources: z.array(z.unknown()).optional(),
            })
            .optional(),
        })
        .optional(),
    })
    .optional(),
});
const repositorySource = z.object({
  integrationId: continuumIntegrationId,
  repository: z.string().regex(/^[a-z0-9_.-]+(?:\/[a-z0-9_.-]+)+$/iu),
});
const gitLabIntegration = z.object({
  providerDetails: z.object({
    gitlab: z.object({ instanceUrl: z.string().startsWith("https://") }),
  }),
});

function configuredSources(environment: Record<string, unknown>) {
  const { configuration } = environmentSources.parse(environment);
  const sources = configuration?.codeConfiguration?.sourceConfiguration;
  return {
    repositories: sources?.repositorySources ?? [],
    s3Sources: sources?.s3Sources ?? [],
  };
}

export async function singleRepositorySource(
  environment: Record<string, unknown>,
  getIntegration: (id: string) => Promise<Record<string, unknown>>,
) {
  const { repositories, s3Sources } = configuredSources(environment);
  if (repositories.length !== 1)
    throw new CodexSecurityError(
      `Continuum collection requires exactly one configured Git repository. This environment has ${repositories.length}.`,
    );
  const { integrationId, repository } = repositorySource.parse(repositories[0]);
  const integration = await getIntegration(integrationId);
  const type = integration["integrationType"];
  if (type !== "GITHUB" && type !== "GITLAB")
    throw new CodexSecurityError(
      "Expected a GitHub or GitLab integration for the Continuum repository.",
    );
  const base =
    type === "GITHUB"
      ? "https://github.com"
      : gitLabIntegration.parse(integration).providerDetails.gitlab.instanceUrl;
  return {
    platform: type.toLowerCase(),
    url: declaredScannerRepositoryUrl(
      `${base.replace(/\/$/u, "")}/${repository}`,
      "Continuum",
    ),
    // Mixed environments do not identify the Git source by the patch's AWS source name.
    gitOnly: s3Sources.length === 0,
  };
}

/** Collection and validation use the same trusted executable and AWS CLI options. */
export async function continuumCommand(
  options: ContinuumCollectionOptions,
  runAws?: AwsCommand,
) {
  const { cwd, environment, signal, sourceRoot, profile, region } = options;
  signal?.throwIfAborted();
  if (!runAws) {
    const aws = await prepareContinuumAws(
      cwd,
      environment,
      signal,
      sourceRoot,
      options.resolveHostPaths,
    );
    if (options.utf8Input) aws.environment["AWS_CLI_FILE_ENCODING"] = "UTF-8";
    runAws = async (args) => {
      const command = execFile(aws.executable, args, {
        cwd: aws.cwd,
        env: aws.environment,
        signal,
        maxBuffer: Infinity,
        windowsHide: true,
      });
      command.child.stdin?.end();
      const { stdout } = await command;
      return record(JSON.parse(stdout), `AWS Continuum ${args[1]} response`);
    };
  }
  const awsArgs = [
    "--output",
    "json",
    "--no-cli-pager",
    ...(profile === undefined ? [] : ["--profile", profile]),
    ...(region === undefined ? [] : ["--region", region]),
  ];
  return (operation: string, args: readonly string[]) => {
    signal?.throwIfAborted();
    return runAws(["continuum", operation, ...args, ...awsArgs]);
  };
}

export type ContinuumRequest = Awaited<ReturnType<typeof continuumCommand>>;
export type ContinuumClient = ReturnType<typeof continuumClient>;

export function continuumClient(environmentId: string, send: ContinuumRequest) {
  continuumEnvironmentId.parse(environmentId);
  const request = (operation: string, ...args: string[]) =>
    send(operation, ["--environment-id", environmentId, ...args]);
  const issueRequest = (operation: string, id: string, ...args: string[]) =>
    request(operation, "--issue-id", continuumId.parse(id), ...args);
  const getIssue = (id: string) => issueRequest("get-code-issue", id);
  return {
    getEnvironment: () => request("get-environment"),
    getIntegration: (id: string) =>
      send("get-integration", [
        "--integration-id",
        continuumIntegrationId.parse(id),
      ]),
    listIssues: () => request("list-code-issues"),
    getIssue,
    getFinding: (id: string) =>
      request("get-code-finding", "--finding-id", continuumFindingId.parse(id)),
    async listArtifacts(id: string, kind?: string) {
      const filter = kind ? ["--artifact-type", kind] : [];
      return completeList(
        await issueRequest("list-code-issue-artifacts", id, ...filter),
        "issue artifact",
      );
    },
    async getValidationIssue(
      issueId: string,
      finding: ReturnType<typeof findingIdentity>,
    ) {
      const issue = await getIssue(issueId);
      issueIdentity(issue, { id: issueId, scope: finding.scope });
      return singleFindingValidationIssue(issue, issueId, finding);
    },
    async getArtifact(
      issueId: string,
      { id, type }: { id: string; type: string },
    ) {
      const artifact = await issueRequest(
        "get-code-issue-artifact",
        issueId,
        "--artifact-id",
        continuumId.parse(id),
      );
      if (artifact["artifactId"] !== id || artifact["artifactType"] !== type)
        throw new CodexSecurityError(
          `Continuum returned a different artifact than ${id} for issue ${issueId}.`,
        );
      return artifact;
    },
  };
}

// The AWS CLI assembles pages. A continuation token means the capture is incomplete.
function completeList(
  response: Record<string, unknown>,
  name: "issue" | "issue artifact",
) {
  if (
    Object.hasOwn(response, "nextToken") ||
    Object.hasOwn(response, "NextToken")
  )
    throw new CodexSecurityError(`Expected a complete Continuum ${name} list.`);
  return array(
    response["items"],
    name === "issue" ? "Continuum issue list" : "Continuum issue artifacts",
  );
}

function selectArtifact(item: unknown, types: readonly string[]) {
  const summary = record(item, "Continuum issue artifact summary");
  const type = summary["artifactType"];
  if (typeof type !== "string" || !types.includes(type)) return;
  return { id: continuumId.parse(summary["artifactId"]), type };
}

export async function collectContinuumFinding(
  options: ContinuumCollectionOptions & {
    findingId: string;
    sourceRoot: string;
    repositoryName?: string;
    warn?: (message: string) => void;
  },
  runAws?: AwsCommand,
): Promise<Record<string, unknown>> {
  const { environmentId, findingId, repositoryName, warn, signal } = options;
  const client = continuumClient(
    environmentId,
    await continuumCommand(options, runAws),
  );
  if (repositoryName === undefined) {
    const { repositories, s3Sources } = configuredSources(
      await client.getEnvironment(),
    );
    if (
      repositories.length !== 1 ||
      s3Sources.length !== 0 ||
      !repositorySource.safeParse(repositories[0]).success
    )
      throw new CodexSecurityError(
        "Pass --repository-name with the exact AWS source name. Omitting it requires exactly one configured Git repository and no S3 sources.",
      );
  }

  const finding = await client.getFinding(findingId);
  const identity = findingIdentity(finding, { id: findingId, environmentId });
  const links = linkedIssueIds(finding);
  if (!links.length) return finding;
  const issueId = continuumId.parse(links[0]);
  const artifactTypes = ["PATCH", "VALIDATION_EVIDENCE"];
  const artifacts = (await client.listArtifacts(issueId))
    .flatMap((item) => selectArtifact(item, artifactTypes) ?? [])
    .sort((left, right) =>
      left.id < right.id ? -1 : left.id > right.id ? 1 : 0,
    );
  const patches = [];
  const evidenceArtifacts = [];
  let validationIssue:
    ReturnType<typeof singleFindingValidationIssue> | undefined;
  for (const ref of artifacts) {
    const { id: artifactId, type } = ref;
    const artifact = await client.getArtifact(issueId, ref);
    if (type === "VALIDATION_EVIDENCE") {
      const selected = selectFindingValidationArtifact(artifact, findingId);
      if (!selected) continue;
      if (selected.scope === "issue") {
        if (validationIssue === undefined)
          validationIssue = await client.getValidationIssue(issueId, identity);
        if (!validationIssue) continue;
      }
      evidenceArtifacts.push(selected.artifact);
      continue;
    }
    const body = record(artifact["body"], "Continuum artifact body");
    const patch = record(
      body["patch"],
      `Continuum artifact ${artifactId} patch body`,
    );
    if (
      repositoryName !== undefined &&
      patch["repositoryName"] !== repositoryName
    ) {
      if (!patch["repositoryName"])
        warn?.(
          `Skipped Continuum patch ${artifactId}: AWS did not identify its repository.`,
        );
      continue;
    }
    patches.push(
      readPatch({
        ...patch,
        artifactId,
        issueArn:
          links.length > 1
            ? `${identity.scope}/code-issues/${issueId}`
            : undefined,
      }),
    );
  }
  signal?.throwIfAborted();
  if (!patches.length && !evidenceArtifacts.length) return finding;
  return {
    finding,
    ...(patches.length && { patches }),
    ...(validationIssue && { validationIssue }),
    ...(evidenceArtifacts.length && { evidenceArtifacts }),
  };
}

export async function collectContinuumIssues(
  options: ContinuumCollectionOptions,
  runAws?: AwsCommand,
): Promise<z.infer<typeof continuumIssueExport>> {
  const { environmentId, signal } = options;
  const client = continuumClient(
    environmentId,
    await continuumCommand(options, runAws),
  );
  const { url: sourceRepositoryUrl, gitOnly: includePatches } =
    await singleRepositorySource(
      await client.getEnvironment(),
      client.getIntegration,
    );
  const artifactTypes = ["EVIDENCE", "VALIDATION_EVIDENCE"];
  if (includePatches) artifactTypes.push("PATCH");

  const issues: z.infer<typeof continuumIssueExport>["issues"] = [];
  const seenIssues = new Set<string>();
  const fetchedFindings = new Map<string, Record<string, unknown>>();
  let environmentScope: string | undefined;
  for (const summary of completeList(await client.listIssues(), "issue")) {
    const selected = issueIdentity(summary);
    if (
      selected.environmentId !== environmentId ||
      (environmentScope !== undefined && environmentScope !== selected.scope) ||
      seenIssues.has(selected.id)
    )
      throw new CodexSecurityError(
        "The Continuum issue list contains a duplicate issue or an issue from another environment.",
      );
    environmentScope = selected.scope;
    seenIssues.add(selected.id);
    const issue = await client.getIssue(selected.id);
    issueIdentity(issue, selected);

    const ids = z.array(continuumId).nonempty().parse(issue["findingIds"]);
    if (new Set(ids).size !== ids.length)
      throw new CodexSecurityError(
        `Duplicate finding IDs on Continuum issue ${selected.id}.`,
      );
    const findings: Record<string, unknown>[] = [];
    for (const id of ids) {
      let finding = fetchedFindings.get(id);
      if (!finding) {
        finding = await client.getFinding(id);
        findingIdentity(finding, { id, scope: selected.scope });
        fetchedFindings.set(id, finding);
      }
      findings.push(finding);
    }
    const issueArtifacts: Record<string, unknown>[] = [];
    if (issue["evidenceAvailability"] !== "NONE") {
      for (const item of await client.listArtifacts(selected.id)) {
        const ref = selectArtifact(item, artifactTypes);
        if (ref)
          issueArtifacts.push(await client.getArtifact(selected.id, ref));
      }
    }
    issues.push({
      issue: { ...issue, artifacts: issueArtifacts },
      findings,
    });
  }
  signal?.throwIfAborted();
  return {
    format: continuumIssueFormat,
    environmentId,
    sourceRepositoryUrl,
    issues,
  };
}
