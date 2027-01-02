import { hash } from "node:crypto";
import { CodexSecurityError } from "./errors.js";
import type { ExternalFinding, ExternalFindings } from "./external-findings.js";
import {
  CLOUD_EVIDENCE_BYTES,
  CloudEvidenceSizeError,
  DEFAULT_CLOUD_STRING_BYTES,
  type ExternalImportTarget,
  repositoryUrlKey,
  validateEnrichedExternalEvidence,
  validateExternalEvidence,
  validateExternalEvidenceJson,
} from "./external-import-contract.js";
import type {
  ImportedLocation,
  ImportedPackage,
  Provider,
} from "./external-import-models.js";
import { isArray, isRecord } from "./record.js";
import {
  linkedIssueIds,
  issueEvidenceDescriptor,
  selectFindingValidationArtifact,
  singleFindingValidationIssue,
} from "./continuum-validation-evidence.js";
import {
  locationLine,
  array,
  awsTimestampSeconds,
  concreteVersion,
  normalizeRecords,
  optionalArray,
  scannerJsonReader,
  record,
  repositoryFilePath,
  requiredText,
  strings,
  text,
} from "./scanner-import.js";
import {
  declaredScannerRepositoryUrl,
  repositoryScopeValidator,
} from "./scanner-repository-url.js";

const format = "aws-continuum-code-findings/v1";
export const continuumIssueFormat = "aws-continuum-code-issues/v1";
const findingArn =
  /^(arn:[a-z0-9-]+:continuum:[a-z0-9-]+:\d{12}:environments\/([a-z0-9]+))\/code-findings\/([a-z0-9]+)$/u;
const issueArn =
  /^(arn:[a-z0-9-]+:continuum:[a-z0-9-]+:\d{12}:environments\/([a-z0-9]+))\/code-issues\/([a-z0-9]+)$/u;

interface ExpectedIdentity {
  id: string;
  scope: string;
}

export function findingIdentity(
  value: unknown,
  expected?: ExpectedIdentity | { id: string; environmentId: string },
) {
  const row = record(value, "Continuum finding");
  const arn = requiredText(row["findingArn"], "Continuum finding ARN");
  const match = findingArn.exec(arn);
  if (
    !match ||
    row["environmentId"] !== match[2] ||
    row["findingId"] !== match[3]
  )
    throw new Error(
      "Expected a Continuum finding ARN matching its environmentId and findingId.",
    );
  if (expected) {
    const matches =
      "scope" in expected
        ? expected.scope === match[1]
        : expected.environmentId === row["environmentId"];
    if (!matches || expected.id !== match[3])
      throw new CodexSecurityError(
        `Unexpected detail for Continuum finding ${expected.id}.`,
      );
  }
  return { arn, scope: match[1]!, id: match[3]! };
}

export function issueIdentity(value: unknown, expected?: ExpectedIdentity) {
  const issue = record(value, "Continuum issue");
  const arn = requiredText(issue["issueArn"], "Continuum issue ARN");
  const match = issueArn.exec(arn);
  if (!match || issue["issueId"] !== match[3])
    throw new Error("Expected a Continuum issue ARN matching its issueId.");
  if (expected && (expected.scope !== match[1] || expected.id !== match[3]))
    throw new CodexSecurityError(
      `Unexpected detail for Continuum issue ${expected.id}.`,
    );
  return { arn, scope: match[1]!, environmentId: match[2]!, id: match[3]! };
}

function retainedRepository(
  provider: Provider,
  finding: ExternalFinding,
  target: ExternalImportTarget,
) {
  const {
    source_finding_id: id,
    evidence: { source_data: data },
  } = finding;
  const isIssue =
    data?.["format"] === continuumIssueFormat || issueArn.test(id);
  const native = data?.[isIssue ? "issue" : "finding"];
  const marked = isIssue || data?.["format"] === format;
  const nativeArn =
    isRecord(native) && findingArn.test(text(native["findingArn"]) ?? "");
  if (provider !== "continuum") {
    if (
      marked ||
      (data?.["sourceRepositoryUrl"] &&
        nativeArn &&
        native["findingArn"] === id)
    )
      throw new CodexSecurityError(
        "Retained AWS Continuum evidence requires the continuum provider.",
      );
    return;
  }
  if (!marked && !nativeArn && !findingArn.test(id)) return;
  const { arn, scope } = isIssue
    ? issueIdentity(native)
    : findingIdentity(native);
  if (arn !== id)
    throw new Error(
      `Continuum source finding ID does not match the retained ${isIssue ? "issue" : "finding"} ARN.`,
    );
  return {
    url: declaredScannerRepositoryUrl(
      data?.["sourceRepositoryUrl"],
      "Continuum",
      target,
    ),
    scope,
  };
}

export const continuumReportRepositories = repositoryScopeValidator(
  { provider: "continuum", label: "AWS Continuum", scope: "environment" },
  retainedRepository,
);

function findingVulnerabilities(row: Record<string, unknown>) {
  return array(row["vulnerabilities"] ?? [], "Continuum vulnerabilities").map(
    (item) => record(item, "Continuum vulnerability"),
  );
}

function* findingCodeLocations(
  row: Record<string, unknown>,
  vulnerabilities: Record<string, unknown>[],
) {
  yield {
    filePath: row["filePath"],
    startLine: row["lineNumber"],
    endLine: row["endLine"],
    code: row["vulnerableCode"],
  };
  for (const vulnerability of vulnerabilities) {
    for (const value of array(
      vulnerability["locations"] ?? [],
      "Continuum vulnerability locations",
    )) {
      const location = record(value, "Continuum vulnerability location");
      yield {
        filePath: location["filePath"],
        startLine: location["startLine"],
        endLine: location["endLine"],
        code: vulnerability["code"],
      };
    }
  }
}

function codeLocations(
  ranges: Iterable<{
    filePath: unknown;
    startLine: unknown;
    endLine: unknown;
    code?: unknown;
  }>,
) {
  const locations = new Map<string, Required<ImportedLocation>>();
  let primary: string | undefined;
  let endLine: number | null = null;
  let snippet: string | null = null;
  for (const range of ranges) {
    const path = repositoryFilePath(range.filePath);
    if (!path) continue;
    const line = locationLine(range.startLine);
    const key = JSON.stringify([path, line]);
    locations.set(key, { path, line });
    // The flat location and first nested location can describe the same range.
    primary ??= key;
    if (key === primary) {
      endLine ??= locationLine(range.endLine, line);
      snippet ??= text(range.code);
    }
  }
  return {
    locations: [...locations.values()],
    code: { end_line: endLine, snippet },
  };
}

function reportRows(input: unknown) {
  if (Array.isArray(input)) return { rows: input, summary: false };
  const document = record(input, "Continuum report");
  if (
    Object.hasOwn(document, "nextToken") ||
    Object.hasOwn(document, "NextToken")
  )
    throw new Error(
      "Continuum export has a continuation token; supply the complete paginated CLI output.",
    );
  if (!(
    "items" in document ||
    "findingArn" in document ||
    "finding" in document
  ))
    throw new Error(
      "Expected a Continuum ListCodeFindings, GetCodeFinding, or finding with artifacts.",
    );
  const summary = "items" in document;
  return {
    rows: summary ? array(document["items"], "Continuum items") : [document],
    summary,
  };
}

function isFindingCapture(value: unknown): value is Record<string, unknown> {
  return isRecord(value) && !("findingArn" in value) && "finding" in value;
}

export function readPatch(value: unknown) {
  const artifact = record(value, "Continuum patch artifact");
  const patch = requiredText(artifact["patch"], "Continuum patch content");
  const sizeBytes = Buffer.byteLength(patch);
  const patchSha256 = hash("sha256", patch);
  if (
    artifact["sizeBytes"] !== sizeBytes ||
    artifact["patchSha256"] !== patchSha256
  )
    throw new Error(
      "Continuum patch content does not match its sizeBytes or patchSha256.",
    );
  return {
    artifactId: requiredText(
      artifact["artifactId"],
      "Continuum patch artifact ID",
    ),
    patch,
    patchSha256,
    sizeBytes,
    ...(artifact["issueArn"] !== undefined && {
      issueArn: requiredText(artifact["issueArn"], "Continuum patch issue ARN"),
    }),
    ...(artifact["format"] !== undefined && {
      format: requiredText(artifact["format"], "Continuum patch format"),
    }),
    ...(artifact["repositoryName"] !== undefined && {
      repositoryName: requiredText(
        artifact["repositoryName"],
        "Continuum patch repository",
      ),
    }),
  };
}

export function checkRetainedContinuumPatches(
  data: ExternalFinding["evidence"]["source_data"],
) {
  if (isRecord(data?.["finding"]) && Array.isArray(data["patches"]))
    findingPatchDestination(data["finding"], data["patches"]);
}

function findingPatchDestination(
  finding: Record<string, unknown>,
  patches: readonly unknown[],
) {
  const links = linkedIssueIds(finding);
  const destination = text(links[0]) ?? undefined;
  if (!patches.length) return destination;
  if (!destination)
    throw new Error("Continuum patches require a finding linked to an issue.");
  const expected = `${findingIdentity(finding).scope}/code-issues/${destination}`;
  // Older collectors could have fetched a merged finding's patch from the original issue.
  for (const patch of patches) {
    const arn = record(patch, "Continuum patch artifact")["issueArn"];
    if (arn !== expected && (arn !== undefined || links.length > 1))
      throw new Error(
        "Cannot confirm the patch belongs to the destination issue. Recollect this finding with import continuum ENVIRONMENT_ID --finding-id FINDING_ID --source-root CHECKOUT before publishing.",
      );
  }
  return destination;
}

interface ArtifactGroups {
  evidence_artifacts?: Record<string, unknown>[];
  patches?: Record<string, unknown>[];
}

function projectArtifactBodies(
  artifacts: ArtifactGroups,
  target: ExternalImportTarget,
  project: (artifacts: ArtifactGroups) => ExternalFinding["evidence"],
) {
  if (!Object.keys(artifacts).length || target === "local")
    return project(artifacts);
  try {
    return project(artifacts);
  } catch (error) {
    if (!(error instanceof CloudEvidenceSizeError)) throw error;
  }

  // Reserve all descriptors. Fit whole validation bodies before optional patches.
  const marker = { contentOmitted: "cloud_evidence_limit" };
  const projected: ArtifactGroups = {};
  const omitted = [];
  for (const key of ["evidence_artifacts", "patches"] as const) {
    const group = artifacts[key];
    if (!group) continue;
    const bodyKey = key === "patches" ? "patch" : "body";
    const wireBytes = (entry: object) =>
      validateExternalEvidenceJson({ source_data: { [key]: [entry] } }, target);
    const markerBytes = wireBytes(marker);
    const compact: Record<string, unknown>[] = [];
    projected[key] = compact;
    for (const [index, artifact] of group.entries()) {
      const { [bodyKey]: body, ...descriptor } = artifact;
      try {
        const bytes = wireBytes({ [bodyKey]: body }) - markerBytes;
        if (bytes <= 0) {
          compact.push(artifact);
          continue;
        }
        omitted.push({ compact, index, bytes, artifact });
      } catch (error) {
        if (!(error instanceof CloudEvidenceSizeError)) throw error;
      }
      compact.push({ ...descriptor, ...marker });
    }
  }
  let result: ExternalFinding["evidence"];
  try {
    result = project(projected);
  } catch (error) {
    if (
      !(error instanceof CloudEvidenceSizeError) ||
      !artifacts.evidence_artifacts?.length
    )
      throw error;
    // Even the validation descriptors exceed the budget. Retry the original finding and patches.
    return projectArtifactBodies(
      artifacts.patches ? { patches: artifacts.patches } : {},
      target,
      project,
    );
  }
  let remaining =
    CLOUD_EVIDENCE_BYTES - validateExternalEvidenceJson(result, target);
  for (const { compact, index, bytes, artifact } of omitted) {
    if (bytes > remaining) continue;
    compact[index] = artifact;
    remaining -= bytes;
  }
  return result;
}

function subcategoryCwe(row: Record<string, unknown>) {
  return /^(CWE-[1-9]\d*):/u.exec(text(row["subCategory"]) ?? "")?.[1];
}

function statusUpdatedAt(value: unknown) {
  const seconds = Math.floor(awsTimestampSeconds(value));
  return Number.isSafeInteger(seconds) && seconds >= 0 ? seconds : null;
}

const versionEcosystems = new Map([
  ["gradle", "maven"],
  ["pnpm", "npm"],
  ["yarn", "npm"],
]);

function affectedPackages(
  items: unknown[],
  target: ExternalImportTarget,
): ImportedPackage[] {
  const unique = new Map<string, ImportedPackage>();
  const field = (value: unknown) => {
    const result = text(value);
    return result &&
      !result.includes("\0") &&
      (target === "local" ||
        Buffer.byteLength(result) <= DEFAULT_CLOUD_STRING_BYTES)
      ? result
      : null;
  };
  for (const item of items) {
    if (!isRecord(item)) continue;
    const name = field(item["name"]);
    if (!name) continue;
    const ecosystem = field(item["packageManager"]);
    const manager = ecosystem?.toLowerCase();
    const syntax = manager ? (versionEcosystems.get(manager) ?? manager) : null;
    const version = (value: unknown) =>
      concreteVersion(field(value), syntax, false);
    const fixed = version(item["fixedInVersion"]);
    const pkg = {
      name,
      ecosystem,
      installed_version: version(item["version"]),
      fixed_versions: fixed ? [fixed] : [],
    };
    unique.set(JSON.stringify(pkg), pkg);
    // The Cloud contract accepts 100 structured packages. The native row keeps them all.
    if (target === "cloud" && unique.size === 100) break;
  }
  return [...unique.values()];
}

function linkedIssueFindings(
  value: unknown,
  issue: Record<string, unknown>,
  scope: string,
) {
  const ids = array(issue["findingIds"], "Continuum issue findingIds").map(
    (id) => requiredText(id, "Continuum issue finding ID"),
  );
  const missing = new Set(ids);
  const findings = new Map<string, Record<string, unknown>>();
  const invalidLinks =
    "Supply exactly one detail response per Continuum issue finding ID.";
  if (ids.length === 0 || missing.size !== ids.length)
    throw new Error(invalidLinks);
  for (const item of array(value, "Continuum issue findings")) {
    const { id, scope: findingScope } = findingIdentity(item);
    if (findingScope !== scope)
      throw new Error(
        "Continuum issue and linked finding must share an environment.",
      );
    if (!missing.delete(id)) throw new Error(invalidLinks);
    findings.set(id, record(item, "Continuum finding"));
  }
  if (missing.size) throw new Error(invalidLinks);
  return ids.map((id) => findings.get(id)!);
}

function issueFindingEvidence(
  finding: Record<string, unknown>,
  includeReviewEvidence: boolean,
) {
  const dependencyFields = (row: Record<string, unknown>) => ({
    cveId: text(row["cveId"]),
    affectedPackages: isArray(row["affectedPackages"])
      ? row["affectedPackages"]
      : [],
  });
  const vulnerableCode =
    includeReviewEvidence && text(finding["vulnerableCode"]);
  const mitigation = includeReviewEvidence && text(finding["mitigation"]);
  const validation = finding["validation"];
  // Retain the inputs needed to replay the stored issue. The export on disk
  // retains the full finding details.
  return {
    findingArn: finding["findingArn"],
    findingId: finding["findingId"],
    environmentId: finding["environmentId"],
    ocsfClass:
      finding["posture"] != null
        ? "APPLICATION_SECURITY_POSTURE_FINDING"
        : text(finding["ocsfClass"]),
    ...dependencyFields(finding),
    filePath: text(finding["filePath"]),
    lineNumber: locationLine(finding["lineNumber"]),
    endLine: locationLine(finding["endLine"]),
    ...(vulnerableCode && { vulnerableCode }),
    ...(mitigation && { mitigation }),
    ...(includeReviewEvidence && isRecord(validation) && { validation }),
    vulnerabilities: findingVulnerabilities(finding).map((vulnerability) => {
      const code = includeReviewEvidence && text(vulnerability["code"]);
      return {
        ...dependencyFields(vulnerability),
        locations: vulnerability["locations"] ?? [],
        ...(code && { code }),
      };
    }),
  };
}

// Add CWEs only after choosing which validation and patch bodies to keep.
// Every issue projection retains the linked findings in issue order.
function addIssueWeaknesses(
  evidence: ExternalFinding["evidence"],
  linked: Record<string, unknown>[],
  target: ExternalImportTarget,
) {
  const { details, source_data } = evidence;
  const retained = array(source_data?.["findings"], "Continuum issue findings");
  const weaknesses = new Set<string>();
  const findings = linked.map((row, index) => {
    const explicit = strings(row["cweIds"]);
    const cweIds = explicit.length ? explicit : strings([subcategoryCwe(row)]);
    if (!cweIds.length) return retained[index];
    for (const id of cweIds) weaknesses.add(id);
    return { ...record(retained[index], "Continuum finding"), cweIds };
  });
  if (!weaknesses.size) return evidence;
  const ids = [...weaknesses];
  const source = { source_data: { ...source_data, findings } };
  const weakness_ids = target === "cloud" ? ids.slice(0, 100) : ids;
  return validateEnrichedExternalEvidence(
    { ...evidence },
    target,
    details ? { ...source, details: { ...details, weakness_ids } } : undefined,
    source,
  );
}

function issueEvidenceBody(artifact: Record<string, unknown>) {
  const body = artifact["body"];
  if (!isRecord(body)) return;
  if (artifact["artifactType"] === "VALIDATION_EVIDENCE") {
    if (isRecord(body["validationEvidence"]))
      return { validationEvidence: body["validationEvidence"] };
    if (typeof body["raw"] === "string") return { raw: body["raw"] };
  }
  const projection = body["prevalidationSignals"];
  if (artifact["artifactType"] !== "EVIDENCE" || !isRecord(projection)) return;
  const signals = array(
    projection["signals"] ?? [],
    "Continuum evidence signals",
  ).map((signal) => record(signal, "Continuum evidence signal"));
  return { prevalidationSignals: { ...projection, signals } };
}

function issueEvidenceArtifacts(artifacts: Record<string, unknown>[]) {
  return artifacts.flatMap((artifact) => {
    const body = issueEvidenceBody(artifact);
    return body ? [{ ...issueEvidenceDescriptor(artifact), body }] : [];
  });
}

function normalizeContinuumIssues(
  document: Record<string, unknown>,
  repository: string,
  target: ExternalImportTarget,
): ExternalFindings {
  const environmentId = requiredText(
    document["environmentId"],
    "Continuum environment ID",
  );
  const rows = array(document["issues"], "Continuum issues");
  const scopes = new Set<string>();
  const result = normalizeRecords(
    rows,
    (value) => {
      const row = record(value, "Continuum issue record");
      const { artifacts, ...issue } = record(row["issue"], "Continuum issue");
      const { arn, id, scope } = issueIdentity(issue);
      const issueArtifacts = array(
        artifacts ?? row["evidenceArtifacts"] ?? [],
        "Continuum issue artifacts",
      ).map((artifact) => record(artifact, "Continuum issue artifact"));
      const evidenceArtifacts = issueEvidenceArtifacts(issueArtifacts);
      const patches = issueArtifacts
        .filter((artifact) => artifact["artifactType"] === "PATCH")
        .map((artifact) => {
          const body = record(artifact["body"], "Continuum patch body");
          return readPatch({
            ...record(body["patch"], "Continuum patch"),
            artifactId: artifact["artifactId"],
          });
        });
      const verdicts = new Set<string>();
      for (const artifact of evidenceArtifacts) {
        for (const signal of artifact.body.prevalidationSignals?.signals ??
          []) {
          const subject = signal["subjectRef"];
          const exploitability = signal["exploitability"];
          if (
            signal["dimension"] !== "EXPLOITABILITY" ||
            (subject !== id && subject !== arn) ||
            !isRecord(exploitability)
          )
            continue;
          const verdict = text(exploitability["verdict"]);
          if (verdict) verdicts.add(verdict);
        }
      }
      const scannerVerdict = verdicts.size > 1 ? "MIXED" : [...verdicts][0];
      const linked = linkedIssueFindings(row["findings"], issue, scope);
      const findings = linked.map((finding) =>
        issueFindingEvidence(finding, true),
      );
      const ranges = findings.flatMap((finding) =>
        Array.from(findingCodeLocations(finding, finding.vulnerabilities)),
      );
      const { locations, code } = codeLocations([
        ...ranges.filter(({ startLine }) => locationLine(startLine) !== null),
        ...ranges.filter(({ startLine }) => locationLine(startLine) === null),
      ]);
      const all = findings.flatMap((finding) => [
        finding,
        ...finding.vulnerabilities,
      ]);
      const advisories = [...new Set(strings(all.map((row) => row.cveId)))];
      const packages = all.flatMap((row) => row.affectedPackages);
      const dependency = advisories.length > 0 || packages.length > 0;
      const posture = findings.some(
        (finding) =>
          finding.ocsfClass === "APPLICATION_SECURITY_POSTURE_FINDING",
      );
      const status = requiredText(issue["status"], "Continuum issue status");
      const synopsis = requiredText(
        issue["synopsis"],
        "Continuum issue synopsis",
      );
      const details =
        posture || (!scannerVerdict && locations[0]?.line == null)
          ? undefined
          : {
              details: {
                kind: dependency ? "advisory" : "sast",
                ...(dependency && { advisory: { source: "repository" } }),
                repository: { url: repository },
                source_status: status,
                ...(scannerVerdict && { scanner_verdict: scannerVerdict }),
                remediation_instructions: text(issue["summary"]),
                code: { ...code, snippet: null },
              },
            };
      const reviewDetails = details && {
        details: {
          ...details.details,
          remediation_instructions:
            details.details.remediation_instructions ??
            findings.find(({ mitigation }) => mitigation)?.mitigation ??
            null,
          code,
        },
      };
      const dependencyEvidence = dependency
        ? {
            advisory_ids:
              target === "cloud" ? advisories.slice(0, 100) : advisories,
            packages: affectedPackages(packages, target),
          }
        : undefined;
      const source = {
        format: continuumIssueFormat,
        sourceRepositoryUrl: repository,
        environmentId,
        issue,
        ...(evidenceArtifacts.length && {
          evidence_artifacts: evidenceArtifacts,
        }),
      };
      const compactSource = structuredClone({
        ...source,
        findings: linked.map((finding) => issueFindingEvidence(finding, false)),
      });
      const findingsWithVerdicts = compactSource.findings.map(
        (finding, index) => {
          const verdict = text(findings[index]?.validation?.["verdict"]);
          return verdict ? { ...finding, validation: { verdict } } : finding;
        },
      );
      const evidence = validateEnrichedExternalEvidence(
        {
          title: requiredText(issue["name"], "Continuum issue name"),
          severity: text(issue["severity"])?.toLowerCase() ?? "unknown",
          description: [synopsis, text(issue["severityReasoning"])]
            .filter(Boolean)
            .join("\n\n"),
          // Keep every reported range in source_data, including ranges beyond
          // the Cloud limit for navigable locations.
          locations: target === "cloud" ? locations.slice(0, 100) : locations,
          source_updated_at:
            statusUpdatedAt(issue["updatedAt"]) ??
            statusUpdatedAt(issue["statusUpdatedAt"]),
          source_data: compactSource,
          ...(scannerVerdict &&
            details && {
              details: {
                ...details.details,
                remediation_instructions: null,
                code: null,
              },
            }),
        },
        target,
        {
          ...reviewDetails,
          ...dependencyEvidence,
          source_data: structuredClone({ ...source, findings }),
        },
        // Bulky linked validation evidence can exceed the Cloud record limit.
        // Keep the per-finding verdicts with the structured review fields if they fit.
        {
          ...reviewDetails,
          ...dependencyEvidence,
          source_data: { ...compactSource, findings: findingsWithVerdicts },
        },
        dependencyEvidence
          ? { ...reviewDetails, ...dependencyEvidence }
          : undefined,
        reviewDetails,
        dependencyEvidence ? { ...details, ...dependencyEvidence } : undefined,
        details,
        dependencyEvidence,
      );
      // Fit optional patch bodies after selecting the scanner evidence to retain.
      const selected = patches.length
        ? projectArtifactBodies({ patches }, target, (artifacts) =>
            validateExternalEvidence(
              {
                ...evidence,
                source_data: { ...evidence.source_data, ...artifacts },
              },
              target,
            ),
          )
        : evidence;
      return addIssueWeaknesses(selected, linked, target);
    },
    (value) => {
      const issue = issueIdentity(
        record(value, "Continuum issue record")["issue"],
      );
      if (issue.environmentId !== environmentId)
        throw new Error(
          "Continuum issue ARN does not match the export environment.",
        );
      scopes.add(issue.scope);
      return issue.arn;
    },
    target,
  );
  if (scopes.size > 1)
    throw new Error("Continuum issues must belong to the same environment.");
  return result;
}

export function normalizeContinuumFindings(
  input: unknown,
  sourceRepositoryUrl?: string,
  target: ExternalImportTarget = "cloud",
): ExternalFindings {
  const issueReport =
    isRecord(input) && input["format"] === continuumIssueFormat;
  const capturedSource =
    issueReport && input["sourceRepositoryUrl"] !== undefined
      ? declaredScannerRepositoryUrl(
          input["sourceRepositoryUrl"],
          "Continuum",
          target,
        )
      : undefined;
  const repository = declaredScannerRepositoryUrl(
    sourceRepositoryUrl || capturedSource,
    "Continuum",
    target,
  );
  if (issueReport) {
    if (
      capturedSource &&
      repositoryUrlKey(capturedSource) !== repositoryUrlKey(repository)
    )
      throw new Error(
        "The Continuum export repository does not match the declared source repository.",
      );
    const findings = normalizeContinuumIssues(
      input,
      capturedSource ?? repository,
      target,
    );
    return capturedSource
      ? { ...findings, report: { sourceRepositoryUrl: capturedSource } }
      : findings;
  }
  const { rows, summary } = reportRows(input);
  const scopes = new Set<string>();
  const output = normalizeRecords(
    rows,
    (value) => {
      const capture = !summary && isFindingCapture(value) ? value : undefined;
      const row = record(
        capture ? capture["finding"] : value,
        "Continuum finding",
      );
      const patches = optionalArray(
        capture?.["patches"],
        "Continuum patches",
      ).map(readPatch);
      const linkedIssue = findingPatchDestination(row, patches);
      let validationIssue:
        ReturnType<typeof singleFindingValidationIssue> | undefined;
      const evidenceArtifacts = issueEvidenceArtifacts(
        optionalArray(
          capture?.["evidenceArtifacts"],
          "Continuum evidence artifacts",
        ).flatMap((value) => {
          const selected = selectFindingValidationArtifact(
            record(value, "Continuum validation artifact"),
            row["findingId"],
          );
          if (!selected) return [];
          if (selected.scope === "issue") {
            validationIssue ??= singleFindingValidationIssue(
              capture?.["validationIssue"],
              linkedIssue,
              findingIdentity(row),
            );
            if (!validationIssue) return [];
          }
          return [selected.artifact];
        }),
      );
      if (evidenceArtifacts.length && !linkedIssue)
        throw new Error(
          "Continuum validation artifacts require a finding linked to an issue.",
        );
      if (
        row["type"] !== "CONTINUUM_CODE_VULN" &&
        row["type"] !== "CUSTOMER_CODE_VULN"
      )
        throw new Error(
          "Expected a Continuum code vulnerability finding type.",
        );
      const severity = requiredText(
        row["severity"],
        "Continuum severity",
      ).toLowerCase();
      const vulnerabilities = findingVulnerabilities(row);
      const { locations, code } = codeLocations(
        findingCodeLocations(row, vulnerabilities),
      );
      const source = requiredText(row["source"], "Continuum source");
      const status = requiredText(row["status"], "Continuum status");
      const validation = record(
        row["validation"] ?? {},
        "Continuum validation",
      );
      const all = [row, ...vulnerabilities];
      const advisoryIds = [
        ...new Set(strings(all.map((item) => item["cveId"]))),
      ];
      const packages = all.flatMap((item) =>
        isArray(item["affectedPackages"]) ? item["affectedPackages"] : [],
      );
      const packageFinding = advisoryIds.length > 0 || packages.length > 0;
      const posture =
        row["ocsfClass"] === "APPLICATION_SECURITY_POSTURE_FINDING" ||
        row["posture"] != null;
      const codeFinding =
        !summary &&
        !posture &&
        !packageFinding &&
        (code.snippet !== null ||
          locations.some((location) => location.line !== null));
      const evidence = {
        title: requiredText(row["title"], "Continuum title"),
        severity:
          severity === "fatal"
            ? "critical"
            : severity === "other"
              ? "unknown"
              : severity,
        description: text(row["detailedDescription"]) ?? text(row["summary"]),
        locations,
        advisory_ids: advisoryIds,
        source_scan_id: text(row["scanRunId"]),
        ...(codeFinding && {
          details: {
            kind: "sast",
            repository: { url: repository },
            scanner_origin: source,
            scanner_verdict: text(validation["verdict"]),
            source_status: status,
            weakness_ids: strings(row["cweIds"]),
            remediation_instructions: text(row["mitigation"]),
            code,
          },
        }),
        source_data: {
          format,
          sourceRepositoryUrl: repository,
          finding: structuredClone(row),
        },
      };
      const updatedAt = statusUpdatedAt(row["statusUpdatedAt"]);
      const enrichment = {
        packages: affectedPackages(packages, target),
        source_updated_at: updatedAt,
      };
      // Native code findings can identify a CWE only in subCategory.
      const namedCwe =
        evidence.details?.weakness_ids.length === 0
          ? subcategoryCwe(row)
          : undefined;
      const inferred = namedCwe
        ? { details: { ...evidence.details, weakness_ids: [namedCwe] } }
        : undefined;
      // Keep previously admissible evidence if an optional projection exceeds the Cloud budget.
      return projectArtifactBodies(
        {
          ...(evidenceArtifacts.length && {
            evidence_artifacts: structuredClone(evidenceArtifacts),
          }),
          ...(patches.length && { patches }),
        },
        target,
        (artifacts) =>
          validateEnrichedExternalEvidence(
            {
              ...evidence,
              source_data: {
                ...evidence.source_data,
                ...(validationIssue &&
                  artifacts.evidence_artifacts?.length && {
                    validation_issue: validationIssue,
                  }),
                ...artifacts,
              },
            },
            target,
            inferred ? { ...enrichment, ...inferred } : undefined,
            enrichment,
            packages.length && updatedAt !== null
              ? { source_updated_at: updatedAt }
              : undefined,
            inferred,
          ),
      );
    },
    (value) => {
      const { arn, scope } = findingIdentity(
        !summary && isFindingCapture(value) ? value["finding"] : value,
      );
      scopes.add(scope);
      return arn;
    },
    target,
  );
  if (scopes.size > 1)
    throw new Error("Continuum findings must belong to the same environment.");
  return output;
}

export const readContinuumFindings = scannerJsonReader(
  normalizeContinuumFindings,
);
