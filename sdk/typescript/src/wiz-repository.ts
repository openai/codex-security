import type { ExternalSourceRepository } from "./external-findings.js";
import type { ExternalFindingEvidence } from "./external-import-models.js";
import { isGitHubCloudHost } from "./git-remote.js";
import { asRecord } from "./record.js";
import { text } from "./scanner-import.js";
import { validScannerRepositoryUrl } from "./scanner-repository-url.js";
import { wizCsvFormat } from "./wiz-csv.js";

function validPath(path: string): boolean {
  try {
    // GitHub accepts both feature/parser and feature%2Fparser.
    const decoded = decodeURIComponent(path).replace(/\/$/u, "");
    return (
      !/[\\\p{Cc}]/u.test(decoded) &&
      decoded
        .split("/")
        .every((part) => part !== "" && part !== "." && part !== "..")
    );
  } catch {
    return false;
  }
}

function githubRepository(value: unknown, format: "CSV" | "JSON"): string {
  // URL.pathname resolves dot segments and URL.origin drops explicit ports.
  // Bind to the original authority and exactly two repository components.
  const raw = text(value);
  const [, repository, path = ""] =
    raw?.match(/^([^:/?#]+:\/\/[^/?#]+\/[^/?#]+\/[^/?#]+)(?:\/([^?#]*))?/u) ??
    [];
  const tree = path.startsWith("tree/");
  if (
    !raw ||
    /[\s\p{Cc}\\]/u.test(raw) ||
    !repository ||
    !validScannerRepositoryUrl(repository, "cloud") ||
    (format === "CSV" && !tree) ||
    (path && !validPath(tree ? path.slice("tree/".length) : path))
  )
    throw new Error(
      "Wiz " + format + " finding requires a GitHub repository-branch URL.",
    );
  return repository;
}

/** Recheck the original row when a CSV finding is replayed as normalized JSONL. */
export function wizCsvRepositoryUrl(
  evidence: ExternalFindingEvidence,
): string | undefined {
  const source = evidence.source_data;
  if (source?.["format"] !== wizCsvFormat) return;
  const row = asRecord(source["row"]);
  if (!row)
    throw new Error("Wiz CSV source evidence is missing its original row.");
  if (text(row["CloudPlatform"])?.trim().toLowerCase() !== "github")
    throw new Error(
      "Wiz CSV imports require GitHub repository-branch findings. Workload and other provider CSV reports need an explicit normalized JSONL mapping.",
    );
  return githubRepository(row["CloudProviderURL"], "CSV");
}

export function wizFindingRepository(
  evidence: ExternalFindingEvidence,
): ExternalSourceRepository | undefined {
  const csvUrl = wizCsvRepositoryUrl(evidence);
  const asset = asRecord(evidence.source_data?.["vulnerableAsset"]);
  const value = asset?.["cloudProviderURL"];
  const github = asset?.["nativeType"] === "github#repositoryBranch";
  if (value == null || (!github && asset?.["type"] !== "REPOSITORY_BRANCH"))
    return csvUrl ? { url: csvUrl, platform: "github" } : undefined;
  if (csvUrl)
    throw new Error(
      "Wiz evidence cannot claim both CSV and native repository sources.",
    );

  const url = text(value);
  const parsed = url && URL.parse(url);
  if (
    github ||
    text(asset?.["cloudPlatform"])?.trim().toLowerCase() === "github" ||
    (parsed && isGitHubCloudHost(parsed.hostname))
  )
    return { url: githubRepository(url, "JSON"), platform: "github" };
  if (!url || !parsed)
    throw new Error("Wiz repository branch has an invalid cloudProviderURL.");
  return { url };
}
