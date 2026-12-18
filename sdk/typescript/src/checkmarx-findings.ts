import { decodeReport, reportEncoding } from "./checkmarx-encoding.js";
import { normalizeCheckmarxOne } from "./checkmarx-one.js";
import { normalizeCheckmarxXml } from "./checkmarx-xml.js";
import type { ExternalImportTarget } from "./external-import-contract.js";
import { readScannerBytes } from "./scanner-import.js";
import { declaredScannerRepositoryUrl } from "./scanner-repository-url.js";

/** Read a Checkmarx One CLI JSON export or a self-managed CxSAST XML report. */
export async function readCheckmarxFindings(
  path: string,
  sourceRepositoryUrl: string,
  target: ExternalImportTarget = "cloud",
) {
  const repository = declaredScannerRepositoryUrl(
    sourceRepositoryUrl,
    "Checkmarx",
    target,
  );
  const bytes = await readScannerBytes(path);
  const contents = [...decodeReport([bytes])].join("");
  const first = contents.trimStart()[0];
  if (first === "<") return normalizeCheckmarxXml(contents, repository, target);
  if (first === "{" && reportEncoding(bytes) === "utf-8")
    return normalizeCheckmarxOne(contents, repository, target);
  throw new Error(
    "Expected a Checkmarx One CLI JSON report or a CxSAST XML report.",
  );
}

export { reportEncoding as checkmarxReportEncoding };
