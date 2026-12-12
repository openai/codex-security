import { join } from "node:path";
import { parseArgs } from "node:util";
import { SealedContractError } from "../contract-values";
import { loadSealedContract } from "../sealed-contract";
import { filesystemErrorMessage, resolvedPathText } from "./helper-files";
import { expandHome } from "./resolve-security-md";

// Rejections may include a public artifact or completion field, never an
// arbitrary path, property name or value read from a scan.
const publicLocations = new Set([
  "coverage.json",
  "findings.json",
  "report.md",
  "scan-manifest.json",
  "scan-manifest.schema.scan.mode",
  "scan-manifest.schema.scan.review",
  "manifest.scan.completedAt",
  "manifest.scan.status",
]);

function printReceipt(receipt: Record<string, string>) {
  const pairs = Object.keys(receipt)
    .sort()
    .map((key) => JSON.stringify(key) + ": " + JSON.stringify(receipt[key]));
  const line = "{" + pairs.join(", ") + "}";
  console.log(
    line.replace(
      /[\u007f-\uffff]/g,
      (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
    ),
  );
}

export async function validateScanContractCommand(
  args: string[],
  posixHome = process.env.HOME,
) {
  const usage =
    "usage: launch_codex_security_mcp[.cmd] --helper validate-scan-contract --scan-dir <directory> [--json-errors]";
  let directory: string;
  let jsonErrors = false;
  try {
    const { values } = parseArgs({
      args,
      options: {
        help: { type: "boolean", short: "h" },
        "scan-dir": { type: "string" },
        "json-errors": { type: "boolean" },
      },
    });
    if (values.help) {
      console.log(usage);
      return 0;
    }
    if (values["scan-dir"] === undefined)
      throw new Error("--scan-dir is required");
    directory = values["scan-dir"];
    jsonErrors = values["json-errors"] === true;
  } catch (error) {
    console.error(usage + "\n" + filesystemErrorMessage(error));
    return 2;
  }
  try {
    const { scanDirectory: scanDir, contract } = await loadSealedContract(
      resolvedPathText(expandHome(directory, posixHome)),
      { profile: "validation" },
    );
    printReceipt({
      status: "valid",
      scanDir,
      manifestPath: join(scanDir, "scan-manifest.json"),
      findingsPath: join(scanDir, contract.manifest.scan.findingsRef),
      reportPath: join(scanDir, "report.md"),
    });
    return 0;
  } catch (error) {
    if (jsonErrors) {
      const rejection =
        error instanceof SealedContractError ? error.rejection : undefined;
      const location = rejection?.location;
      printReceipt({
        status: "invalid",
        reason: rejection?.reason ?? "validation_failed",
        ...(location && publicLocations.has(location) ? { location } : {}),
      });
    }
    console.error(
      "scan contract validation failed: " + filesystemErrorMessage(error),
    );
    return 2;
  }
}
