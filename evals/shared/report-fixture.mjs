import { hash } from "node:crypto";

export function seal(findings, mode = "repository", scanId = "test") {
  const bytes = Buffer.from(
    JSON.stringify({
      documentType: "codex-security.findings",
      scanId,
      findings,
    }),
  );
  const path = "findings.json";
  const sha256 = hash("sha256", bytes);
  const manifest = {
    documentType: "codex-security.scan-manifest",
    scan: {
      id: scanId,
      status: "completed",
      mode,
      producer: { version: "test" },
      scope: { includePaths: ["."], excludePaths: [] },
      review: { deferredCount: 0, excludedPaths: [] },
      findingsRef: path,
      artifacts: [{ path, sha256 }],
    },
  };
  return [manifest, bytes];
}
