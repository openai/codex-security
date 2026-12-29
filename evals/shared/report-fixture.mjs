import { createHash } from "node:crypto";

export function seal(findings, mode = "repository") {
  const bytes = Buffer.from(
    JSON.stringify({
      documentType: "codex-security.findings",
      scanId: "test",
      findings,
    }),
  );
  const path = "findings.json";
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  const manifest = {
    documentType: "codex-security.scan-manifest",
    scan: {
      id: "test",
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
