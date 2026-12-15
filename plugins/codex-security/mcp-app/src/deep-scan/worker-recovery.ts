import { join } from "node:path";

export function isMissingWorkerResult(
  error: Error,
  artifactDir: string,
): boolean {
  const diagnosed = error as NodeJS.ErrnoException;
  const original =
    (diagnosed.code === "artifact_tool_failed" ||
      diagnosed.code === "worker_error") &&
    error.cause instanceof Error
      ? (error.cause as NodeJS.ErrnoException)
      : diagnosed;
  return (
    original.code === "ENOENT" &&
    original.path === join(artifactDir, "result.json")
  );
}

export function standardScanCompletionContinuation(attempt: number): string {
  return [
    `Continue the existing Standard security scan after attempt ${attempt} ended without its semantic result.`,
    "Preserve completed source analysis and finish any remaining review before submitting complete:true with",
    "record_codex_security_scan_draft({ scanId, complete, scope?, threatModel?, findings, reviewState }).",
    "If source access or execution blocks the audit, save complete:false with the blocker in reviewState.deferred and stop.",
    "If the tool rejects the arguments, correct them and retry the same submission until it succeeds.",
    "Return immediately after the submission succeeds.",
  ].join("\n");
}
