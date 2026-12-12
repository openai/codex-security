// Standalone source builds can still finalize and validate scans without
// the SDK. Full builds share the SDK export renderer and output safeguards.
export async function runArtifactExport(
  _options: Record<string, unknown>,
  _output: NodeJS.WriteStream,
): Promise<string | undefined> {
  throw new Error(
    "Findings and threat model exports require a build with the Codex Security SDK.",
  );
}
