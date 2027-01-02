export function propertyOptions(defaultRuns = 100) {
  const numRuns = Number(
    process.env["CODEX_SECURITY_PROPERTY_RUNS"] ?? defaultRuns,
  );
  if (!Number.isSafeInteger(numRuns) || numRuns < 1)
    throw new Error("CODEX_SECURITY_PROPERTY_RUNS must be a positive integer");
  return {
    seed: Number(process.env["CODEX_SECURITY_PROPERTY_SEED"] ?? 20260817),
    numRuns,
    path: process.env["CODEX_SECURITY_PROPERTY_PATH"] ?? "",
  };
}
