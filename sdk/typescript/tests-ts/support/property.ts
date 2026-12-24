export const propertyOptions = (defaultRuns = 100) => ({
  seed: Number(process.env["CODEX_SECURITY_PROPERTY_SEED"] ?? 20260817),
  numRuns: Number(process.env["CODEX_SECURITY_PROPERTY_RUNS"] ?? defaultRuns),
  path: process.env["CODEX_SECURITY_PROPERTY_PATH"] ?? "",
});
