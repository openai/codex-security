export function shouldScheduleNativeSandboxTests(
  platform: NodeJS.Platform,
  environment: NodeJS.ProcessEnv,
): boolean {
  if (platform !== "win32") return true;
  const setting =
    environment["CODEX_SECURITY_TEST_WINDOWS_SANDBOX"]?.toLowerCase();
  if (setting === "1" || setting === "true") return true;
  if (setting === "0" || setting === "false") return false;
  return (
    environment["GITHUB_ACTIONS"] === "true" &&
    environment["RUNNER_ENVIRONMENT"] === "github-hosted"
  );
}
