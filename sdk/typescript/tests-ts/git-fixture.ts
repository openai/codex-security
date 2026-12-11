import { gitText, writeSource } from "./support/shell.js";

export function git(repository: string, ...args: string[]): string {
  return gitText(
    [
      "-c",
      "user.name=Fixture",
      "-c",
      "user.email=fixture@example.com",
      ...args,
    ],
    { cwd: repository },
  ).trim();
}

export function initGitFixture(
  repository: string,
  files: Record<string, string>,
): void {
  for (const [path, content] of Object.entries(files))
    writeSource(repository, path, content);
  git(repository, "init", "-q");
  git(repository, "-c", "core.autocrlf=false", "add", ".");
  git(repository, "commit", "-qm", "fixture");
}
