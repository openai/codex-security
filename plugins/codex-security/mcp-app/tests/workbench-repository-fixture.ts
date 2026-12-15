import { execFileSync } from "node:child_process";
import type { TestContext } from "node:test";
import { createWorkbenchFixture } from "./workbench-command-fixture.ts";

export const gitPath = "/usr/bin/git";

export async function createRepositoryHistory(t: TestContext) {
  const fixture = await createWorkbenchFixture(t);
  const { command, request, targetPath, openDatabase } = fixture;
  const linked = targetPath + "-linked";
  const previous = process.env.CODEX_SECURITY_GIT;
  process.env.CODEX_SECURITY_GIT = gitPath;
  t.after(() => {
    if (previous === undefined) delete process.env.CODEX_SECURITY_GIT;
    else process.env.CODEX_SECURITY_GIT = previous;
  });
  function git(...args: string[]) {
    return execFileSync(gitPath, args, { cwd: targetPath, encoding: "utf8" });
  }
  git("init", "-q");
  git("add", "fixture.py");
  git(
    "-c",
    "user.name=Fixture",
    "-c",
    "user.email=fixture@example.invalid",
    "commit",
    "--no-gpg-sign",
    "-qm",
    "fixture",
  );
  git("worktree", "add", "--quiet", "--detach", linked);

  async function start(path: string, completedAt?: string): Promise<string> {
    const { deepScan } = await command("begin-deep-scan", {
      ...request,
      targetPath: path,
    });
    if (completedAt)
      openDatabase()
        .prepare(
          "UPDATE scans SET status='complete', completed_at=?, updated_at=? WHERE id=?",
        )
        .run(completedAt, completedAt, deepScan.scanId);
    return deepScan.scanId;
  }
  return { ...fixture, git, linked, start };
}
