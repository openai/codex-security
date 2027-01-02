import { gitFixtureEnv } from "./support/git-fixture.mjs";
import { execFileSync } from "node:child_process";
import { chmod } from "node:fs/promises";
import { join } from "node:path";
import type { TestContext } from "node:test";
import { replaceEnvironment } from "./support/environment.ts";
import {
  createWorkbenchFixture,
  writePrivateFile,
} from "./workbench-command-fixture.ts";

export const gitPath = "/usr/bin/git";

export async function createRepositoryHistory(t: TestContext) {
  const fixture = await createWorkbenchFixture(t);
  const { command, request, targetPath, openDatabase } = fixture;
  t.after(replaceEnvironment({ CODEX_SECURITY_GIT: gitPath }));
  function git(...args: string[]) {
    return execFileSync(gitPath, args, {
      cwd: targetPath,
      encoding: "utf8",
      env: gitFixtureEnv(),
    });
  }
  function commit(...args: string[]) {
    git(
      "-c",
      "user.name=Fixture",
      "-c",
      "user.email=fixture@example.invalid",
      "commit",
      "--no-gpg-sign",
      ...args,
    );
  }
  git("init", "-q");
  git("add", "fixture.py");
  commit("-qm", "fixture");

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
  return { ...fixture, git, commit, start };
}

// Earlier Node workbenches sorted a/x before a.txt in Git inventories.
export async function legacyCheckout(t: TestContext, nested: boolean) {
  const fixture = await createRepositoryHistory(t);
  const repo = join(fixture.targetPath, "nested");
  fixture.git("init", "-q", repo);
  await chmod(repo, 0o700);
  const sibling = join(repo, "a.txt");
  const file = join(repo, "a/x");
  await writePrivateFile(file, "before\n");
  await writePrivateFile(sibling, "sibling\n");
  const hash = nested
    ? "8233072d94f84378157ec653b8ef504064919168b86dd5310997aa067457a73d"
    : "4df038724fb04322ce9718457cce682d5dfc3fd0b7249d7fbbfaaaa12b63a341";
  const request = {
    ...fixture.request,
    targetPath: nested ? fixture.targetPath : repo,
  };
  const legacy = "codex-security-snapshot/v1:sha256:" + hash;
  return { ...fixture, request, repo, file, sibling, legacy };
}

export async function createLinkedHistory(t: TestContext) {
  const fixture = await createRepositoryHistory(t);
  const linked = fixture.targetPath + "-linked";
  fixture.git("worktree", "add", "--quiet", "--detach", linked);
  return { ...fixture, linked };
}

export async function createRemediationHistory(
  t: TestContext,
  occurrenceId: string,
  rootCause: string | { summary: string },
) {
  const fixture = await createRepositoryHistory(t);
  const time = "2026-01-01T00:00:00Z";
  const scanId = await fixture.start(fixture.targetPath, time);
  const db = fixture.openDatabase();
  db.prepare(
    `INSERT INTO findings(id,fingerprint,rule_id,identity_anchor,created_at,updated_at)
     VALUES ('test','key','rule','anchor',?,?)`,
  ).run(time, time);
  db.prepare(
    `INSERT INTO finding_occurrences
     (id,finding_id,scan_id,title,summary,severity,confidence,remediation,details_json,created_at)
     VALUES (?,'test',?,'title','summary','high','high','fix',?,?)`,
  ).run(occurrenceId, scanId, JSON.stringify({ rootCause }), time);
  const scan = db
    .prepare("SELECT scan_dir,target_revision FROM scans WHERE id=?")
    .get(scanId)!;
  return {
    ...fixture,
    cliDb: db,
    scanId,
    scanDir: String(scan.scan_dir),
    baseRevision: String(scan.target_revision),
  };
}
