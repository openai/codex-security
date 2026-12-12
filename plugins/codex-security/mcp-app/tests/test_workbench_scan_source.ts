import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, symlink, unlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import {
  createRepositoryHistory,
  gitPath,
} from "./workbench-repository-fixture.ts";

const { sourceForScan } = (await importSource(
  "src/workbench/scan-source.ts",
)) as typeof import("../src/workbench/scan-source.ts");

test(
  "excerpts use only the original Git objects in the registered scopes",
  { skip: process.platform !== "linux" },
  async (t) => {
    const { command, openDatabase, targetPath, scanRoot, git } =
      await createRepositoryHistory(t);
    await mkdir(join(targetPath, "src"));
    const chosen = "src/source.py";
    const sourcePath = join(targetPath, chosen);
    await writeFile(
      sourcePath,
      "\ufeff" + "雪".repeat(6000) + "\r\noriginal\rcontext\n",
      "utf16le",
    );
    await writeFile(join(targetPath, "other"), "secondary\n");
    git("add", "src", "other");
    git(
      "-c",
      "user.name=Fixture",
      "-c",
      "user.email=fixture@example.invalid",
      "commit",
      "--no-gpg-sign",
      "-qm",
      "source",
    );
    await mkdir(scanRoot, { mode: 0o700 });
    const { scanId } = await command("register-cli-scan", {
      scanDir: scanRoot,
      repository: targetPath,
      recipeJson: JSON.stringify({
        repository: targetPath,
        config: {},
        mode: "standard",
        target: { kind: "paths", paths: ["src", "other"] },
      }),
    });
    const oid = (path: string) =>
      execFileSync(gitPath, ["rev-parse", "HEAD:" + path], {
        cwd: targetPath,
        encoding: "utf8",
      }).trim();
    git("replace", oid(chosen), oid("other"));
    await writeFile(sourcePath, "current checkout");
    const db = openDatabase();
    const location = (path: string, line = 1, role: string | null = null) => ({
      path,
      role,
      startLine: line,
      endLine: line,
    });
    const source = sourceForScan(db, scanId)!;
    assert.equal(source.absolutePath(chosen), sourcePath);
    assert.equal(
      source.excerpt([location("other"), location(chosen, 2, "root_control")]),
      "2  original\n3  context",
    );
    assert.equal(source.excerpt([location("other")]), "1  secondary");
    assert.equal(source.excerpt([location("fixture.py")]), null);
    assert.equal(source.absolutePath("../escape"), undefined);
    await unlink(sourcePath);
    await symlink(scanRoot, sourcePath);
    assert.equal(source.absolutePath(chosen), undefined);
    assert.equal(source.excerpt([location(chosen, 2)]), null);

    db.prepare("UPDATE scans SET source_scopes_json = NULL WHERE id = ?").run(
      scanId,
    );
    assert.equal(
      sourceForScan(db, scanId)!.excerpt([location("other")]),
      undefined,
    );
    db.prepare(
      "UPDATE scans SET target_inode = target_inode+1 WHERE id = ?",
    ).run(scanId);
    assert.equal(sourceForScan(db, scanId)!.absolutePath("other"), undefined);
  },
);
