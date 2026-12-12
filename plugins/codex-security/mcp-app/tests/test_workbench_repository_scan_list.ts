import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, renameSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { bundledMcpUrl } from "./import-module.ts";
import {
  createRepositoryHistory,
  gitPath,
} from "./workbench-repository-fixture.ts";

const helper = fileURLToPath(bundledMcpUrl("helpers"));
type Filters = Record<string, string | number | boolean>;

test(
  "Linux repository history matches Python across linked and missing checkouts",
  {
    skip: process.platform !== "linux",
  },
  async (t) => {
    const { command, state, openDatabase, targetPath, linked, start } =
      await createRepositoryHistory(t);
    const alias = targetPath + "-alias";
    const subdir = join(targetPath, "src");
    symlinkSync(targetPath, alias);
    mkdirSync(subdir);

    // The completion sequence and the wall clock deliberately disagree.
    const main = await start(targetPath, "2099-02-01T00:00:00Z");
    const other = await start(linked, "2099-01-01T00:00:00Z");

    function list(payload: Filters, env = process.env) {
      return JSON.parse(
        execFileSync(process.execPath, [helper, "list-scans"], {
          input: JSON.stringify({ stateDirectory: state, payload }),
          encoding: "utf8",
          env,
        }),
      );
    }
    async function compare(repository: string, fields: Filters, ids: string[]) {
      const filters = { repository, status: "complete", ...fields };
      const result = list(filters);
      assert.deepEqual(result, await command("list-scans", filters));
      assert.deepEqual(
        result.scans.map((scan: { scanId: string }) => scan.scanId),
        ids,
      );
    }
    await compare(targetPath, {}, [other, main]);
    await compare(alias, { preferWorktree: true, limit: 1 }, [main]);
    await compare(linked, { preferWorktree: true }, [other, main]);
    await compare(subdir, { preferWorktree: true }, [main, other]);
    renameSync(linked, linked + "-moved");
    await compare(linked, { preferWorktree: true }, [other]);
    await compare(targetPath, { preferWorktree: true }, [main, other]);
    renameSync(linked + "-moved", linked);

    const component = join(linked, "src");
    mkdirSync(component);
    writeFileSync(join(component, "file.py"), "pass");
    const nested = await start(component, "2099-03-01T00:00:00Z");
    await compare(subdir, { preferWorktree: true }, [nested]);

    // A checkout can expose a real system executable through a local link.
    symlinkSync(gitPath, join(linked, "git"));
    assert.deepEqual(
      list(
        { repository: targetPath },
        {
          ...process.env,
          CODEX_SECURITY_GIT: undefined,
          PATH: linked + ":/usr/bin",
        },
      ),
      { requiresPython: true },
    );

    // Replacing the object store must not inherit the original Git generation.
    const objects = join(targetPath, ".git", "objects");
    renameSync(objects, objects + "-old");
    mkdirSync(objects);
    assert.deepEqual(list({ repository: targetPath }), {
      requiresPython: true,
    });
    renameSync(objects + "-old", objects);

    const db = openDatabase();
    // A recorded migration can still need repair. A legacy completion in
    // another scope can defer ordering of an otherwise ordinary local scan.
    db.prepare("UPDATE scans SET completion_sequence=NULL WHERE id=?").run(
      main,
    );
    db.prepare(
      "UPDATE scans SET completed_at='2099-03-01T00:00:00+01:00:00.5' WHERE id=?",
    ).run(nested);
    assert.deepEqual(
      list({ repository: targetPath, status: "complete", limit: 1 }),
      { requiresPython: true },
    );
    db.prepare("UPDATE scans SET completed_at=updated_at WHERE id=?").run(
      nested,
    );
    db.prepare("UPDATE scans SET target_inode=target_inode+1 WHERE id=?").run(
      main,
    );
    assert.deepEqual(list({ repository: targetPath }), {
      requiresPython: true,
    });
    db.prepare(
      "UPDATE scans SET target_inode=target_inode-1, repository_generation='wrong' WHERE id=?",
    ).run(main);
    assert.deepEqual(list({ repository: alias }), { requiresPython: true });
  },
);
