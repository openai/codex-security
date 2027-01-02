import assert from "node:assert/strict";
import {
  mkdirSync,
  renameSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { bundledWorkbench } from "./support/commands.ts";
import {
  createLinkedHistory,
  gitPath,
} from "./workbench-repository-fixture.ts";

type Filters = Record<string, string | number | boolean>;

test(
  "repository history follows linked and missing checkouts on Linux",
  {
    skip: process.platform !== "linux",
  },
  async (t) => {
    const { compareScanList, state, openDatabase, targetPath, linked, start } =
      await createLinkedHistory(t);
    const alias = targetPath + "-alias";
    const subdir = join(targetPath, "src");
    symlinkSync(targetPath, alias);
    mkdirSync(subdir);

    // The completion sequence and the wall clock deliberately disagree.
    const main = await start(targetPath, "2099-02-01T00:00:00Z");
    const other = await start(linked, "2099-01-01T00:00:00Z");

    function list(payload: Filters, env = process.env) {
      return JSON.parse(
        bundledWorkbench(state, "list-scans", payload, { env }),
      );
    }
    function compare(repository: string, fields: Filters, ids: string[]) {
      return compareScanList(
        { repository, status: "complete", ...fields },
        ids,
      );
    }
    await compare(targetPath, {}, [other, main]);
    const invalidFilters: Filters[] = [
      { status: "completed" },
      { mode: "unknown" },
      { preferWorktree: "false" },
    ];
    for (const invalid of invalidFilters)
      assert.throws(() => list(invalid), /Invalid scan filters/);
    for (const limit of [0, 1.5, Number.MAX_SAFE_INTEGER + 1])
      assert.throws(() => list({ limit }), /positive integer/);
    assert.throws(() => list({ offset: -1 }), /non-negative integer/);
    await compare(targetPath, { limit: 100 }, [other, main]);
    await compare(alias, { preferWorktree: true, limit: 1 }, [main]);
    await compare(linked, { preferWorktree: true }, [other, main]);
    await compare(subdir, { preferWorktree: true }, [main, other]);

    const component = join(linked, "src");
    mkdirSync(component);
    writeFileSync(join(component, "file.ts"), "export {};");
    const nested = await start(component, "2099-03-01T00:00:00Z");
    await compare(subdir, { preferWorktree: true }, [nested]);

    renameSync(linked, linked + "-moved");
    const [missing] = await compare(linked, { preferWorktree: true }, [other]);
    assert.equal(missing.inCurrentWorktree, false);
    await compare(targetPath, { preferWorktree: true }, [main, other]);
    symlinkSync(targetPath, linked);
    await compare(targetPath, { preferWorktree: true }, [main, other]);
    const [sibling] = await compare(subdir, { preferWorktree: true }, [nested]);
    assert.equal(sibling.inCurrentWorktree, false);
    unlinkSync(linked);
    renameSync(linked + "-moved", linked);

    // A checkout can expose a real system executable through a local link.
    symlinkSync(gitPath, join(linked, "git"));
    const checkoutPath = list(
      { repository: targetPath },
      {
        ...process.env,
        CODEX_SECURITY_GIT: undefined,
        PATH: linked + ":/usr/bin",
      },
    );
    assert.deepEqual(
      new Set(
        checkoutPath.scans.map((scan: { scanId: string }) => scan.scanId),
      ),
      new Set([main, other]),
    );

    const db = openDatabase();
    // A legacy target can lack a saved checkout root. Never execute an
    // arbitrary PATH entry in this case, or hide unrelated Git history.
    db.prepare(
      "UPDATE security_targets SET git_checkout_root=NULL WHERE current_path=?",
    ).run(component);
    const legacy = (path: string) =>
      list(
        { repository: targetPath },
        { ...process.env, CODEX_SECURITY_GIT: undefined, PATH: path },
      );
    assert.deepEqual(legacy(linked + ":/usr/bin:/bin"), checkoutPath);
    assert.throws(() => legacy(linked), /Could not verify the checkout/);
    db.prepare(
      "UPDATE security_targets SET git_checkout_root=? WHERE current_path=?",
    ).run(linked, component);

    // Replacing the object store must not inherit the original Git generation.
    const objects = join(targetPath, ".git", "objects");
    renameSync(objects, objects + "-old");
    mkdirSync(objects);
    assert.throws(
      () => list({ repository: targetPath }),
      /Could not verify the checkout/,
    );
    assert.deepEqual(
      list({ repository: targetPath, skipUnverifiedRepository: true }),
      { scans: [] },
    );
    renameSync(objects + "-old", objects);

    // An offset with fractional seconds in another scope must not prevent
    // recovery of an unsequenced local completion.
    db.prepare("UPDATE scans SET completion_sequence=NULL WHERE id=?").run(
      main,
    );
    db.prepare(
      "UPDATE scans SET completed_at='2099-03-01T00:00:00+01:00:00.5' WHERE id=?",
    ).run(nested);
    await compare(targetPath, { limit: 1 }, [main]);
    db.prepare("UPDATE scans SET completed_at=updated_at WHERE id=?").run(
      nested,
    );
    db.prepare("UPDATE scans SET target_inode=target_inode+1 WHERE id=?").run(
      main,
    );
    assert.throws(
      () => list({ repository: targetPath }),
      /Could not verify the checkout/,
    );
    db.prepare(
      "UPDATE scans SET target_inode=target_inode-1, repository_generation='wrong' WHERE id=?",
    ).run(main);
    assert.throws(
      () => list({ repository: alias }),
      /Could not verify the checkout/,
    );
  },
);
