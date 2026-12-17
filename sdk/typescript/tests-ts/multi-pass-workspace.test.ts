import { afterEach, expect, spyOn, test } from "bun:test";
import { existsSync } from "node:fs";
import * as filesystem from "node:fs/promises";
import {
  mkdir,
  readFile,
  readdir,
  rename,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { dirname, join, sep } from "node:path";
import {
  CandidateExportError,
  snapshotSubmodules,
  type WorkspaceSource,
  withCheckout,
  withJudge,
} from "../src/multi-pass/workspace.js";
import { gitText } from "./support/shell.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } =
  createApiTestFixtures("multi pass role ");
afterEach(cleanup);

function git(cwd: string, ...args: string[]) {
  return gitText(
    ["-c", "user.name=Test", "-c", "user.email=test@example.invalid", ...args],
    {
      cwd,
      env: {
        ...process.env,
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_CONFIG_GLOBAL: "/dev/null",
      },
      stdio: ["ignore", "pipe", "pipe"],
    },
  ).trim();
}

async function fixture(
  format = "sha1",
  submodule = false,
): Promise<WorkspaceSource> {
  const repository = await temporaryDirectory();
  git(repository, "init", "-q", `--object-format=${format}`);
  await writeFile(join(repository, "target.txt"), "old\n\nanchor\n");
  git(repository, "add", ".");
  if (submodule)
    git(
      repository,
      "update-index",
      "--add",
      "--cacheinfo",
      "160000",
      "a".repeat(format === "sha1" ? 40 : 64),
      "dependency",
    );
  git(repository, "commit", "-qm", "base");
  return {
    repository,
    commit: git(repository, "rev-parse", "HEAD"),
    root: await temporaryDirectory(),
    git: Bun.which("git")!,
    environment: {
      ...process.env,
      GIT_INDEX_FILE: join(repository, ".git", "index"),
    },
    signal: new AbortController().signal,
  };
}

async function proposal(source: WorkspaceSource, text = "new") {
  return withCheckout(source, undefined, async (repo, capturePatch) => {
    await writeFile(join(repo, "target.txt"), text + "\n\nanchor\n");
    return capturePatch();
  });
}

test.each(["sha1", "sha256"])(
  "independent %s solvers preserve the caller's index and export canonical binary patches",
  async (format) => {
    const source = await fixture(format);
    const { repository } = source;
    const index = join(repository, ".git", "index");
    const before = await readFile(index);
    await writeFile(join(repository, "target.txt"), "local changes\n");
    const bytes = Buffer.from([0, 242, 25, 255]);
    const patch = await withCheckout(
      source,
      undefined,
      async (repo, capturePatch) => {
        expect(await readFile(join(repo, "target.txt"), "utf8")).toBe(
          "old\n\nanchor\n",
        );
        await writeFile(join(repo, "target.txt"), "new\n\nanchor\n");
        await writeFile(join(repo, "new file.bin"), bytes);
        const original = await capturePatch();
        git(repo, "config", "diff.noprefix", "true");
        git(repo, "config", "diff.context", "0");
        git(repo, "config", "diff.suppressBlankEmpty", "true");
        expect(await capturePatch()).toBe(original);
        return original;
      },
    );
    expect(patch).toContain("+new\n");
    expect(patch).toContain("GIT binary patch");
    const revision = await withCheckout(
      source,
      patch,
      async (repo, capturePatch) => {
        expect(await readFile(join(repo, "new file.bin"))).toEqual(bytes);
        await writeFile(join(repo, "target.txt"), "revised\n");
        return capturePatch();
      },
      "solver",
    );
    await withCheckout(source, revision, async (repo) => {
      expect(await readFile(join(repo, "target.txt"), "utf8")).toBe(
        "revised\n",
      );
      expect(await readFile(join(repo, "new file.bin"))).toEqual(bytes);
      expect(
        await readFile(join(dirname(repo), "candidate.patch"), "utf8"),
      ).toBe(revision);
    });
    expect(await readFile(index)).toEqual(before);
    expect(await readFile(join(repository, "target.txt"), "utf8")).toBe(
      "local changes\n",
    );
    expect(await readdir(source.root)).toEqual([]);
  },
);

test("patch capture ignores solver Git filters and index changes", async () => {
  const source = await fixture();
  const config = join(source.root, "empty.gitconfig");
  source.environment["GIT_CONFIG_GLOBAL"] = config;
  const patch = await withCheckout(
    source,
    undefined,
    async (repo, capturePatch) => {
      await writeFile(join(repo, "target.txt"), "staged\n");
      git(repo, "add", "target.txt");
      await writeFile(join(repo, "target.txt"), "final\n");
      await writeFile(join(repo, "new.txt"), "added\n");
      await writeFile(join(repo, ".gitattributes"), "*.txt filter=probe\n");
      git(repo, "config", "filter.probe.clean", "false");
      git(repo, "config", "filter.probe.required", "true");
      await writeFile(config, await readFile(join(repo, ".git", "config")));
      return capturePatch();
    },
  );
  await withCheckout(source, patch, async (repo) => {
    expect(git(repo, "show", ":target.txt")).toBe("final");
    expect(git(repo, "show", ":new.txt")).toBe("added");
  });
});

test("patch capture ignores Git metadata rewritten after its index is prepared", async () => {
  const source = await fixture();
  const patch = await withCheckout(
    source,
    undefined,
    async (repo, capturePatch) => {
      await writeFile(join(repo, "target.txt"), "changed\n");
      await writeFile(join(repo, ".gitattributes"), "*.txt filter=probe\n");
      const config =
        (await readFile(join(repo, ".git", "config"), "utf8")) +
        '\n[filter "probe"]\n\tclean = false\n\trequired = true\n';
      const original = filesystem.utimes;
      let rewrites = 0;
      // Deterministically model a surviving solver writing after capture has
      // initialized Git and restored its index, just before collecting edits.
      const rewrite = spyOn(filesystem, "utimes").mockImplementation(
        async (...args) => {
          await original(...args);
          expect(String(args[0])).not.toStartWith(dirname(repo) + sep);
          expect(await readdir(dirname(dirname(String(args[0]))))).toEqual([
            ".git",
          ]);
          await writeFile(join(repo, ".git", "config"), config);
          rewrites++;
        },
      );
      try {
        const result = await capturePatch();
        expect(rewrites).toBe(1);
        return result;
      } finally {
        rewrite.mockRestore();
      }
    },
  );
  expect(patch).toContain("+changed\n");
});

test("a late solver write cannot enter the shared review checkout", async () => {
  const source = { ...(await fixture()), cache: {} };
  await expect(
    withCheckout(
      source,
      undefined,
      async (repo, capturePatch) => {
        await writeFile(join(repo, "target.txt"), "candidate\n");
        const patch = await capturePatch();
        await writeFile(join(repo, "target.txt"), "late edit\n");
        return patch;
      },
      "solver",
      1,
    ),
  ).rejects.toThrow("Working files differ");
});

test.each([false, true])(
  "a stale writer cannot redirect host Git after export (sequential=%s)",
  async (sequential) => {
    const source = { ...(await fixture()), cache: {}, sequential };
    const patch = await withCheckout(
      source,
      undefined,
      async (repo, capture) => {
        await writeFile(join(repo, "target.txt"), "candidate\n");
        return capture();
      },
      "solver",
      1,
    );
    await expect(
      withCheckout(
        source,
        patch,
        async (repo, _, __, hostGit) => {
          const protectedDir = git(repo, "rev-parse", "--absolute-git-dir");
          expect(protectedDir).not.toStartWith(dirname(repo) + sep);
          // A surviving writer changes the Git pointer after verification.
          // Host operations must still use the private index and config.
          await writeFile(join(repo, ".git"), "gitdir: missing\n");
          expect(
            (await hostGit("rev-parse", "--absolute-git-dir")).trim(),
          ).toBe(protectedDir);
          await hostGit("reset", "--quiet", "--hard", source.commit);
          expect(await readFile(join(repo, "target.txt"), "utf8")).toBe(
            "old\n\nanchor\n",
          );
        },
        "reviewer",
        1,
      ),
    ).rejects.toThrow("Candidate Git metadata was replaced");
  },
);

test("a solver cannot redirect index updates into the original checkout", async () => {
  const source = await fixture();
  await writeFile(join(source.repository, "local.txt"), "local\n");
  await expect(
    withCheckout(source, undefined, async (repo, capturePatch) => {
      await rename(repo, repo + "-old");
      await symlink(
        source.repository,
        repo,
        process.platform === "win32" ? "junction" : "dir",
      );
      await capturePatch();
    }),
  ).rejects.toThrow("checkout directory was replaced");
  expect(git(source.repository, "status", "--porcelain")).toBe("?? local.txt");
});

test("patch capture does not follow a worktree replaced after its index is prepared", async () => {
  const source = await fixture();
  const outside = await temporaryDirectory();
  await writeFile(join(outside, "private.txt"), "synthetic host secret\n");
  const patch = withCheckout(source, undefined, async (repo, capturePatch) => {
    await writeFile(join(repo, "target.txt"), "changed\n");
    const original = filesystem.utimes;
    let replacements = 0;
    const replace = spyOn(filesystem, "utimes").mockImplementation(
      async (...args) => {
        await original(...args);
        await rename(repo, repo + "-previous");
        await symlink(
          outside,
          repo,
          process.platform === "win32" ? "junction" : "dir",
        );
        replacements++;
      },
    );
    try {
      const result = await capturePatch();
      expect(replacements).toBe(1);
      return result;
    } finally {
      replace.mockRestore();
    }
  });
  await expect(patch).rejects.toThrow("Candidate checkout changed");
  await expect(patch).rejects.not.toThrow("synthetic host secret");
});

test("overlapping reviews isolate build output and temporary tracked edits", async () => {
  const source = await fixture();
  const patch = await withCheckout(
    source,
    undefined,
    async (repo, capturePatch) => {
      await writeFile(join(repo, ".gitignore"), "*.log\n");
      await writeFile(join(repo, "target.txt"), "candidate\n");
      return capturePatch();
    },
  );
  await withCheckout(source, patch, async (first, _, tree) => {
    await writeFile(join(first, "build.log"), "running\n");
    await writeFile(join(first, "target.txt"), "temporary\n");
    // Finish another review while the first review's test is still running.
    await withCheckout(source, patch, async (second, _, otherTree) => {
      expect(otherTree).toBe(tree);
      expect(await readFile(join(second, "target.txt"), "utf8")).toBe(
        "candidate\n",
      );
      expect(existsSync(join(second, "build.log"))).toBe(false);
    });
    await writeFile(join(first, "target.txt"), "candidate\n");
  });
  await withJudge(source, { abcd: patch }, async (_, entries) => {
    expect(existsSync(join(entries["abcd"]!.path, "build.log"))).toBe(false);
  });
});

test("sequential reviewers see the exact candidate without earlier build output", async () => {
  const source = await fixture();
  source.sequential = true;
  source.cache = {};
  const patch = await withCheckout(
    source,
    undefined,
    async (repo, capturePatch) => {
      await writeFile(join(repo, ".gitignore"), "*.log\n");
      await writeFile(join(repo, "target.txt"), "candidate\n");
      return capturePatch();
    },
  );
  let first = "";
  await withCheckout(source, patch, async (repo) => {
    first = repo;
    await writeFile(join(repo, "build.log"), "temporary");
  });
  await withCheckout(source, patch, async (repo) => {
    expect(repo).toBe(first);
    expect(existsSync(join(repo, "build.log"))).toBe(false);
    expect(await readFile(join(repo, "target.txt"), "utf8")).toBe(
      "candidate\n",
    );
  });
  await writeFile(join(first, "target.txt"), "late edit\n");
  await expect(
    withCheckout(source, patch, async () => {
      throw new Error("Reviewer saw unverified edits");
    }),
  ).rejects.toThrow("Working files differ");
});

test("ignored judge build outputs cannot reach the next round", async () => {
  const source = await fixture();
  await writeFile(join(source.repository, ".gitignore"), "*.log\n");
  git(source.repository, "add", ".gitignore");
  git(source.repository, "commit", "-qm", "ignore test logs");
  source.commit = git(source.repository, "rev-parse", "HEAD");
  source.cache = {};
  const patches = { abcd: await proposal(source) };
  await withJudge(source, patches, async (directory, entries) => {
    await writeFile(join(directory, "repo", "test.log"), "baseline");
    await writeFile(join(entries["abcd"]!.path, "test.log"), "candidate");
  });
  await expect(
    withJudge(source, patches, async (directory, entries) => {
      expect(existsSync(join(directory, "repo", "test.log"))).toBe(false);
      expect(existsSync(join(entries["abcd"]!.path, "test.log"))).toBe(false);
      await writeFile(join(entries["abcd"]!.path, "extra.txt"), "unexpected");
    }),
  ).rejects.toThrow("Unexpected untracked files");
});

test("judge can inspect independent pinned trees without writing the index", async () => {
  const source = await fixture();
  const [first, second] = await Promise.all([
    proposal(source, "first"),
    proposal(source, "second"),
  ]);
  const patches = { abcd: first, "1000": second, cafe: first };
  await withJudge(source, patches, async (directory, entries) => {
    expect(entries["cafe"]!.path).not.toBe(entries["abcd"]!.path);
    expect(entries["cafe"]!.tree).toBe(entries["abcd"]!.tree);
    expect(entries["1000"]!.tree).not.toBe(entries["abcd"]!.tree);
    expect(git(join(directory, "repo"), "rev-parse", "HEAD")).toBe(
      source.commit,
    );
    for (const [id, patch] of Object.entries(patches)) {
      const entry = entries[id]!;
      expect(await readFile(entry.patch_path, "utf8")).toBe(patch);
      expect(entry.tree).toBe(git(entry.path, "write-tree"));
      expect(entry.inspection_command).not.toContain(entry.tree);
      const lock = join(
        git(entry.path, "rev-parse", "--absolute-git-dir"),
        "index.lock",
      );
      await writeFile(lock, "");
      const output = git(
        directory,
        ...entry.inspection_command.split(" ").slice(1),
      );
      await unlink(lock);
      expect(output.split(/\r?\n/u)).toContain(
        `MULTI_PASS_PATCH_TREE ${id} ${entry.tree}`,
      );
      expect(output).toContain("target.txt");
    }
  });
  expect(await readdir(source.root)).toEqual([]);
});

test("sequential judge can inspect independent pinned trees without writing the index", async () => {
  const source = await fixture();
  source.sequential = true;
  const [first, second] = await Promise.all([
    proposal(source, "first"),
    proposal(source, "second"),
  ]);
  const patches = { abcd: first, "1000": second, cafe: first };
  await withJudge(source, patches, async (directory, entries) => {
    const repo = join(directory, "repo");
    expect(git(repo, "status", "--porcelain")).toBe("");
    expect(await readFile(join(repo, "target.txt"), "utf8")).toBe(
      "old\n\nanchor\n",
    );
    expect(entries["cafe"]!.patch_path).not.toBe(entries["abcd"]!.patch_path);
    expect(entries["cafe"]!.tree).toBe(entries["abcd"]!.tree);
    expect(entries["1000"]!.tree).not.toBe(entries["abcd"]!.tree);
    expect(git(join(directory, "repo"), "rev-parse", "HEAD")).toBe(
      source.commit,
    );
    for (const [id, patch] of Object.entries(patches)) {
      const entry = entries[id]!;
      expect(await readFile(entry.patch_path, "utf8")).toBe(patch);
      expect(entry.tree).toBe(git(repo, "rev-parse", entry.commit + "^{tree}"));
      expect(git(repo, "rev-parse", entry.commit + "^")).toBe(source.commit);
      expect(git(repo, "show", entry.commit + ":target.txt")).toBe(
        (id === "1000" ? "second" : "first") + "\n\nanchor",
      );
      expect(entry.inspection_command).not.toContain(entry.tree);
      const lock = join(
        git(repo, "rev-parse", "--absolute-git-dir"),
        "index.lock",
      );
      await writeFile(lock, "");
      const output = git(
        directory,
        ...entry.inspection_command.split(" ").slice(1),
      );
      await unlink(lock);
      expect(output.split(/\r?\n/u)).toContain(
        `MULTI_PASS_PATCH_TREE ${id} ${entry.tree}`,
      );
      expect(output).toContain("target.txt");
    }
  });
  expect(await readdir(source.root)).toEqual([]);
});

test.each(["patch", "tracked", "untracked", "staged"])(
  "reject %s changes during review and clean up",
  async (change) => {
    const source = await fixture();
    const patch = await proposal(source);
    await expect(
      withCheckout(source, patch, async (repo) => {
        const path =
          change === "patch"
            ? join(dirname(repo), "candidate.patch")
            : join(repo, change === "untracked" ? "extra.txt" : "target.txt");
        await writeFile(path, "tampered\n");
        if (change === "staged") git(repo, "add", "target.txt");
      }),
    ).rejects.toThrow(
      /patch file changed|Working files|untracked files|Staged candidate tree/u,
    );
    expect(await readdir(source.root)).toEqual([]);
  },
);

test.each(["missing", "empty"])(
  "uninitialized submodules permit patching with a %s directory",
  async (directory) => {
    const source = await fixture("sha1", true);
    if (directory === "empty")
      await mkdir(join(source.repository, "dependency"));
    source.submodules = await snapshotSubmodules(
      source.repository,
      git(source.repository, "ls-tree", "-r", "-z", source.commit),
      source.signal,
    );
    expect(await proposal(source)).toContain("+new\n");
  },
);

test("submodule source is available without Git metadata and cannot be edited or replaced", async () => {
  const source = await fixture("sha1", true);
  const dependency = join(source.repository, "dependency");
  await mkdir(join(dependency, ".git"), { recursive: true });
  await writeFile(join(dependency, "source.txt"), "dependency\n");
  await expect(
    withCheckout(source, undefined, async (repo, capturePatch) => {
      expect(existsSync(join(repo, "dependency", ".git"))).toBe(false);
      const path = join(repo, "dependency", "source.txt");
      expect(await readFile(path, "utf8")).toBe("dependency\n");
      await writeFile(path, "changed\n");
      await capturePatch();
    }),
  ).rejects.toThrow(CandidateExportError);
  await expect(
    withCheckout(source, undefined, async (repo, capturePatch) => {
      await mkdir(join(repo, "dependency", ".git"));
      await capturePatch();
    }),
  ).rejects.toThrow(CandidateExportError);
  const patch = await proposal(source);
  await expect(
    withJudge(source, { "0001": patch }, async (_directory, entries) => {
      await writeFile(
        join(entries["0001"]!.path, "dependency", "extra.txt"),
        "extra\n",
      );
    }),
  ).rejects.toThrow("Submodule contents changed");
  expect(await readFile(join(dependency, "source.txt"), "utf8")).toBe(
    "dependency\n",
  );
});

test("reconstructed candidates preserve submodule checks and separate copies of identical patches", async () => {
  const source = await fixture("sha256", true);
  const dependency = join(source.repository, "dependency");
  await mkdir(dependency);
  await writeFile(join(dependency, "source.txt"), "dependency\n");
  const patch = await proposal(source);
  await withCheckout(source, patch, async (repo) => {
    expect(await readFile(join(repo, "dependency", "source.txt"), "utf8")).toBe(
      "dependency\n",
    );
  });
  await expect(
    withJudge(source, { abcd: patch, "1000": patch }, async (_, entries) => {
      const a = entries["abcd"]!;
      const b = entries["1000"]!;
      expect(a.path).not.toBe(b.path);
      expect(a.tree).toBe(b.tree);
      await writeFile(join(a.path, "dependency", "source.txt"), "changed\n");
      expect(
        await readFile(join(b.path, "dependency", "source.txt"), "utf8"),
      ).toBe("dependency\n");
    }),
  ).rejects.toThrow("Submodule contents changed");
});

test("identical candidates have independent diff files on the same submodule baseline", async () => {
  const source = await fixture("sha256", true);
  source.sequential = true;
  const dependency = join(source.repository, "dependency");
  await mkdir(dependency);
  await writeFile(join(dependency, "source.txt"), "dependency\n");
  const patch = await proposal(source);
  await withCheckout(source, patch, async (repo) => {
    expect(await readFile(join(repo, "dependency", "source.txt"), "utf8")).toBe(
      "dependency\n",
    );
  });
  await expect(
    withJudge(source, { abcd: patch, "1000": patch }, async (_, entries) => {
      const a = entries["abcd"]!;
      const b = entries["1000"]!;
      expect(a.tree).toBe(b.tree);
      await writeFile(a.patch_path, "changed");
      expect(await readFile(b.patch_path, "utf8")).toBe(patch);
    }),
  ).rejects.toThrow("Candidate patch file changed");
});

test("do not copy a linked submodule from another directory", async () => {
  const source = await fixture("sha1", true);
  const outside = await temporaryDirectory();
  await symlink(
    outside,
    join(source.repository, "dependency"),
    process.platform === "win32" ? "junction" : "dir",
  );
  await expect(proposal(source)).rejects.toThrow(
    "Linked or replaced submodule",
  );
  expect(await readdir(source.root)).toEqual([]);
});

test("do not export nested Git checkouts as source changes", async () => {
  const source = await fixture();
  const capture = withCheckout(
    source,
    undefined,
    async (repo, capturePatch) => {
      const nested = join(repo, "nested");
      await mkdir(nested);
      git(nested, "init", "-q");
      git(nested, "commit", "--allow-empty", "-qm", "nested");
      await capturePatch();
    },
  );
  await expect(capture).rejects.toThrow(CandidateExportError);
  await expect(capture).rejects.toThrow(
    "cannot export nested Git repositories",
  );
  // The error is sent to the solver for correction.
  await expect(capture).rejects.not.toThrow("function copyDirectory(");
});
