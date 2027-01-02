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
import { pathToFileURL } from "node:url";
import {
  CandidateExportError,
  snapshotSubmodules,
  type WorkspaceSource,
  withCheckout,
  withJudge,
} from "../src/multi-pass/workspace.js";
import { git } from "./git-fixture.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach, "multi pass role ");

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

async function reviewCachedAndFresh(
  source: WorkspaceSource,
  edit: (repo: string) => Promise<void>,
  review: (repo: string) => Promise<void>,
) {
  source.cache = {};
  const patch = await withCheckout(
    source,
    undefined,
    async (repo, capture) => {
      await edit(repo);
      return capture();
    },
    "solver",
    1,
  );
  for (const cache of [source.cache, {}])
    await withCheckout({ ...source, cache }, patch, review, "reviewer", 1);
  return patch;
}

test("solvers, reviewers and judges can read the history of a shallow clone", async () => {
  const source = await fixture();
  git(source.repository, "commit", "--allow-empty", "-qm", "latest");
  const clone = join(await temporaryDirectory(), "clone");
  git(
    source.root,
    "clone",
    "-q",
    "--depth=1",
    pathToFileURL(source.repository).href,
    clone,
  );
  source.repository = clone;
  source.commit = git(clone, "rev-parse", "HEAD");
  const checkHistory = async (repo: string) => {
    expect(git(repo, "log", "--format=%s")).toBe("latest");
  };
  await reviewCachedAndFresh(
    { ...source },
    async (repo) => {
      await checkHistory(repo);
      await writeFile(join(repo, "target.txt"), "new");
    },
    checkHistory,
  );
  const linked = join(dirname(clone), "linked");
  git(clone, "worktree", "add", "--quiet", "--detach", linked);
  const cached = { ...source, cache: {} };
  await withCheckout(
    cached,
    undefined,
    async (repo, capture) => {
      await checkHistory(repo);
      expect(await capture()).toBe("");
    },
    "solver",
    1,
  );
  for (const workspace of [cached, { ...source, repository: linked }])
    await withJudge(workspace, {}, async (directory, _patches, base) => {
      const [, ...command] = base.inspection_command.split(" ");
      expect(git(directory, ...command)).toBe(
        `MULTI_PASS_PATCH_TREE base ${base.tree}`,
      );
    });
});

test.each(["symlink", "dangling symlink", "hard link", "directory"])(
  "rejects a %s as the shallow file before running a worker",
  async (kind) => {
    const source = await fixture();
    const shallow = join(source.repository, ".git", "shallow");
    const target = join(source.repository, "target.txt");
    if (kind === "directory") await mkdir(shallow);
    else if (kind === "hard link") await filesystem.link(target, shallow);
    else
      await symlink(kind === "symlink" ? target : "missing", shallow, "file");

    await expect(
      withCheckout(source, undefined, async () => {
        throw new Error("Worker unexpectedly started");
      }),
    ).rejects.toThrow(/regular, single-link Git shallow file/);
  },
);

test("rejects a shallow file rewritten during the read", async () => {
  const source = await fixture();
  const shallow = join(source.repository, ".git", "shallow");
  await writeFile(shallow, source.commit + "\n");
  const read = filesystem.readFile;
  using _hook = spyOn(filesystem, "readFile").mockImplementationOnce((async (
    ...args: Parameters<typeof read>
  ) => {
    const bytes = await read(...args);
    await writeFile(shallow, "");
    return bytes;
  }) as typeof read);
  await expect(proposal(source)).rejects.toThrow(
    /single-link Git shallow file/,
  );
});

test("LF and CRLF edits give cached and fresh reviewers the configured CRLF files", async () => {
  const source = await fixture();
  const { repository } = source;
  const write = (root: string, name: string, text: string) =>
    writeFile(join(root, "src", name), text);
  await mkdir(join(repository, "src"));
  await writeFile(
    join(repository, ".gitattributes"),
    "/src/*.txt text eol=crlf\n",
  );
  await write(repository, "lf.txt", "old\r\n");
  await write(repository, "crlf.txt", "old\r\n");
  await write(repository, "other.txt", "same\r\n");
  git(repository, "add", ".");
  git(repository, "commit", "-qm", "Pin line endings");
  source.commit = git(repository, "rev-parse", "HEAD");
  const patch = await reviewCachedAndFresh(
    source,
    async (repo) => {
      await write(repo, "lf.txt", "fixed-lf\n");
      await write(repo, "crlf.txt", "fixed-crlf\r\n");
      await write(repo, "other.txt", "same\n");
    },
    async (repo) => {
      const read = (name: string) => readFile(join(repo, "src", name), "utf8");
      expect(await read("lf.txt")).toBe("fixed-lf\r\n");
      expect(await read("crlf.txt")).toBe("fixed-crlf\r\n");
      expect(await read("other.txt")).toBe("same\r\n");
    },
  );
  expect(patch).toContain("+fixed-lf\n");
  expect(patch).toContain("+fixed-crlf\n");
  expect(patch).not.toContain("other.txt");
});

test("changing checkout attributes also refreshes files absent from the patch", async () => {
  await reviewCachedAndFresh(
    await fixture(),
    (repo) =>
      writeFile(join(repo, ".gitattributes"), "target.txt text eol=crlf\n"),
    async (repo) => {
      expect(await readFile(join(repo, "target.txt"), "utf8")).toBe(
        "old\r\n\r\nanchor\r\n",
      );
    },
  );
});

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

test("edits to source files in other encodings keep their bytes and stay readable to reviewers", async () => {
  const source = await fixture();
  const name =
    process.platform === "win32" ? "src/reçu [1].php" : "src/reçu [1]\x01.php";
  const php = (value: string) =>
    Buffer.from(
      `<?php\n// Requ\xeate\nfunction id($id) {\n  return ${value};\n}\n`,
      "latin1",
    );
  await mkdir(join(source.repository, "src"));
  await writeFile(join(source.repository, name), php("$id"));
  await writeFile(
    join(source.repository, ".gitattributes"),
    "*.php diff=php\n*.txt diff=exact-bytes\n",
  );
  git(source.repository, "add", ".");
  git(source.repository, "commit", "-qm", "Add a Latin-1 file");
  source.commit = git(source.repository, "rev-parse", "HEAD");

  const patch = await reviewCachedAndFresh(
    source,
    async (repo) => {
      await writeFile(join(repo, name), php("(int) $id"));
      await writeFile(join(repo, "target.txt"), "reçu\n");
    },
    async (repo) => {
      expect(await readFile(join(repo, name))).toEqual(php("(int) $id"));
      expect(git(repo, "diff", "HEAD")).toContain("+  return (int) $id;");
    },
  );
  expect(patch.match(/^GIT binary patch$/gmu)).toHaveLength(1);
  expect(patch).toContain("+reçu\n");
});

test("checking a changed index never writes through linked Git attributes", async () => {
  const source = await fixture();
  const patch = await proposal(source);
  const outside = join(source.root, "outside");
  await writeFile(outside, "unchanged");
  await expect(
    withCheckout(source, patch, async (repo) => {
      const info = join(repo, ".git", "info");
      await mkdir(info, { recursive: true });
      await filesystem.link(outside, join(info, "attributes"));
      await writeFile(join(repo, "target.txt"), Buffer.from([0x81, 0x0a]));
      git(repo, "add", ".");
    }),
  ).rejects.toThrow(/utf-8/iu);
  expect(await readFile(outside, "utf8")).toBe("unchanged");
});

// Model a surviving solver writing just after Git restores the private index.
async function captureDuringRewrite(
  capturePatch: () => Promise<string>,
  rewrite: (index: string) => Promise<void>,
) {
  const original = filesystem.utimes;
  let changed = false;
  using _hook = spyOn(filesystem, "utimes").mockImplementationOnce(
    async (...args) => {
      await original(...args);
      await rewrite(String(args[0]));
      changed = true;
    },
  );
  try {
    return await capturePatch();
  } finally {
    expect(changed).toBe(true);
  }
}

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
      return captureDuringRewrite(capturePatch, async (index) => {
        expect(index).not.toStartWith(dirname(repo) + sep);
        await writeFile(join(repo, ".git", "config"), config);
      });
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
    return captureDuringRewrite(capturePatch, async () => {
      await rename(repo, repo + "-previous");
      await symlink(
        outside,
        repo,
        process.platform === "win32" ? "junction" : "dir",
      );
    });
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
});

test("ignored judge build outputs cannot reach the next round", async () => {
  const source = await fixture();
  await writeFile(join(source.repository, ".gitignore"), "*.log\n");
  git(source.repository, "add", ".gitignore");
  git(source.repository, "commit", "-qm", "ignore test logs");
  source.commit = git(source.repository, "rev-parse", "HEAD");
  source.cache = {};
  const patches = { abcd: await proposal(source) };
  // A no-patch report alongside a proposal needs a separate base checkout.
  const judge = (run: (base: string, candidate: string) => Promise<void>) =>
    withJudge(
      source,
      patches,
      (directory, entries) =>
        run(join(directory, "repo"), entries["abcd"]!.path),
      { abcd: 1 },
      true,
    );
  await judge(async (base, candidate) => {
    expect(await readFile(join(base, "target.txt"), "utf8")).toBe(
      "old\n\nanchor\n",
    );
    expect(await readFile(join(candidate, "target.txt"), "utf8")).toBe(
      "new\n\nanchor\n",
    );
    await writeFile(join(base, "test.log"), "baseline");
    await writeFile(join(candidate, "test.log"), "candidate");
  });
  await judge(async (base, candidate) => {
    expect(existsSync(join(base, "test.log"))).toBe(false);
    expect(existsSync(join(candidate, "test.log"))).toBe(false);
  });
  await expect(
    judge((_, candidate) =>
      writeFile(join(candidate, "extra.txt"), "unexpected"),
    ),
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
      const lock = join(entry.path, ".git", "index.lock");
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

test.each([
  ["patch", "../candidate.patch", "Candidate patch file changed"],
  ["tracked", "target.txt", "Working files differ"],
  ["untracked", "extra.txt", "Unexpected untracked files"],
  ["staged", "target.txt", "Staged candidate tree changed"],
])(
  "reject %s changes during review and clean up",
  async (change, file, reason) => {
    const source = await fixture();
    const patch = await proposal(source);
    await expect(
      withCheckout(source, patch, async (repo) => {
        const path = join(repo, file);
        await writeFile(path, "tampered\n");
        if (change === "staged") {
          git(repo, "add", file);
          await writeFile(path, "new\n\nanchor\n");
        }
      }),
    ).rejects.toThrow(reason);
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
