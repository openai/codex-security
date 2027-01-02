import { afterEach, expect, test } from "bun:test";
import { existsSync } from "node:fs";
import { gitFixtureEnv } from "./git-fixture.js";
import { gitText } from "./support/shell.js";
import { lstat, mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach, "multi pass snapshot ");

async function snapshot(
  source: string,
  metadata: string,
  ...race: [] | [string, string]
) {
  const identity = await lstat(source, { bigint: true });
  const preload = join(import.meta.dirname, "support/snapshot-race.ts");
  return Bun.spawnSync({
    cmd: [
      process.execPath,
      ...(race.length ? ["--preload", preload] : []),
      join(import.meta.dirname, "../src/multi-pass/snapshot.ts"),
      source,
      metadata,
      String(identity.dev),
      String(identity.ino),
      Bun.which("git")!,
      "40",
      ...race,
    ],
    cwd: metadata,
    env: gitFixtureEnv(),
  });
}

test("candidate export rejects redirected or changing files before updating the private index", async () => {
  const parent = await temporaryDirectory();
  const outside = join(parent, "outside");
  const metadata = join(parent, "metadata");
  const secret = "synthetic host secret";
  await mkdir(outside);
  await writeFile(join(outside, "target.txt"), secret + "\n");
  gitText(["init", "--quiet", "--bare", "--template=", metadata], {
    cwd: parent,
  });
  for (const kind of ["root", "directory", "file", "write"]) {
    const source = join(parent, kind);
    await mkdir(join(source, "nested"), { recursive: true });
    await writeFile(join(source, "nested", "target.txt"), "candidate\n");
    const result = await snapshot(source, metadata, kind, outside);
    expect(result.exitCode, kind).not.toBe(0);
    expect(result.stderr.toString(), kind).toMatch(
      /Candidate checkout changed|ELOOP/u,
    );
    expect(existsSync(join(metadata, "index")), kind).toBe(false);
  }
  // hash-object can write an unreachable blob even if a later check rejects the export.
  const objects = gitText(
    ["--git-dir=.", "cat-file", "--batch-all-objects", "--batch"],
    { cwd: metadata },
  );
  expect(objects).not.toContain(secret);
});

test("candidate export keeps Git modes for executables and symlinks represented as regular files", async () => {
  const source = await temporaryDirectory();
  const metadata = join(await temporaryDirectory(), ".git");
  const git = (...args: string[]) =>
    gitText(["--git-dir=" + metadata, "--work-tree=" + source, ...args], {
      cwd: source,
    });
  git("init", "--quiet", "--template=");
  git("config", "core.filemode", "false");
  git("config", "core.autocrlf", "false");
  git("config", "core.symlinks", "false");
  const path = join(source, "run.sh");
  await writeFile(path, "echo base\n", { mode: 0o644 });
  git("add", "--chmod=+x", "--", "run.sh");
  const link = join(source, "entry");
  await writeFile(link, "old.sh");
  const target = git("hash-object", "-w", "entry").trim();
  git("update-index", "--add", "--cacheinfo", "120000," + target + ",entry");
  await writeFile(link, "run.sh");
  await writeFile(path, "echo fixed\n");
  const result = await snapshot(source, metadata);
  expect(result.exitCode, result.stderr.toString()).toBe(0);
  expect(git("show", ":run.sh").trim()).toBe("echo fixed");
  expect(git("ls-files", "--stage", "--", "run.sh")).toStartWith("100755 ");
  expect(git("show", ":entry")).toBe("run.sh");
  expect(git("ls-files", "--stage", "--", "entry")).toStartWith("120000 ");
});
