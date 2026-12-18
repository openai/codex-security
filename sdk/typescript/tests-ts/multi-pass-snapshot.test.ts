import { afterEach, expect, test } from "bun:test";
import { existsSync } from "node:fs";
import { gitText } from "./support/shell.js";
import { lstat, mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "multi pass snapshot ",
);
afterEach(cleanup);

test.each(["root", "directory", "file", "write"])(
  "candidate export rejects changes during a checked read (%s)",
  async (kind) => {
    const source = join(await temporaryDirectory(), "source");
    await mkdir(source);
    const outside = await temporaryDirectory();
    const parent = await temporaryDirectory();
    const destination = join(parent, "metadata");
    gitText(["init", "--quiet", "--bare", "--template=", destination], {
      cwd: parent,
    });
    await mkdir(join(source, "nested"));
    await writeFile(join(source, "nested", "target.txt"), "candidate\n");
    await writeFile(join(outside, "target.txt"), "synthetic host secret\n");
    const identity = await lstat(source, { bigint: true });
    const result = Bun.spawnSync({
      cmd: [
        process.execPath,
        "--preload",
        join(import.meta.dirname, "support/snapshot-race.ts"),
        join(import.meta.dirname, "../src/multi-pass/snapshot.ts"),
        source,
        destination,
        String(identity.dev),
        String(identity.ino),
        Bun.which("git")!,
        "40",
        kind,
        outside,
      ],
      cwd: parent,
    });
    expect(result.exitCode).not.toBe(0);
    expect(new TextDecoder().decode(result.stderr)).toMatch(
      /Candidate checkout changed|ELOOP/u,
    );
    expect(existsSync(join(destination, "target.txt"))).toBe(false);
    expect(existsSync(join(destination, "nested", "target.txt"))).toBe(false);
  },
);
