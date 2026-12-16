import { afterEach, expect, test } from "bun:test";
import { existsSync } from "node:fs";
import { lstat, mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { snapshotProgram } from "../src/multi-pass/snapshot.js";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures(
  "multi pass snapshot ",
);
afterEach(cleanup);

test.each(["root", "directory", "file"])(
  "snapshot rejects a %s redirected between selection and opening",
  async (kind) => {
    const source = join(await temporaryDirectory(), "source");
    await mkdir(source);
    const outside = await temporaryDirectory();
    const parent = await temporaryDirectory();
    const destination = join(parent, "snapshot");
    await mkdir(join(source, "nested"));
    await writeFile(join(source, "nested", "target.txt"), "candidate\n");
    await writeFile(join(outside, "target.txt"), "synthetic host secret\n");
    const identity = await lstat(source, { bigint: true });
    // Inject the rename at the real process/FS boundary, without timing a
    // background loop. The copy must reject it before reading outside data.
    const replace = `
const raceFs = require("node:fs");
const racePath = require("node:path");
const raceKind = ${JSON.stringify(kind)};
const raceOutside = ${JSON.stringify(outside)};
const raceSource = ${JSON.stringify(source)};
const originalChdir = process.chdir;
process.chdir = function (name) {
  if ((raceKind === "root" && name === raceSource) ||
      (raceKind === "directory" && name === "nested")) {
    raceFs.renameSync(name, name + "-original");
    raceFs.symlinkSync(raceOutside, name, process.platform === "win32" ? "junction" : "dir");
  }
  return originalChdir.call(process, name);
};
const originalOpen = raceFs.openSync;
raceFs.openSync = function (name, ...args) {
  if (raceKind === "file" && name === "target.txt") {
    raceFs.renameSync(name, name + "-original");
    raceFs.symlinkSync(racePath.join(raceOutside, "target.txt"), name, "file");
  }
  return originalOpen.call(this, name, ...args);
};
`;
    const result = Bun.spawnSync({
      cmd: [
        process.execPath,
        "-e",
        replace + snapshotProgram,
        source,
        destination,
        String(identity.dev),
        String(identity.ino),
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
