import { hash } from "node:crypto";
import * as fs from "node:fs/promises";
import { join } from "node:path";
import { expect, test } from "bun:test";
import { writeHostArchive } from "../scripts/host-archive.mjs";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test.skipIf(process.platform !== "linux")(
  "host bundle replacement preserves previous files on failure and keeps their modes on success",
  async () => {
    await using source = await scopedTemporaryDirectory("host-source-");
    await using destination = await scopedTemporaryDirectory("host-output-");
    const output = join(destination.path, "host.tar.gz");
    const build = () => writeHostArchive(source.path, output, { version: 1 });
    await fs.mkdir(join(source.path, "bin"));
    await fs.writeFile(output, "old archive");
    await fs.chmod(output, 0o640);
    await fs.writeFile(output + ".sha256", "old checksum");

    // GNU tar opens its output before reporting a missing input.
    await expect(build()).rejects.toThrow();
    expect(await fs.readFile(output, "utf8")).toBe("old archive");
    await fs.mkdir(join(source.path, "cli"));
    await fs.mkdir(output + ".json");
    await expect(build()).rejects.toThrow(output + ".json");
    expect(await fs.readFile(output, "utf8")).toBe("old archive");
    expect(await fs.readFile(output + ".sha256", "utf8")).toBe("old checksum");

    await fs.rmdir(output + ".json");
    await build();
    const digest = hash("sha256", await fs.readFile(output));
    expect(await fs.readFile(output + ".sha256", "utf8")).toBe(
      `${digest}  host.tar.gz\n`,
    );
    expect((await fs.stat(output)).mode & 0o777).toBe(0o640);
    expect(await fs.readdir(destination.path)).toHaveLength(3);
  },
);

test.skipIf(process.platform !== "linux")(
  "host bundle checksums encode escaped filenames in GNU format",
  async () => {
    await using source = await scopedTemporaryDirectory("host-source-");
    await using destination = await scopedTemporaryDirectory("host-output-");
    await fs.mkdir(join(source.path, "bin"));
    await fs.mkdir(join(source.path, "cli"));
    const filename = "host \\n\n\r.tar.gz";
    const output = join(destination.path, filename);
    await writeHostArchive(source.path, output, { version: 1 });
    const digest = hash("sha256", await fs.readFile(output));
    const escaped = String.raw`host \\n\n\r.tar.gz`;
    expect(await fs.readFile(output + ".sha256", "utf8")).toBe(
      `\\${digest}  ${escaped}\n`,
    );
  },
);
