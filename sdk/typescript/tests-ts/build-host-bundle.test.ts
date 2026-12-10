import { hash } from "node:crypto";
import * as fs from "node:fs/promises";
import { join } from "node:path";
import { expect, test } from "bun:test";
import { writeHostArchive } from "../scripts/host-archive.mjs";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test.skipIf(process.platform !== "linux")(
  "host bundle replacement preserves previous files on failure and writes checksums with the final name",
  async () => {
    await using source = await scopedTemporaryDirectory("host-source-");
    await using destination = await scopedTemporaryDirectory("host-output-");
    const output = join(destination.path, "host.tar.gz");
    const build = (path = output) =>
      writeHostArchive(source.path, path, { version: 1 });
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

    const special = join(destination.path, "host \\n\n\r.tar.gz");
    const checksum = await build(special);
    const escaped = String.raw`host \\n\n\r.tar.gz`;
    expect(await fs.readFile(special + ".sha256", "utf8")).toBe(
      `\\${checksum}  ${escaped}\n`,
    );
  },
);
