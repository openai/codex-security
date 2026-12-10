import { execFileSync } from "node:child_process";
import { hash } from "node:crypto";
import { accessSync, constants, lstatSync } from "node:fs";
import * as fs from "node:fs/promises";
import { basename, dirname, join } from "node:path";

export const shaFile = async (path) => hash("sha256", await fs.readFile(path));

export async function writeHostArchive(bundle, output, identity) {
  const metadata = `${JSON.stringify(identity, null, 2)}\n`;
  await fs.writeFile(join(bundle, "runtime.json"), metadata);
  await fs.mkdir(dirname(output), { recursive: true });
  const pending = await fs.mkdtemp(join(dirname(output), ".host-bundle-"));
  try {
    const archive = join(pending, "bundle.tar.gz");
    const args = ["--hard-dereference", "-czf", archive];
    execFileSync("tar", [...args, "bin", "cli", "runtime.json"], {
      cwd: bundle,
      stdio: "inherit",
    });
    const digest = await shaFile(archive);
    // GNU sha256sum marks escaped filenames with a backslash before the digest.
    const name = basename(output);
    const escaped = name
      .replaceAll("\\", "\\\\")
      .replaceAll("\n", "\\n")
      .replaceAll("\r", "\\r");
    const checksum = `${name === escaped ? "" : "\\"}${digest}  ${escaped}\n`;
    await fs.writeFile(`${archive}.sha256`, checksum);
    await fs.writeFile(`${archive}.json`, metadata);

    // Check every destination first, then replace the archive last.
    const suffixes = [".sha256", ".json", ""];
    for (const suffix of suffixes) {
      const target = output + suffix;
      const previous = lstatSync(target, { throwIfNoEntry: false });
      if (!previous) continue;
      if (!previous.isFile())
        throw new Error(`Expected a regular file at ${target}.`);
      accessSync(target, constants.W_OK);
      await fs.chmod(archive + suffix, previous.mode & 0o777);
    }
    for (const suffix of suffixes)
      await fs.rename(archive + suffix, output + suffix);
    return digest;
  } finally {
    await fs.rm(pending, { recursive: true, force: true });
  }
}
