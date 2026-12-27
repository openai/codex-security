import { spawnSync } from "node:child_process";
import {
  constants,
  lstat,
  mkdir,
  mkdtemp,
  open,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = await mkdtemp(join(tmpdir(), "codex-security-validation-demo-"));
const target = join(root, "target");
const output = join(root, "scan");
await mkdir(target);
for (const name of ["app.mts", "validate.mts"]) {
  const source = new URL(name, import.meta.url);
  const selected = await lstat(source, { bigint: true });
  if (!selected.isFile() || selected.nlink !== 1n)
    throw new Error(`Expected a regular, single-link example file: ${name}`);

  const file = await open(
    source,
    constants.O_RDONLY |
      (constants.O_NOFOLLOW ?? 0) |
      (constants.O_NONBLOCK ?? 0),
  );
  try {
    const opened = await file.stat({ bigint: true });
    const current = await lstat(source, { bigint: true });
    // Windows can report different volume serial widths for paths and handles.
    if (
      !current.isFile() ||
      current.nlink !== 1n ||
      current.dev !== selected.dev ||
      current.ino !== selected.ino ||
      !opened.isFile() ||
      opened.nlink !== 1n ||
      (process.platform !== "win32" && opened.dev !== selected.dev) ||
      opened.ino !== selected.ino
    )
      throw new Error(`Example file changed while opening: ${name}`);
    await writeFile(join(target, name), await file.readFile());
  } finally {
    await file.close();
  }
}

const build = spawnSync(
  process.execPath,
  ["--run", "build:examples", "--", "--outDir", target],
  {
    cwd: fileURLToPath(new URL("../../sdk/typescript", import.meta.url)),
    stdio: "inherit",
  },
);
if (build.error) throw build.error;
if (build.status !== 0) process.exit(build.status ?? 1);

console.log(`Demo target: ${target}\nScan output: ${output}`);
const child = spawnSync(
  process.execPath,
  [
    fileURLToPath(
      new URL("../../sdk/typescript/bin/codex-security.mjs", import.meta.url),
    ),
    "scan",
    target,
    "--path",
    "app.mts",
    "--scan-prompt-file",
    fileURLToPath(new URL("scan.md", import.meta.url)),
    "--validation-prompt-file",
    fileURLToPath(new URL("validation.md", import.meta.url)),
    "--output-dir",
    output,
    "--headless",
    ...process.argv.slice(2),
  ],
  { stdio: "inherit" },
);
if (child.error) throw child.error;
process.exitCode = child.status ?? 1;
