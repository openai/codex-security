import { spawnSync } from "node:child_process";
import * as fs from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

async function readExample(base) {
  const name = base + ".mts";
  const source = new URL(name, import.meta.url);
  const lookup = () => fs.lstat(source, { bigint: true });
  const regular = (stat) => stat.isFile() && stat.nlink === 1n;
  const selected = await lookup();
  if (!regular(selected) || selected.ino === 0n)
    throw new Error(
      `Expected an identifiable regular, single-link example file: ${name}`,
    );

  const { O_RDONLY, O_NOFOLLOW = 0, O_NONBLOCK = 0 } = fs.constants;
  const file = await fs.open(source, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  try {
    const opened = await file.stat({ bigint: true });
    const current = await lookup();
    // Windows can report different volume serial widths for paths and handles.
    if (
      !regular(opened) ||
      !regular(current) ||
      current.dev !== selected.dev ||
      current.ino !== selected.ino ||
      opened.ino !== selected.ino ||
      (process.platform !== "win32" && opened.dev !== selected.dev)
    )
      throw new Error(`Example file changed while opening: ${name}`);
    // Generate JavaScript from the exact bytes reviewed. The SDK build
    // would reopen the originals and include other .mts files beside them.
    const bytes = await file.readFile();
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return { base, bytes, script: stripTypeScriptTypes(text) };
  } finally {
    await file.close();
  }
}

const files = await Promise.all(["app", "validate"].map(readExample));
const root = await fs.mkdtemp(
  join(tmpdir(), "codex-security-validation-demo-"),
);
const target = join(root, "target");
const output = join(root, "scan");
await fs.mkdir(target);
for (const { base, bytes, script } of files) {
  await fs.writeFile(join(target, base + ".mts"), bytes);
  await fs.writeFile(join(target, base + ".mjs"), script);
}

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
