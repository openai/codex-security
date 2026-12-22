import { execFileSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { dirname, join, resolve } from "node:path";

// Package only the explicitly selected source files. Lambda needs .mjs
// handlers and the runtime hosts do not need TypeScript tooling.
export function packageSources(
  output: string,
  name: string,
  root: string,
  files: string[],
) {
  mkdirSync(output, { recursive: true });
  const staging = mkdtempSync(resolve(output, ".stage-"));
  try {
    const modules = files.map((file) => {
      const target = file.replace(/\.mts$/, ".mjs");
      const source = readFileSync(join(root, file), "utf8");
      const code = stripTypeScriptTypes(source).replaceAll('.mts"', '.mjs"');
      mkdirSync(dirname(join(staging, target)), { recursive: true });
      writeFileSync(join(staging, target), code);
      return target;
    });
    execFileSync("zip", ["-q", "-X", "bundle.zip", ...modules], {
      cwd: staging,
    });
    const archive = join(output, name + ".zip");
    renameSync(join(staging, "bundle.zip"), archive);
    return archive;
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
}
