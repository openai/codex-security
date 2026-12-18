import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { builtinModules } from "node:module";
import {
  mkdir,
  mkdtemp,
  rm,
  readFile,
  readdir,
  writeFile,
} from "node:fs/promises";
import { join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { embedKanbanAssets } from "../src/kanban/ui/embed-assets.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));

export async function buildKanban(output = join(root, ".preview", "mcp")) {
  const library = join(resolve(output), "kanban");
  await mkdir(library, { recursive: true });
  await bundle(library, "index", "index.mjs", "esm");
  await declarations(library);
  await bundle(output, "intent-audit/offline-main", "intent-audit.cjs");
  return bundle(output, "main", "kanban.cjs");
}

async function declarations(output) {
  const tmp = await mkdtemp(join(tmpdir(), "kanban-types-"));
  try {
    execFileSync(
      process.execPath,
      [
        join(root, "node_modules/typescript/bin/tsc"),
        "-p",
        "tsconfig.kanban.json",
        "--outDir",
        tmp,
      ],
      { cwd: root, stdio: ["ignore", 2, 2] },
    );
    // Only the declaration closure of the public API belongs in the package.
    const names = ["index", "types", "codex-worker", "review-executor"];
    for (const name of names) {
      let src = await readFile(join(tmp, name + ".d.ts"), "utf8");
      for (const sibling of names)
        src = src.replaceAll(
          '"./' + sibling + '.ts"',
          '"./' + sibling + '.mjs"',
        );
      await writeFile(join(output, name + ".d.mts"), src);
    }
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
}

async function bundle(output, entry, filename, format = "cjs") {
  const cli = format === "cjs";
  const outfile = join(resolve(output), filename);
  const result = await build({
    absWorkingDir: root,
    entryPoints: ["src/kanban/" + entry + ".ts"],
    platform: "node",
    target: "node22.13",
    format,
    banner: cli
      ? undefined
      : {
          js: 'import { createRequire } from "node:module"; const require=createRequire(import.meta.url);',
        },
    bundle: true,
    plugins: [embedKanbanAssets],
    outfile,
    write: false,
    metafile: true,
    legalComments: "eof",
    minify: true,
    charset: "utf8",
  });
  // The file copied to workers (and into isolated jobs) must run by itself.
  for (const chunk of Object.values(result.metafile.outputs))
    for (const { external, path } of chunk.imports)
      if (
        external &&
        !path.startsWith("node:") &&
        !builtinModules.includes(path)
      )
        throw new Error("Unbundled runtime dependency: " + path);

  const packages = new Set();
  for (const input of Object.keys(result.metafile.inputs)) {
    const parts = resolve(root, input).split(sep);
    const idx = parts.lastIndexOf("node_modules");
    if (idx >= 0)
      packages.add(
        parts
          .slice(0, idx + (parts[idx + 1].startsWith("@") ? 3 : 2))
          .join(sep),
      );
  }
  const notices = new Map();
  for (const dir of packages) {
    const { name, version } = JSON.parse(
      await readFile(join(dir, "package.json"), "utf8"),
    );
    const files = (await readdir(dir))
      .filter((name) => /^(?:licen[sc]e|copying|notice)(?:$|[-.])/i.test(name))
      .sort();
    if (!files.length) throw new Error("Check license for " + name);
    notices.set(
      name + "@" + version,
      (
        await Promise.all(files.map((f) => readFile(join(dir, f), "utf8")))
      ).join("\n"),
    );
  }
  const license = [...notices.keys()]
    .sort()
    .map((k) => k + "\n" + notices.get(k).trim())
    .join("\n\n");
  await mkdir(output, { recursive: true });
  await writeFile(
    outfile,
    (cli ? "#!/usr/bin/env node\n" : "") +
      result.outputFiles[0].text +
      "\n/* " +
      license.replaceAll("*/", "* /") +
      " */\n",
    { mode: cli ? 0o755 : 0o644 },
  );
  return outfile;
}

if (
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  console.log(await buildKanban(process.argv[2]));
}
