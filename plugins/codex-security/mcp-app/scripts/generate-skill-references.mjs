import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, posix } from "node:path";
import { format } from "prettier";

const plugin = join(import.meta.dirname, "../..");
const read = (path) => readFileSync(join(plugin, path), "utf8");
const manifest = "plugin-files.json";
const contract = JSON.parse(read(manifest));
const generated =
  /^skills\/[^/]+\/references\/(shared|skills|schemas|examples|templates)\//;
const sources = new Set(
  contract.shippedExact.filter((path) => !generated.test(path)),
);
const copies = new Map();

// The distribution contract lists regular files. Follow local links, inline
// paths and JSON Schema references using only the declared source files.
function collect(root, path, text) {
  const links =
    /\]\(([^\s)#?]+)|`([\w./-]+\.(?:md|json))`|codex-security:\/\/(schemas\/[\w./-]+\.json)/g;
  for (const [, link, code, schema] of text.matchAll(links)) {
    if (link?.includes(":")) continue;
    const target = schema
      ? posix.join(root, schema)
      : posix.join(posix.dirname(path), link ?? code);
    if (
      !target.startsWith(root) ||
      !generated.test(target) ||
      copies.has(target)
    )
      continue;
    const source = target
      .slice(root.length)
      .replace(/^shared\//, "references/");
    // Code spans also name scan outputs such as report.md and findings.json.
    if (!sources.has(source)) {
      if (code) continue;
      throw new Error(`Missing skill reference in ${path}: ${source}`);
    }

    let contents = read(source);
    if (source.startsWith("skills/")) {
      // Peer guides move three levels deeper under skills/<name>/references/.
      contents = contents.replace(
        /(\]\(|`)(shared|schemas)\//g,
        "$1../../../$2/",
      );
    } else if (source === "templates/skill-runtime/scans.md") {
      contents = contents.replaceAll(
        "<plugin_dir>/references/",
        "../../shared/",
      );
    }
    copies.set(target, contents);
    collect(root, target, contents);
  }
}

for (const path of sources) {
  if (path.startsWith("skills/") && path.endsWith(".md")) {
    const root = path.split("/").slice(0, 2).join("/") + "/references/";
    collect(root, path, read(path));
  }
}

contract.shippedExact = [...sources, ...copies.keys()].sort();
copies.set(
  manifest,
  await format(JSON.stringify(contract), { parser: "json" }),
);
for (const [path, contents] of copies) {
  if (process.argv.includes("--check")) {
    if (read(path) !== contents) {
      throw new Error(
        `Stale ${path}. Run node plugins/codex-security/mcp-app/scripts/generate-skill-references.mjs`,
      );
    }
  } else {
    const file = join(plugin, path);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, contents);
  }
}
