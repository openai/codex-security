import { copyFileSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";

const plugin = join(import.meta.dirname, "../..");
const { shippedExact } = JSON.parse(
  readFileSync(join(plugin, "plugin-files.json"), "utf8"),
);

// Keep the plugin layout so relative links work unchanged inside the skill.
for (const path of shippedExact) {
  if (!/^(references|schemas|examples|templates)\//.test(path)) continue;
  const copy = join(plugin, "skills/security-references/assets", path);
  mkdirSync(dirname(copy), { recursive: true });
  copyFileSync(join(plugin, path), copy);
}
