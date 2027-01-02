import { readFileSync } from "node:fs";
import sources from "./asset-list.json" with { type: "json" };

// Used when running from source. The release build embeds these same files.
const root = new URL("../../../", import.meta.url);
const paths = new Map(Object.entries(sources));
const cache = new Map<string, string>();
export function asset(name: string): string | undefined {
  const path = paths.get(name);
  if (!path) return;
  if (!cache.has(name))
    cache.set(name, readFileSync(new URL(path, root), "utf8"));
  return cache.get(name);
}
