import { parseUniqueJson } from "./json-keys.js";

// Allow repeated native profiles while keeping YAML's expansion guard.
const maxAliasCount = 10_000;

/** Schema validation needs a tree. Check shared objects without expanding them. */
export function checkProjectConfigGraph(input: unknown, yaml = false) {
  const active = new Set<object>();
  const references = new Map<object, number>();
  function visit(value: unknown) {
    if (value === null || typeof value !== "object" || references.has(value))
      return;
    if (active.has(value))
      throw new Error("Project configuration contains a cycle.");
    active.add(value);
    for (const child of Object.values(value)) visit(child);
    active.delete(value);
    references.set(value, 0);
  }
  visit(input);
  if (!yaml || input === null || typeof input !== "object") return;
  // YAML assigns empty collections zero expansion cost. Count paths to each
  // shared object, visiting parents before children, even for an empty leaf.
  references.set(input, 1);
  for (const parent of [...references.keys()].reverse()) {
    for (const child of Object.values(parent)) {
      if (child === null || typeof child !== "object") continue;
      const count = references.get(child)! + references.get(parent)!;
      if (count > maxAliasCount)
        throw new Error(
          "Excessive YAML alias expansion in project configuration.",
        );
      references.set(child, count);
    }
  }
}

export async function parseProjectConfigData(
  text: string,
  extension: string,
): Promise<unknown> {
  if (extension === ".json")
    return parseUniqueJson(text.replace(/^\uFEFF/u, ""));
  const { isAlias, isScalar, parseDocument, visit } = await import("yaml");
  const document = parseDocument(text, { prettyErrors: false });
  if (document.errors.length) throw document.errors[0];
  // YAML checks key equality before resolving aliases and converting scalar
  // keys to JavaScript property names. Check the resulting names as well.
  let aliases = false;
  visit(document, {
    Alias() {
      aliases = true;
    },
    Map(_key, map) {
      const names = new Set<string>();
      for (const pair of map.items) {
        const key = isAlias(pair.key) ? pair.key.resolve(document) : pair.key;
        if (!isScalar(key))
          throw new Error("Project configuration keys must be scalars.");
        // YAML 1.1 permits multiple merge directives in one mapping.
        if (typeof key.value === "symbol") continue;
        const name = String(key.value ?? "");
        if (names.has(name))
          throw new Error(`Map keys must be unique: ${JSON.stringify(name)}.`);
        names.add(name);
      }
    },
  });
  const value: unknown = document.toJS({ maxAliasCount });
  if (aliases) checkProjectConfigGraph(value, true);
  return value;
}
