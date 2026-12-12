/** Call after parsing. Strings followed by a colon are member names.
 * Keep this check dependency-free for single-file SDK and plugin bundles. */
export function assertUniqueJsonKeys(source: string): void {
  const objects: Set<string>[] = [];
  for (const [token, colon] of source.matchAll(
    /"(?:[^"\\]|\\.)*"(\s*:)?|[{}]/gu,
  )) {
    if (token === "{") objects.push(new Set());
    else if (token === "}") objects.pop();
    else if (colon) {
      const key: string = JSON.parse(token.slice(0, -colon.length));
      const keys = objects.at(-1)!;
      if (keys.has(key))
        throw new SyntaxError(`Duplicate JSON key ${JSON.stringify(key)}.`);
      keys.add(key);
    }
  }
}
