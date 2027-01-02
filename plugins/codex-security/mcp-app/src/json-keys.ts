export class DuplicateJsonKey extends SyntaxError {}

export function parseUniqueJson(
  source: string,
  reviver?: Parameters<typeof JSON.parse>[1],
): unknown {
  const value: unknown = JSON.parse(source, reviver);
  assertUniqueJsonKeys(source);
  return value;
}

/** Input syntax has already been validated. Skip values without buffering them. */
export function duplicateJsonKey(source: string): string | undefined {
  const objects: Set<string>[] = [];
  for (let i = 0; i < source.length; i++) {
    if (source[i] === "{") objects.push(new Set());
    else if (source[i] === "}") objects.pop();
    else if (source[i] === '"') {
      const start = i;
      // Values can be entire files. Skip to a quote and count only its
      // preceding escapes instead of visiting each payload character.
      for (;;) {
        i = source.indexOf('"', i + 1);
        if (i < 0) throw new SyntaxError("Unterminated JSON string.");
        let slash = i;
        while (source[slash - 1] === "\\") slash--;
        if ((i - slash) % 2 === 0) break;
      }
      const end = i + 1;
      while (i + 1 < source.length && /\s/u.test(source[i + 1]!)) i++;
      if (source[i + 1] !== ":") continue;
      const literal = source.slice(start + 1, end - 1);
      const key: string = literal.includes("\\")
        ? (JSON.parse(source.slice(start, end)) as string)
        : literal;
      const keys = objects.at(-1)!;
      if (keys.has(key)) return key;
      keys.add(key);
    }
  }
  return undefined;
}

export function assertUniqueJsonKeys(source: string, message?: string): void {
  const key = duplicateJsonKey(source);
  if (key !== undefined)
    throw new DuplicateJsonKey(
      message ?? `Duplicate JSON key ${JSON.stringify(key)}.`,
    );
}
