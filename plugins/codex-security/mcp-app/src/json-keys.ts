/** Input syntax has already been validated. Skip values without buffering them. */
export function assertUniqueJsonKeys(source: string): void {
  const objects: Set<string>[] = [];
  for (let i = 0; i < source.length; i++) {
    if (source[i] === "{") objects.push(new Set());
    else if (source[i] === "}") objects.pop();
    else if (source[i] === '"') {
      const start = i;
      while (++i < source.length && source[i] !== '"') {
        if (source[i] === "\\") i++;
      }
      const end = i + 1;
      while (i + 1 < source.length && /\s/u.test(source[i + 1]!)) i++;
      if (source[i + 1] !== ":") continue;
      const key = JSON.parse(source.slice(start, end)) as string;
      const keys = objects.at(-1)!;
      if (keys.has(key))
        throw new SyntaxError(`Duplicate JSON key ${JSON.stringify(key)}.`);
      keys.add(key);
    }
  }
}
