interface Location {
  path: string;
  startLine: number;
  endLine?: number | null;
}

/** Verify locations and verbatim snippets against the same fixture lines. */
export function sourceEvidence(
  files: Record<string, string>,
  normalize: (path: string) => string | undefined,
) {
  const sources = new Map<string | undefined, string[]>();
  for (const [path, text] of Object.entries(files)) {
    const lines = text.replaceAll("\r\n", "\n").split("\n");
    lines.length = text.trimEnd().split("\n").length;
    sources.set(normalize(path), lines);
  }

  function validRange({ path, startLine, endLine }: Location) {
    const end = endLine ?? startLine;
    return (
      Number.isInteger(startLine) &&
      Number.isInteger(end) &&
      startLine > 0 &&
      end >= startLine &&
      end <= (sources.get(normalize(path))?.length ?? 0)
    );
  }

  function inspect<T extends Location & { code?: string }>(entry: T) {
    const code = (entry.code ?? "")
      .replaceAll("\r\n", "\n")
      .replace(/\n$/u, "");
    const range = {
      ...entry,
      endLine: entry.startLine + code.split("\n").length - 1,
    };
    const lines = sources.get(normalize(entry.path));
    const verified =
      Boolean(code.trim()) &&
      validRange(range) &&
      code === lines?.slice(entry.startLine - 1, range.endLine).join("\n");
    return { range, verified };
  }

  return { validRange, inspect };
}
