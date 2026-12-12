const whitespace = /[\p{White_Space}\u001c-\u001f]+/gu;
const entityAmp = /&(?=(?:#[0-9]+|#[xX][0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]*);)/u;

/** Match the retained artifact projection's Python whitespace semantics. */
export function nonblank(value: string): boolean {
  return value.replace(whitespace, "").length > 0;
}

export function collapse(value: string): string {
  return value.replace(whitespace, " ").replace(/^ | $/gu, "");
}

// collapse() has reduced all whitespace to spaces. Match // or a dotted host
// with /, ? or #, and bare www links inside Markdown punctuation.
const urlTokens =
  /(?<![^ <>])(?:[^ <>]*\/\/|[^./ <>]*\.[^ <>]*[/?#])[^ <>]*|(?<![^ *_~(])www\.[^ <>]+/giu;
// Match Python's ASCII case folding. With /iu, [a-z] also matches ſ and K.
const urlLiteral =
  /(?<![a-z0-9])(?:https?:\/\/[^./?# <>]+\.|www\.)[^ <>]+|(?<=[a-z0-9])_+(?=[a-z0-9])|&/gi;
// Earlier footers left only intraword underscores literal, or escaped them all.
export const earlierUrlLiterals = [
  /(?<=[\p{L}\p{N}])_+(?=[\p{L}\p{N}])|&/gu,
  /&/gu,
];
const markdown = new RegExp(
  /(?<!`)`[^`\n]+`(?!`)|[\\`*_\[\]<>]/u.source + "|" + entityAmp.source,
  "gu",
);

/** Match report_projection._escape_markdown, including URL literals. */
function escapeMarkdown(value: string, pattern: RegExp): string {
  if (value.search(markdown) < 0) return value;
  const literal = new Uint8Array(value.length);
  for (const url of value.matchAll(urlTokens)) {
    for (const match of url[0].matchAll(pattern)) {
      const start = url.index + match.index;
      literal.fill(1, start, start + match[0].length);
    }
  }
  return value.replace(markdown, (match, offset: number) =>
    match.length > 1 || ("_&".includes(match) && literal[offset])
      ? match
      : "\\" + match,
  );
}

/** Match report_projection._path_text with ensure_ascii for quoted scope paths. */
export function pathLabel(value: string, ascii = false): string {
  const quoted =
    value.includes(",") ||
    value !== collapse(value) ||
    /[\u0000-\u001f]/u.test(value);
  // Model provenance uses ASCII literals. Reports preserve printable Unicode.
  const escape = (unit: string) =>
    "\\u" + unit.charCodeAt(0).toString(16).padStart(4, "0");
  return !quoted
    ? value
    : ascii
      ? JSON.stringify(value).replace(/[\u007f-\uffff]/g, escape)
      : JSON.stringify(value).replace(/[\p{C}\p{Z}]/gu, (char) =>
          char === " " ? char : char.split("").map(escape).join(""),
        );
}

export function codeFence(label: string, minimum = 3) {
  return "`".repeat(
    (label.match(/`+/gu) ?? []).reduce(
      (length, run) => Math.max(length, run.length + 1),
      minimum,
    ),
  );
}

export function pathText(value: string, ascii = true): string {
  const label = pathLabel(value, ascii);
  if (value === label && !entityAmp.test(value))
    return value.replace(/([\\`*_\[\]<>])/gu, "\\$1");

  const marker = codeFence(label, 1);
  const padding = label.startsWith("`") || label.endsWith("`") ? " " : "";
  return `${marker}${padding}${label}${padding}${marker}`;
}

/** Plain metadata remains text; authored single-backtick spans remain intact. */
export function text(
  value: unknown,
  fallback = "",
  urlPattern = urlLiteral,
): string {
  const candidate =
    typeof value === "string" && nonblank(value) ? value : fallback;
  const normalized = collapse(candidate);
  const protectedText =
    /^(?:#{1,6} |[-*+] |> |```|~~~|\p{Decimal_Number}+[.)] |\|)/u.test(
      normalized,
    )
      ? `Text: ${normalized}`
      : normalized;
  return escapeMarkdown(protectedText, urlPattern);
}
