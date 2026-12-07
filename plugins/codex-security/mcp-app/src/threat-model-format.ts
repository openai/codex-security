const whitespace = /[\p{White_Space}\u001c-\u001f]+/gu;
const entity = /&(?:#[0-9]+|#[xX][0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]*);/u;
const entityAmp = new RegExp(`(?=${entity.source})&`, "u");
const entityEnd = new RegExp(entity.source + "$", "u");

/** Match the retained artifact projection's Python whitespace semantics. */
export function nonblank(value: string): boolean {
  return value.replace(whitespace, "").length > 0;
}

function collapse(value: string): string {
  return value.replace(whitespace, " ").replace(/^ | $/gu, "");
}

// collapse() has reduced all whitespace to spaces. Match // or a dotted host
// with /, ? or #, and bare www links inside Markdown punctuation.
const urlTokens =
  /(?<![^ <>])(?:[^ <>]*\/\/|[^./ <>]*\.[^ <>]*[/?#])[^ <>]*|(?<![^ *_~(])www\.[^ <>]+/giu;
const webLink =
  /(?:(?<![a-z])https?:\/\/|(?<![^ ("'])www\.)[a-z0-9.:\u0080-\uffff-]+[/?#][^ <>\\`*\[\]|"]+/i;
const emphasisUnderscore = /(?<![A-Za-z0-9])_|_(?![A-Za-z0-9])/gu;
const inlineCode = /(?<!`)`[^`\n]+`(?!`)/u;
const punctuation = /[\\`*_\[\]<>]/u;
const literals = new RegExp(
  `(${emphasisUnderscore.source})|${punctuation.source}|${entityAmp.source}`,
  "g",
);
// ASCII case folding keeps the web link scheme and host in sync with Python.
const markdown = new RegExp(
  `${inlineCode.source}|(${webLink.source})|${literals.source}`,
  "gi",
);
const linkLabel = new RegExp(
  ":(?=//)|(?<=www)\\.|[_~@]|" + entityAmp.source,
  "gi",
);

function splitLinkSuffix(token: string, quoted: boolean) {
  let extra = 0;
  for (const char of token) {
    if (char === ")") extra++;
    if (char === "(") extra--;
  }
  let end = token.length;
  while (
    ".,:;!?".includes(token[end - 1]!) ||
    (token[end - 1] === ")" && extra > 0)
  ) {
    if (token[end - 1] === ")") extra--;
    end--;
  }
  if (token[end] === ";" && entityEnd.test(token.slice(0, end + 1))) end++;
  if (quoted && token[end - 1] === "'") end--;
  return [token.slice(0, end), token.slice(end)] as const;
}

/** Match report_projection._escape_markdown, including bare web link handling. */
function escapeMarkdown(value: string): string {
  if (!punctuation.test(value) && !entityAmp.test(value)) return value;
  const inUrl = new Uint8Array(value.length);
  for (const match of value.matchAll(urlTokens)) {
    inUrl.fill(1, match.index, match.index + match[0].length);
  }
  function literal(char: string, emphasis: string | undefined, offset: number) {
    return (char === "&" || char === "_") &&
      emphasis === undefined &&
      inUrl[offset]
      ? char
      : "\\" + char;
  }
  return value.replace(markdown, (match, link, emphasis, offset: number) => {
    if (link !== undefined) {
      const next = value[offset + match.length];
      if (next && !' <>"'.includes(next))
        return match.replace(literals, (char, marker, index: number) =>
          literal(char, marker, offset + index),
        );
      if (
        match.search(emphasisUnderscore) === -1 &&
        !(match.includes("_") && entity.test(match))
      )
        return match;
      const [url, suffix] = splitLinkSuffix(match, value[offset - 1] === "'");
      const label = url.replace(linkLabel, "\\$&");
      const target = /^www\./iu.test(url) ? "http://" + url : url;
      return `[${label}](<${target.replaceAll("&", "&amp;")}>)${suffix}`;
    }
    return match.length > 1 ? match : literal(match, emphasis, offset);
  });
}

/** Match report_projection._path_text with ensure_ascii for quoted scope paths. */
export function pathText(value: string): string {
  const quoted =
    value.includes(",") ||
    value !== collapse(value) ||
    /[\u0000-\u001f]/u.test(value);
  if (!quoted && !entityAmp.test(value))
    return value.replace(/([\\`*_\[\]<>])/gu, "\\$1");

  // Escape UTF-16 units so quoted paths do not depend on Unicode versions.
  const label = quoted
    ? JSON.stringify(value).replace(
        /[\u007f-\uffff]/g,
        (unit) => `\\u${unit.charCodeAt(0).toString(16).padStart(4, "0")}`,
      )
    : value;
  const marker = "`".repeat(
    (label.match(/`+/gu) ?? []).reduce(
      (length, run) => Math.max(length, run.length + 1),
      1,
    ),
  );
  const padding = label.startsWith("`") || label.endsWith("`") ? " " : "";
  return `${marker}${padding}${label}${padding}${marker}`;
}

/** Plain metadata remains text; authored single-backtick spans remain intact. */
export function text(value: unknown, fallback = ""): string {
  const candidate =
    typeof value === "string" && nonblank(value) ? value : fallback;
  const normalized = collapse(candidate);
  const protectedText =
    /^(?:#{1,6} |[-*+] |> |```|~~~|\p{Decimal_Number}+[.)] |\|)/u.test(
      normalized,
    )
      ? `Text: ${normalized}`
      : normalized;
  return escapeMarkdown(protectedText);
}
