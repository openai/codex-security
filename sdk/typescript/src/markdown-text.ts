// What can stand before a block: indentation, quotes and list markers.
const prefix = /(?:[ \t>]|[-+*][ \t]|\d+[.)][ \t])*/u.source;
const fence = /(?:`{3,}(?!.*`)|~{3})/u.source;
// The rest of a paragraph. A blank line or a fence ends it.
const paragraph = `(?:[^\\n]|\\n(?!${prefix}(?:$|${fence})))*`;
const skipped = [
  // A fenced block with the same indentation on all of its lines.
  /^(?<indent> *)(?<fence>(?<mark>[`~])\k<mark>{2,})(?!\k<mark>|(?<=`).*`).*\n(?:(?:[ \t\r]*|\k<indent>(?! *\k<fence>\k<mark>*[ \t\r]*$)(?=.*\S).*)\n)*\k<indent>\k<fence>\k<mark>*[ \t\r]*$/mu
    .source,
  // The end of any other fenced block depends on the list or quote around it.
  // Leave the rest of the text as it is.
  `^${prefix}${fence}[^]*`,
  // An indented block, which can be in a list or quote.
  `^${prefix}(?: {4}|\\t)${paragraph}`,
  // A code span on one line. It ends at an equally long run of backticks.
  /(?<ticks>`+)(?!`)(?:[^`\n]|(?!\k<ticks>(?!`))`+(?!`))*\k<ticks>(?!`)/u
    .source,
  // The end of a longer code span depends on the blocks around it as well.
  // Leave the rest of the paragraph as it is.
  `(?<run>\`+)(?!\`)(?=${paragraph}?(?<!\`)\\k<run>(?!\`))${paragraph}|\`+`,
  // An autolink. A mailbox can start just after inline code, and a URL can
  // contain escapes or whole code spans.
  /(?::\/\/|www\.|(?<=^|[\s`])[^\s`]+@)(?:\\.|[^\s`]|`[^\s`]+`)*/mu.source,
  // An escape, or an underscore inside a word.
  /\\.|[\p{L}\p{N}]_+(?=[\p{L}\p{N}])/u.source,
];
const pattern = new RegExp(`${skipped.join("|")}|_`, "gimu");

/** Keep names such as `__proto__` literal instead of showing them as bold. */
export const literalUnderscores = (value: string) =>
  value.replace(pattern, (token) => (token === "_" ? "\\_" : token));
