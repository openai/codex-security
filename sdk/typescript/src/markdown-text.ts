// What can stand before a block: indentation, quotes and list markers.
const prefix = /(?:[ \t>]|[-+*][ \t]|\d+[.)][ \t])*/u.source;
// A code span on one line. It ends at an equally long run of backticks.
const code =
  /(?<ticks>`+)(?!`)(?:[^`\n]|(?!\k<ticks>(?!`))`+(?!`))*\k<ticks>(?!`)/u
    .source;
// An HTML tag, but not a URL or mailbox in angle brackets.
const tag = /<(?:[/!?]|[a-z](?![^\s<>]*(?::\/\/|@)))/u.source;
const text = `\\\\[^\\n]|(?!${tag})[^\\\\\`\\n]|\\\\$`;
const target = /(?<!\\)(?:\]\([^)`\n]*|(?:\]\(|<)[^\s`]*)/u.source;
// A line without HTML that closes all of its backticks and has none in a link
// target.
const closed = `(?:${text}|(?=\`)(?<!${target})${code.replaceAll("ticks", "run")})*$`;
// The first two lines of a table. Code cannot continue in the next cell.
const table = /[^\n]*\n(?=[^\n]*\|)[ \t>]*[|:-][-:| \t]*$/mu.source;
const skipped = [
  // A fenced block with the same indentation on all of its lines.
  /^(?<indent> *)(?<fence>(?<mark>[`~])\k<mark>{2,})(?!\k<mark>|(?<=`).*`).*\n(?:(?:[ \t\r]*|\k<indent>(?! *\k<fence>\k<mark>*[ \t\r]*$)(?=.*\S).*)\n)*\k<indent>\k<fence>\k<mark>*[ \t\r]*$/mu
    .source,
  // After any other fence or line, the end of the code depends on the text
  // around it. Leave the rest as it is.
  `^(?:${prefix}~{3}|${table}|(?!${closed}))[^]*`,
  // An indented block, which can be in a list or quote.
  `^${prefix}(?: {4}|\\t).*`,
  code,
  // An autolink. A mailbox can start just after inline code, and a URL can
  // contain escapes or whole code spans.
  /(?::\/\/|www\.|(?<=^|[\s`])[^\s`]+@)(?:\\.|[^\s`]|`[^\s`]+`)*/mu.source,
  // An escape, or an underscore inside a word.
  /\\.|[\p{L}\p{N}]_+(?=[\p{L}\p{N}])/u.source,
];
const pattern = new RegExp(`${skipped.join("|")}|_`, "gimu");
// A link definition. Its label has to stay the same as in the links.
const definition = new RegExp(
  `^${prefix}\\[(?:\\\\[^]|[^\\[\\]\\\\])+\\]:`,
  "mu",
);

/** Keep names such as `__proto__` literal instead of showing them as bold. */
export const literalUnderscores = (value: string) =>
  definition.test(value)
    ? value
    : value.replace(pattern, (token) => (token === "_" ? "\\_" : token));
