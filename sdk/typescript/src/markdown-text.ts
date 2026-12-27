const skipped = [
  // A fenced block with the same indentation on all of its lines.
  /^(?<indent> *)(?<fence>(?<mark>[`~])\k<mark>{2,})(?!\k<mark>|(?<=`).*`).*\n(?:(?:[ \t\r]*|\k<indent>(?! *\k<fence>\k<mark>*[ \t\r]*$)(?=.*\S).*)\n)*\k<indent>\k<fence>\k<mark>*[ \t\r]*$/mu
    .source,
  // The end of any other fenced block depends on the list or quote around it.
  // Leave the rest of the text as it is.
  /^(?:[ \t>]|[-+*][ \t]|\d+[.)][ \t])*(?:`{3,}(?!.*`)|~{3})[^]*/mu.source,
  // An indented block, which can be in a list or quote.
  /^(?:[ \t>]|[-+*][ \t]|\d+[.)][ \t])*(?: {4}|\t).*/mu.source,
  // A code span. It ends at an equally long run of backticks in the same block.
  /(?<ticks>`+)(?!`)(?:[^`\n]|(?!\k<ticks>(?!`))`+(?!`)|(?<!^[ \t>]*#{1,6}[ \t].*)\n(?![ \t>]*(?:$|`{3}|~{3}|#{1,6}[ \t]|[-+*][ \t]|\d+[.)][ \t])))*\k<ticks>(?!`)|`+/mu
    .source,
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
