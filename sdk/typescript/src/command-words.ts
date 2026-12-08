/** Split quoted command words without evaluating shell expansions. */
export function splitCommand(
  command: string,
  backslashes: "escape" | "literal" | "ssh" = "escape",
): string[] | null {
  const separators = backslashes === "escape" ? " \t\n" : " \t\r\n";
  const words: string[] = [];
  let word = "";
  let started = false;
  let quote: "'" | '"' | null = null;
  for (let index = 0; index < command.length; index++) {
    const character = command[index]!;
    if (backslashes === "ssh" && !started && character === "#") break;
    if (character === "\\" && backslashes === "ssh") {
      // OpenSSH argv_split escapes quotes and backslashes in any context,
      // and spaces outside quotes. Other backslashes are literal.
      const next = command[index + 1];
      if (next && ("'\"\\".includes(next) || (!quote && next === " "))) {
        word += next;
        index++;
      } else word += character;
      started = true;
    } else if (
      character === "\\" &&
      quote !== "'" &&
      backslashes === "escape"
    ) {
      const next = command[++index];
      if (next === undefined) return null;
      if (next === "\n") continue;
      if (quote === '"' && !["$", "`", '"', "\\"].includes(next)) word += "\\";
      word += next;
    } else if (quote !== null) {
      if (character === quote) quote = null;
      else word += character;
    } else if (character === "'" || character === '"') {
      quote = character;
    } else if (separators.includes(character)) {
      if (started) words.push(word);
      word = "";
      started = false;
      continue;
    } else {
      word += character;
    }
    started = true;
  }
  if (quote !== null) return null;
  if (started) words.push(word);
  return words;
}
