import { expect, test } from "bun:test";
import { splitCommand } from "../src/command-words.js";

test.each([
  ["printf first\rsecond", ["printf", "first\rsecond"]],
  ["\\\n\\\n", []],
  ["printf \\\n\\\n ''", ["printf", ""]],
  ["printf \\\\\nvalue", ["printf", "\\", "value"]],
  ["printf \\\n value \\\n", ["printf", "value"]],
  ["printf val\\\nue", ["printf", "value"]],
  ['printf "\\\n"', ["printf", ""]],
  ["printf '\\\n'", ["printf", "\\\n"]],
  ['printf "" \\\n value', ["printf", "", "value"]],
] satisfies [string, string[]][])(
  "splits shell words in %j",
  (command, expected) => {
    expect(splitCommand(command)).toEqual(expected);
  },
);

test("literal launcher arguments split at carriage returns and retain backslashes", () => {
  expect(
    splitCommand('server\r\\\n "C:\\source files\\repo"', "literal"),
  ).toEqual(["server", "\\", "C:\\source files\\repo"]);
});
