import { expect, test } from "bun:test";
import { securityPolicyUnifiedDiff } from "../src/security-policy-diff.js";

const header = "--- a/SECURITY.md\n+++ b/SECURITY.md\n";
const missingNewline = "\n\\ No newline at end of file\n";
const diff = (before: string, after: string, signal?: AbortSignal) =>
  securityPolicyUnifiedDiff(
    before,
    after,
    "a/SECURITY.md",
    "b/SECURITY.md",
    signal,
  );

test.each([
  ["unchanged unterminated content", "same", "same", ""],
  ["insertion into an empty file", "", "added\n", "@@ -0,0 +1 @@\n+added\n"],
  ["deletion of the entire file", "old\n", "", "@@ -1 +0,0 @@\n-old\n"],
  [
    "combining changes separated by six lines",
    "old\n1\n2\n3\n4\n5\n6\nold\n",
    "new\n1\n2\n3\n4\n5\n6\nnew\n",
    "@@ -1,8 +1,8 @@\n-old\n+new\n 1\n 2\n 3\n 4\n 5\n 6\n-old\n+new\n",
  ],
  [
    "offsetting the second hunk after an insertion and ending with a deletion",
    "1\n2\n3\n4\n5\n6\n7\nremoved\n",
    "added\n1\n2\n3\n4\n5\n6\n7\n",
    "@@ -1,3 +1,4 @@\n+added\n 1\n 2\n 3\n" +
      "@@ -5,4 +6,3 @@\n 5\n 6\n 7\n-removed\n",
  ],
  [
    "missing final newlines on both changed lines",
    "old",
    "new",
    `@@ -1 +1 @@\n-old${missingNewline}+new${missingNewline}`,
  ],
  [
    "adding a final newline",
    "same",
    "same\n",
    `@@ -1 +1 @@\n-same${missingNewline}+same\n`,
  ],
  [
    "removing a final newline",
    "same\n",
    "same",
    `@@ -1 +1 @@\n-same\n+same${missingNewline}`,
  ],
  [
    "retaining CR and Unicode line separators inside LF-delimited lines",
    "old\r\nretained\rline\u2028\u2029\nend",
    "new\r\nretained\rline\u2028\u2029\nend",
    `@@ -1,3 +1,3 @@\n-old\r\n+new\r\n retained\rline\u2028\u2029\n end${missingNewline}`,
  ],
  [
    "preserving the common prefix before an insertion",
    "A\nB\n",
    "A\nC\nA\nB\n",
    "@@ -1,2 +1,4 @@\n A\n+C\n+A\n B\n",
  ],
  [
    "preserving all unchanged repeated lines",
    "A\n".repeat(199),
    "B\n" + "A\n".repeat(199),
    "@@ -1,3 +1,4 @@\n+B\n" + " A\n".repeat(3),
  ],
  [
    "keeping repeated context between distant edits",
    "old\n" + "R\n".repeat(400) + "end\n",
    "new\n" + "R\n".repeat(400) + "finish\n",
    "@@ -1,4 +1,4 @@\n-old\n+new\n R\n R\n R\n" +
      "@@ -399,4 +399,4 @@\n R\n R\n R\n-end\n+finish\n",
  ],
  [
    "showing a line move deterministically",
    "A\nB\n",
    "B\nA\n",
    "@@ -1,2 +1,2 @@\n-A\n B\n+A\n",
  ],
])("%s", async (_name, before, after, expected) => {
  expect(await diff(before, after)).toBe(expected ? header + expected : "");
});

test("honors an already aborted signal", async () => {
  const reason = new Error("cancelled");
  await expect(diff("old\n", "new\n", AbortSignal.abort(reason))).rejects.toBe(
    reason,
  );
});

test("allows cancellation while comparing repetitive policies", async () => {
  const controller = new AbortController();
  const reason = new Error("cancelled");
  const repeated = "A\n".repeat(20000);
  const result = diff(
    "old\n" + repeated,
    "new\n" + repeated,
    controller.signal,
  );
  setImmediate(() => controller.abort(reason));
  await expect(result).rejects.toBe(reason);
});
