import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { extractHistoricalReleaseSummary } from "../../sdk/typescript/scripts/release-automation.mjs";

test("the release recovery guide documents a canonical historical-summary block", () => {
  const guide = readFileSync(
    new URL("../../RELEASING.md", import.meta.url),
    "utf8",
  );
  const recovery = guide.split("## Recover or repair a release")[1];
  const example =
    /^```text\r?\n(<!-- codex-security-release-summary:start -->[\s\S]*?)^```[ \t]*$/mu.exec(
      recovery,
    );
  assert.ok(example, "missing release recovery example");
  assert.equal(extractHistoricalReleaseSummary(example[1]), "Reviewed summary");
});
