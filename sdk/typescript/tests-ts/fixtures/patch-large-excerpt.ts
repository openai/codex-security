import assert from "node:assert/strict";
import { findingDetails } from "../../src/patch-tui.js";
import type { Finding } from "../../src/models.js";

const repository = process.argv[2];
assert.ok(repository, "Expected a temporary repository");
const finding: Finding = JSON.parse(process.argv[3]!);
assert.match(findingDetails(repository, finding), /150000 │ last source line/u);
