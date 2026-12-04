import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

const [home, ...args] = process.argv.slice(2);
assert.deepEqual(args, ["login", "status"]);
assert.equal(process.env.CODEX_HOME, home);
const file = join(home, "auth.json");
if (existsSync(file)) {
  assert.equal(JSON.parse(readFileSync(file, "utf8")).auth_mode, "chatgpt");
  console.error("Logged in using ChatGPT");
} else {
  console.error("Not logged in");
  process.exitCode = 1;
}
