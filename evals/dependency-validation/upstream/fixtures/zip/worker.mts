import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { openBundle } from "./archive.mts";

const archive = await openBundle(readFileSync(0));
for (const member of archive.members) {
  execFileSync(
    process.execPath,
    [join(import.meta.dirname, "index-mail.cjs")],
    {
      input: await archive.read(member),
      stdio: ["pipe", "inherit", "inherit"],
    },
  );
}
