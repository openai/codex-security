import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { submit } from "./gateway.mts";

const jobs: Buffer[] = [];
await submit(readFileSync(0), jobs);
execFileSync(
  process.execPath,
  ["--experimental-strip-types", join(import.meta.dirname, "worker.mts")],
  {
    input: jobs.shift(),
    stdio: ["pipe", "inherit", "inherit"],
  },
);
