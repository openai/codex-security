import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { runCommand } from "./support/shell.js";
import { buildNodeModule } from "./support/test-subprocess.js";

const sdkRoot = join(import.meta.dir, "..");
const fixtures = join(import.meta.dir, "fixtures");
const fixture = join(fixtures, "verify-fix-stderr-isolation.ts");
const harness = join(fixtures, "verify_fix_stderr_harness.py");

describe.skipIf(process.platform === "win32")("verification output", () => {
  let runtime: string;
  let module: string;

  beforeAll(async () => {
    runtime = await mkdtemp(join(sdkRoot, ".verify-boundary-"));
    module = pathToFileURL(await buildNodeModule(fixture, runtime)).href;
  });

  afterAll(async () => {
    if (runtime) await rm(runtime, { recursive: true, force: true });
  });

  test.each([
    ["an undrained terminal", "full"],
    ["a hung-up terminal", "resize"],
    ["a broken pipe", "pipe"],
  ])(
    "delivers verdicts with %s on stderr",
    async (_, mode) => {
      const result = await runCommand(
        "python3",
        ["-I", harness, module, mode],
        {
          cwd: sdkRoot,
          timeout: 35_000,
        },
      );
      expect(result.status, result.stdout + result.stderr).toBe(0);
      const lines = result.stdout.trimEnd().split("\n");
      expect(JSON.parse(lines.pop()!)).toEqual({
        status: "failed",
        code: "VERIFICATION_FAILED",
        message: "Second worker original diagnostic.",
      });
      expect(lines).toEqual([
        "FIXED occ_0: Verified first.",
        "FIXED occ_1: Verified second.",
      ]);
    },
    40_000,
  );
});
