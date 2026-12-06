import { expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { runCommand } from "./support/shell.js";
import { buildNodeModule } from "./support/test-subprocess.js";

const sdkRoot = join(import.meta.dir, "..");
const fixture = join(
  import.meta.dir,
  "fixtures",
  "verify-fix-stderr-isolation.ts",
);
const harness = join(
  import.meta.dir,
  "fixtures",
  "verify_fix_stderr_harness.py",
);

test.skipIf(process.platform === "win32")(
  "verification finishes with an undrained terminal, a hung-up terminal or a broken pipe",
  async () => {
    const runtime = await mkdtemp(join(sdkRoot, ".verify-boundary-"));
    try {
      const module = pathToFileURL(
        await buildNodeModule(fixture, runtime),
      ).href;
      for (const mode of ["full", "resize", "pipe"]) {
        const result = await runCommand(
          "python3",
          ["-I", harness, module, mode],
          {
            cwd: sdkRoot,
            timeout: 35_000,
          },
        );
        expect(result.status, mode + ": " + result.stdout + result.stderr).toBe(
          0,
        );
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
      }
    } finally {
      await rm(runtime, { recursive: true, force: true });
    }
  },
  110_000,
);
