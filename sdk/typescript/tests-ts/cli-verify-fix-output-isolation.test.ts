import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { existsSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { runCommand } from "./support/shell.js";
import { buildNodeModule } from "./support/test-subprocess.js";

const sdkRoot = join(import.meta.dir, "..");
const fixtures = join(import.meta.dir, "fixtures");
const fixture = join(fixtures, "verify-fix-stderr-isolation.ts");
const harness = join(fixtures, "verify-fix-stderr-harness.ts");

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
    ["an undrained terminal", "full", []],
    ["a hung-up terminal", "resize", []],
    ["--json and a hung-up terminal", "resize", ["--json"]],
    ["a broken pipe", "pipe", []],
    ["--json and a broken pipe", "pipe", ["--json"]],
    ["an undrained pipe", "full-pipe", []],
    ...(existsSync("/dev/full")
      ? [["a full device", "device", []] as const]
      : []),
  ] as const)(
    "delivers verdicts with %s on stderr",
    async (_, mode, flags) => {
      const result = await runCommand(
        process.execPath,
        [harness, module, mode, ...flags],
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
      if (flags[0] === "--json") {
        expect(JSON.parse(lines.join("\n")).results).toEqual([
          { id: "occ_0", status: "fixed", evidence: "Verified first." },
          { id: "occ_1", status: "fixed", evidence: "Verified second." },
        ]);
        return;
      }
      expect(lines).toEqual([
        "FIXED occ_0: Verified first.",
        "FIXED occ_1: Verified second.",
      ]);
    },
    40_000,
  );
});
