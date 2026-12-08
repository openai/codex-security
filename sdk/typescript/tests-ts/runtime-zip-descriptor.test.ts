import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { afterEach, expect, test } from "bun:test";
import { createApiTestFixtures } from "./support/temporary-directories.js";

const { temporaryDirectory, cleanup } = createApiTestFixtures("runtime-zip-");
afterEach(cleanup);

const fixture = fileURLToPath(
  new URL("./fixtures/runtime-zip-descriptor.mjs", import.meta.url),
);
for (const scenario of [
  "replace-regular",
  "replace-fifo",
  "initial-fifo",
  "constructor-error",
  "read-error",
  "close-error",
  "abort",
  "write-error",
]) {
  test.skipIf(process.platform === "win32" && scenario.endsWith("-fifo"))(
    `retains and closes the checked plugin ZIP: ${scenario}`,
    async () => {
      const { stdout } = await promisify(execFile)(
        process.execPath,
        [fixture, await temporaryDirectory(), scenario],
        { timeout: 10_000, killSignal: "SIGKILL" },
      );
      expect(stdout.trim()).toBe("closed");
    },
  );
}
