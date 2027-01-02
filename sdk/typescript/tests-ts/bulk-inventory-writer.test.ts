import { lstat, readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import * as util from "node:util";
import { afterEach, expect, spyOn, test } from "bun:test";
import { createInventory } from "../src/bulk-inventory-writer.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach, "bulk-inventory-");
const csv =
  "id,repository,revision\nexample,https://github.com/org/repo.git,main\n";

test("reports the original launch error when the writer has no stdin", async () => {
  const path = await temporaryDirectory();
  const entry = await lstat(path, { bigint: true });
  const error = Object.assign(new Error("spawn EMFILE"), { code: "EMFILE" });
  using _launch = spyOn(util, "promisify").mockReturnValueOnce(() =>
    Object.assign(Promise.reject(error), { child: {} }),
  );

  await expect(createInventory({ path, entry }, path, csv)).rejects.toBe(error);
  expect(await readdir(path)).toEqual([]);
});

test("writes the approved CSV once and leaves it intact on a failed retry", async () => {
  const path = await temporaryDirectory();
  const entry = await lstat(path, { bigint: true });
  const anchor = { path, entry };
  await createInventory(anchor, path, csv);
  await expect(createInventory(anchor, path, "replacement")).rejects.toThrow();
  expect(await readFile(join(path, "repositories.csv"), "utf8")).toBe(csv);
});
