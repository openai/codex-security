import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import * as fc from "fast-check";
import { ContractValidationError, loadContract } from "../src/index.js";
import type { ScanManifest } from "../src/models.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { createContractTestFixtures } from "./support/contract-fixture.js";
import { sha256 } from "./support/finding-identity.js";
import { readJson, writeJson } from "./support/json.js";
import { propertyOptions } from "./support/property.js";

const { copyExample, cleanup } = createContractTestFixtures();
afterEach(cleanup);

test("rejects byte changes anywhere in a sealed binary artifact", async () => {
  const scanDir = await copyExample();
  const path = join(scanDir, "synthetic.bin");
  const bytes = Buffer.alloc(65_537, 0xff);
  const manifestPath = join(scanDir, "scan-manifest.json");
  const manifest = await readJson<ScanManifest>(manifestPath);
  manifest.scan.artifacts.push({
    path: "synthetic.bin",
    sha256: sha256(bytes),
    mediaType: "application/octet-stream",
  });
  await writeJson(manifestPath, manifest);
  await writeFile(path, bytes);
  const load = () => loadContract(scanDir, { pluginRoot: PLUGIN_ROOT });
  await load();

  return fc.assert(
    fc.property(
      fc.nat(bytes.length - 1),
      fc.nat(0xfe),
      async (offset, value) => {
        const changed = Buffer.from(bytes);
        changed[offset] = value;
        await writeFile(path, changed);
        await expect(load()).rejects.toBeInstanceOf(ContractValidationError);
      },
    ),
    // At the first byte past 64 KiB, 0xfe and 0xff decode to the same replacement character.
    { ...propertyOptions(20), examples: [[65_536, 0xfe]] },
  );
});
