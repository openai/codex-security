// Verify the locked public inputs of the local Linux/amd64 image and emit
// verification.json and public-components.json for the signed build manifest.
import assert from "node:assert/strict";
import { createHash, hash } from "node:crypto";
import { mkdtempDisposableSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import type { Lock } from "./build-inputs.mts";
import { apkFilename, wolfi } from "./snapshot-builder.mts";
import { collect, readImage, readLayer, regular } from "./image.mts";
import {
  CANVAS,
  INSTALL,
  LEGACY_PLUGIN_ADDON,
  LICENSE_DIR,
  SCANNER,
  VENDOR,
  executables,
  npmSources,
  repository,
  targetPackages,
  npmManifest,
  type Manifest,
  type NativeRecord,
  type Packages,
} from "./payload/metadata.mts";

const app = INSTALL + "/";
const entrypoint = "/usr/local/bin/codex-security-entrypoint";
const tokenizer = app + SCANNER + "/dist/server/embedding-tokenizer.cdx.json";
const sources = LICENSE_DIR + "/SOURCES.json";
const databases = ["lib/apk/db/installed", "usr/lib/apk/db/installed"];
const metadata = new Set([
  ...databases,
  "etc/apk/repositories",
  app + "package-lock.json",
  sources,
  tokenizer,
]);
const licenses = new Set(
  `MIT Apache-2.0 BSD-1-Clause BSD-2-Clause BSD-3-Clause BSD-4-Clause-UC
ISC CC0-1.0 MPL-2.0 PSF-2.0 OLDAP-2.8 Artistic-1.0-Perl GPL-1.0-only GPL-1.0-or-later
GPL-2.0-only GPL-2.0-or-later GPL-3.0-or-later LGPL-2.0-or-later LGPL-2.1 LGPL-2.1-only
LGPL-2.1-or-later LGPL-3.0-or-later GCC-exception-3.1 libselinux-1.0 blessing CC-PDDC AND OR WITH`.split(
    /\s+/,
  ),
);
function checkLicense(name: string, expression: string) {
  const terms = expression?.match(/[\w.+-]+/g);
  assert(
    terms?.length && terms.every((term) => licenses.has(term)),
    `Unreviewed license for ${name}: ${expression}`,
  );
}

async function inspectLayer(layer: string) {
  const raw = new Map<string, string>();
  const manifests = new Map<string, Manifest>();
  const keys = new Map<string, string>();
  const native = new Map<string, string>();
  let executable = false;
  const seen = new Set<string>();
  const diff = await readLayer(layer, (entry) => {
    const path = entry.path.replace(/^\.\//, "").replace(/\/$/, "");
    assert(
      !/(?:^|\/)\.{0,2}(?:\/|$)/.test(path),
      "Noncanonical layer member: " + entry.path,
    );
    assert(!seen.has(path), "Duplicate layer member: " + path);
    seen.add(path);
    assert(
      basename(path) !== "melange.rsa",
      "Signing private key in the image: " + path,
    );
    if (path.startsWith(app + SCANNER + "/_bundled_plugin/"))
      assert(
        !/\.py[co]?$/.test(path),
        "The scanner predates the Node-only runtime: " + path,
      );
    if (path === entrypoint.slice(1)) {
      const bit =
        entry.uid === 10001 ? 0o100 : entry.gid === 10001 ? 0o010 : 0o001;
      executable = regular(entry) && Boolean(entry.mode & bit);
    } else if (path.startsWith("etc/apk/keys/")) {
      assert(regular(entry), "Unexpected public key format: " + path);
      collect(entry, (bytes) =>
        keys.set(path.slice("etc/apk/keys/".length), bytes.toString()),
      );
    } else if (regular(entry)) {
      const name = path.slice(app.length);
      if (metadata.has(path))
        collect(entry, (bytes) => raw.set(path, bytes.toString()));
      else if (path.startsWith(app) && npmManifest.test(name)) {
        collect(entry, (bytes) =>
          manifests.set(dirname(name), JSON.parse(bytes.toString())),
        );
      } else if (
        (path.includes("/@openai/codex-linux-x64/vendor/") &&
          entry.mode & 0o111) ||
        (path.startsWith(app) && path.endsWith(".node"))
      ) {
        const digest = createHash("sha256");
        entry.on("data", (chunk) => digest.update(chunk));
        entry.on("end", () => native.set(path, digest.digest("hex")));
      }
    }
  });
  assert(
    executable,
    "Expected a regular entrypoint executable by UID/GID 10001",
  );
  return { diff, raw, manifests, keys, native };
}

function inventoryApks(database: string, packages: Lock["packages"]) {
  const lock = new Map(packages.map((item) => [item.name, item]));
  assert.equal(packages.length, lock.size, "Duplicate APK in lock");
  const apks = database
    .trim()
    .split("\n\n")
    .map((record) => {
      const fields = Object.fromEntries(
        record
          .split("\n")
          .filter((line) => /^[PVLo]:/.test(line))
          .map((line) => [line[0], line.slice(2)]),
      );
      const { P: name, V: version, L: license, o: origin } = fields;
      assert(name && version && origin && license, "Incomplete APK record");
      checkLicense(name, license);
      const item = lock.get(name);
      assert(
        item && item.version === version,
        "Lock version mismatch: " + name,
      );
      lock.delete(name);
      apkFilename(item, name === "codex-security" ? "./packages" : wolfi);
      return { name, version, origin, license, source: item.url };
    });
  assert(!lock.size, "Missing locked APKs");
  return apks.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
}

export function inventoryNpm(
  manifests: Map<string, Manifest>,
  packages: Packages,
  items: unknown,
) {
  const wanted = targetPackages(packages);
  assert.deepEqual(
    new Set(manifests.keys()),
    new Set(Object.keys(wanted)),
    "Installed npm package paths differ from lock",
  );
  const sources = npmSources(wanted, (path) => manifests.get(path)!);
  assert.deepEqual(
    items,
    sources,
    "Installed npm inventory differs from SOURCES.json",
  );
  return sources.map(
    ({ path, name, version, license, input_archive, integrity }) => ({
      path,
      name,
      version,
      license,
      source: input_archive,
      integrity,
      source_repository: repository(manifests.get(path)!) ?? null,
    }),
  );
}

export function checkNativeInventory(
  native: Map<string, string>,
  records: NativeRecord[],
) {
  const required = new Set(
    [...executables.map((name) => VENDOR + "/" + name), CANVAS].map(
      (p) => app + p,
    ),
  );
  const actual = new Set(native.keys());
  actual.delete(app + LEGACY_PLUGIN_ADDON);
  assert.deepEqual(actual, required, "Unknown native runtime layout");
  assert(
    records.every((p) => p.source.startsWith("https://github.com/")),
    "Unknown native runtime source",
  );
  const declared = new Map(records.map((p) => [app + p.path, p.sha256]));
  assert.equal(records.length, declared.size, "Duplicate native source");
  assert.deepEqual(
    declared,
    native,
    "Native files differ from source inventory",
  );
}

type TokenizerPackage = Partial<Manifest>;
type Component = {
  name: string;
  version: string;
  type: string;
  purl: string;
  licenses: unknown;
};
export function inventoryTokenizer(
  manifests: Map<string, TokenizerPackage>,
  bom?: string,
) {
  const sdk = manifests.get(SCANNER)!;
  if (bom === undefined) {
    // Legacy releases installed the pinned tokenizer as a regular dependency.
    const pin = sdk.dependencies?.["js-tiktoken"];
    const installed =
      manifests.get(SCANNER + "/node_modules/js-tiktoken") ??
      manifests.get("node_modules/js-tiktoken");
    assert(
      pin && installed?.name === "js-tiktoken" && installed.version === pin,
      "Missing tokenizer BOM or verified legacy SDK dependency",
    );
    return [];
  }
  const {
    bomFormat,
    components,
  }: { bomFormat: string; components: Component[] } = JSON.parse(bom);
  assert.equal(bomFormat, "CycloneDX");
  assert.deepEqual(
    components.map((item) => item.name).sort(),
    ["base64-js", "js-tiktoken"],
    "Incomplete tokenizer BOM",
  );
  for (const { type, name, version, purl, licenses } of components) {
    const semver =
      /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
    assert(
      type === "library" &&
        typeof version === "string" &&
        semver.test(version) &&
        purl === `pkg:npm/${name}@${encodeURIComponent(version)}`,
      "Invalid tokenizer BOM component: " + name,
    );
    assert.deepEqual(
      licenses,
      [{ license: { id: "MIT" } }],
      "Invalid tokenizer license",
    );
    if (name === "js-tiktoken")
      assert.equal(
        version,
        sdk.devDependencies?.["js-tiktoken"],
        "Tokenizer BOM differs from SDK build pin",
      );
  }
  return components;
}

export async function verify(archive: string, lock: Lock) {
  using tmp = mkdtempDisposableSync(join(tmpdir(), "codex-wolfi-"));
  const { descriptor, config, configDigest, platform, layers, tag } =
    await readImage(archive, tmp.path);
  assert.deepEqual(
    descriptor.platform,
    { architecture: "amd64", os: "linux" },
    "Expected Linux amd64",
  );
  const { Entrypoint, Cmd, User } = config.config;
  assert.deepEqual(
    [Entrypoint, Cmd, User],
    [[entrypoint], ["--help"], "10001:10001"],
    "Unexpected entrypoint, default command or user",
  );
  assert(tag && layers.length === 1, "Expected a tagged single-layer image");
  const { diff, raw, manifests, keys, native } = await inspectLayer(layers[0]!);
  assert.deepEqual(
    config.rootfs.diff_ids,
    [diff],
    "Uncompressed layer checksum mismatch",
  );
  const repos = raw
    .get("etc/apk/repositories")!
    .replace(/\r?\n$/, "")
    .split(/\r?\n/);
  assert.deepEqual(repos, [wolfi], "Unexpected runtime repository");
  const expected = new Map(
    lock.keyring.map((k) => [basename(k.name), k.content]),
  );
  assert.deepEqual(
    [...expected.keys()].sort(),
    ["melange.rsa.pub", "wolfi-signing.rsa.pub"],
    "Unexpected APK keys",
  );
  assert.deepEqual(keys, expected, "Incorrect runtime APK trust keys");
  const hashes = [...keys]
    .sort()
    .map(([name, content]) => [name, hash("sha256", content)] as const);
  const db = new Set(
    databases.flatMap((p) => (raw.has(p) ? [raw.get(p)!] : [])),
  );
  assert.equal(db.size, 1, "Missing or conflicting installed APK database");
  const apks = inventoryApks([...db][0]!, lock.packages);
  const local = apks.filter((item) => item.name === "codex-security").length;
  assert.equal(local, 1, "Expected one local scanner APK");
  const src = JSON.parse(raw.get(sources)!);
  const npm = inventoryNpm(
    manifests,
    JSON.parse(raw.get(app + "package-lock.json")!).packages,
    src.npm,
  );
  const records = src.native_executables_and_addons;
  checkNativeInventory(native, records);
  const bundled = inventoryTokenizer(manifests, raw.get(tokenizer));
  return {
    "verification.json": {
      platform,
      tag,
      config_digest: configDigest,
      oci_manifest: descriptor.digest,
      runtime_repositories: repos,
      entrypoint,
      user: User,
      public_upstream_packages: apks.length - local,
      local_scanner_packages: local,
      keyring_sha256: Object.fromEntries(
        hashes.map(([k, v]) => [k, "sha256:" + v]),
      ),
      signed_build_manifest: "SHA256SUMS",
      manifest_signature: "SHA256SUMS.sig",
    },
    "public-components.json": {
      image_manifest: descriptor.digest,
      platform,
      apk_repository: wolfi,
      apk_trust_sha256: Object.fromEntries(hashes),
      apk_count: apks.length,
      installed_apks: apks,
      npm_package_count: npm.length,
      installed_npm: npm,
      bundled_native: records,
      scope:
        "Installed package sources and declared licenses. The model service is external to the image.",
      ...(bundled.length ? { bundled_tokenizer: bundled } : {}),
    },
  };
}

if (import.meta.main) {
  const [archive, lock] = process.argv.slice(2);
  assert(
    archive && lock && process.argv.length === 4,
    "Usage: verify-public.mts ARCHIVE LOCK",
  );
  const reports = await verify(
    archive,
    JSON.parse(readFileSync(lock, "utf8")).contents,
  );
  for (const [name, report] of Object.entries(reports))
    writeFileSync(name, JSON.stringify(report, null, 2) + "\n");
}
