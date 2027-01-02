import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { hash } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test, type TestContext } from "node:test";
import { writeAttributions } from "../payload/stage.mts";
import {
  CANVAS,
  INSTALL,
  LEGACY_PLUGIN_ADDON,
  LICENSE_DIR,
  SCANNER,
  targetPackages,
  VENDOR,
  type Manifest,
  type Packages,
  type NativeRecord,
} from "../payload/metadata.mts";
import {
  checkNativeInventory,
  inventoryNpm,
  inventoryTokenizer,
} from "../verify-public.mts";

const notices = join(import.meta.dirname, "../payload/notices");
async function stage(
  t: TestContext,
  codex: string,
  canvas = "1.0.10",
  legacy = false,
) {
  const root = mkdtempSync(join(tmpdir(), "inventory-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const app = join(root, INSTALL);
  const licenses = join(root, LICENSE_DIR);
  mkdirSync(licenses, { recursive: true });
  const wanted: Packages = {};
  for (const [path, name, version, license, repository] of [
    [
      "node_modules/@openai/codex-linux-x64",
      "@openai/codex",
      codex,
      "Apache-2.0",
      "openai/codex",
    ],
    [
      "node_modules/@napi-rs/canvas-linux-x64-gnu",
      "@napi-rs/canvas-linux-x64-gnu",
      canvas,
      "MIT",
      "Brooooooklyn/canvas",
    ],
  ] as const) {
    const pkg = {
      name,
      version,
      license,
      resolved: "https://registry.npmjs.org/example.tgz",
      integrity: "sha512-" + hash("sha512", path, "base64"),
    };
    wanted[path] = pkg;
    mkdirSync(join(app, path), { recursive: true });
    writeFileSync(
      join(app, path, "package.json"),
      JSON.stringify({ ...pkg, repository }),
    );
  }
  const native = new Map<string, string>();
  for (const path of [
    VENDOR + "/bin/codex",
    VENDOR + "/bin/codex-code-mode-host",
    VENDOR + "/codex-resources/bwrap",
    VENDOR + "/codex-path/rg",
    CANVAS,
    ...(legacy ? [LEGACY_PLUGIN_ADDON] : []),
  ]) {
    mkdirSync(dirname(join(app, path)), { recursive: true });
    writeFileSync(join(app, path), path);
    native.set(INSTALL + "/" + path, hash("sha256", path));
  }
  await writeAttributions(root, wanted, "a".repeat(40));
  const { native_executables_and_addons: records, npm } = JSON.parse(
    readFileSync(join(licenses, "SOURCES.json"), "utf8"),
  ) as {
    native_executables_and_addons: NativeRecord[];
    npm: { path: string; repository: string }[];
  };
  checkNativeInventory(native, records);
  return { records, native, licenses, app, wanted, npm };
}

test("target selection honors npm platform strings, wildcards and exclusions", () => {
  const pkg = {
    version: "1.0.0",
    license: "MIT",
    resolved: "https://registry.npmjs.org/example.tgz",
    integrity: "sha512-" + hash("sha512", "example", "base64"),
  };
  const selected = targetPackages({
    "node_modules/native": { ...pkg, os: "linux", cpu: ["any"], libc: "!musl" },
    "node_modules/portable": { ...pkg, os: "any", cpu: ["!arm64"] },
    "node_modules/excluded": { ...pkg, cpu: ["x64", "!x64"] },
    "node_modules/mixed": { ...pkg, os: ["any", "darwin"] },
  });
  assert.deepEqual(Object.keys(selected), [
    "node_modules/native",
    "node_modules/portable",
  ]);
});

test("verify the complete Linux lock even when SOURCES.json also omits a package", async (t) => {
  const { app, wanted, npm } = await stage(t, "0.175.0-linux-x64");
  const manifests = new Map(
    npm.map(({ path }) => [
      path,
      JSON.parse(readFileSync(join(app, path, "package.json"), "utf8")),
    ]),
  );
  const [first] = npm;
  const verify = () => inventoryNpm(manifests, wanted, npm);
  wanted["node_modules/other"] = { ...wanted[first!.path]!, cpu: ["!x64"] };
  assert.equal(verify().length, 2);
  npm[0] = { ...first!, repository: "https://github.com/example/other" };
  assert.throws(verify, /SOURCES.json/);
  npm.shift();
  manifests.delete(first!.path);
  assert.throws(verify, /differ from lock/);
});

test("attribute ripgrep and its license for every reviewed Codex release", async (t) => {
  const sources = JSON.parse(
    readFileSync(join(notices, "../native-sources.json"), "utf8"),
  );
  for (const name of Object.keys(sources)) {
    if (!name.startsWith("@openai/codex@")) continue;
    const version = name.slice("@openai/codex@".length);
    // Codex switched to ripgrep 16 in 0.174.0.
    const [major, minor] = version.split(".");
    const source =
      major === "0" && Number(minor) < 174
        ? "e89fff89ac9af12e8d4ce9d5fd07beb408ca730f"
        : "669cb4c755db20b26c3af3d923c042ae224c7496";
    const legacy = version === "0.164.0-linux-x64";
    const { records, licenses } = await stage(t, version, "1.0.10", legacy);
    assert.equal(
      records.find((item) => item.path.endsWith("/codex-path/rg"))?.source,
      "https://github.com/BurntSushi/ripgrep/tree/" + source,
    );
    const notice = readFileSync(join(licenses, "NOTICE-SOURCES.json"), "utf8");
    assert.equal(
      JSON.parse(notice)["RIPGREP-LICENSE-MIT"].source,
      `https://raw.githubusercontent.com/BurntSushi/ripgrep/${source}/LICENSE-MIT`,
    );
    if (legacy)
      assert.equal(notice, readFileSync(join(notices, "sources.json"), "utf8"));
  }
});

test("verify the canvas addon, including missing or modified native files", async (t) => {
  const { records, native, licenses } = await stage(
    t,
    "0.175.0-linux-x64",
    "1.2.1",
  );
  assert.equal(
    records.find((item) => item.path === CANVAS)?.source,
    "https://github.com/Brooooooklyn/canvas/tree/040880ce4d72e7353319657d816536878fd478f8",
  );
  assert.deepEqual(
    readFileSync(join(licenses, "ICU4X-LICENSE")),
    readFileSync(join(notices, "ICU4X-LICENSE")),
  );
  native.set(INSTALL + "/" + CANVAS, "0".repeat(64));
  assert.throws(
    () => checkNativeInventory(native, records),
    /Native files differ/,
  );
  native.delete(INSTALL + "/" + CANVAS);
  assert.throws(
    () =>
      checkNativeInventory(
        native,
        records.filter((item) => item.path !== CANVAS),
      ),
    /Unknown native/,
  );
});

test("require review of unknown native archives", async (t) => {
  await assert.rejects(
    stage(t, "0.175.0-linux-x64", "1.999.0"),
    /Review the native source and notices for @napi-rs\/canvas/,
  );
  await assert.rejects(
    stage(t, "0.999.0-linux-x64"),
    /Review the native source and notices for @openai\/codex/,
  );
});

const component = (name: string, version: string) => ({
  name,
  version,
  type: "library",
  purl: `pkg:npm/${name}@${version}`,
  licenses: [{ license: { id: "MIT" } }],
});
const bom = (components: unknown[]) =>
  JSON.stringify({ bomFormat: "CycloneDX", components });

test("verify both bundled tokenizer components and the SDK build pin", () => {
  const manifests = new Map([
    [SCANNER, { devDependencies: { "js-tiktoken": "1.2.3" } }],
  ]);
  const tokenizer = component("js-tiktoken", "1.2.3");
  const base = component("base64-js", "4.5.6");
  assert.deepEqual(inventoryTokenizer(manifests, bom([tokenizer, base])), [
    tokenizer,
    base,
  ]);
  for (const items of [
    [tokenizer, base, tokenizer],
    [tokenizer, tokenizer],
    [component("js-tiktoken", "9.0.0"), base],
  ]) {
    assert.throws(() => inventoryTokenizer(manifests, bom(items)));
  }
  for (const change of [
    component("base64-js", "latest"),
    { purl: "pkg:npm/base64-js@9.0.0" },
    { licenses: [] },
    { type: "application" },
  ]) {
    assert.throws(() =>
      inventoryTokenizer(manifests, bom([tokenizer, { ...base, ...change }])),
    );
  }
});

test("require the direct pinned dependency for legacy tokenizers", () => {
  const sdk: Partial<Manifest> = { dependencies: {} };
  const manifests = new Map<string, Partial<Manifest>>([
    [SCANNER, sdk],
    ["node_modules/js-tiktoken", { name: "js-tiktoken", version: "1.2.3" }],
  ]);
  assert.throws(() => inventoryTokenizer(manifests));
  sdk.dependencies = { "js-tiktoken": "1.2.3" };
  assert.deepEqual(inventoryTokenizer(manifests), []);
  manifests.set(SCANNER + "/node_modules/js-tiktoken", {
    name: "js-tiktoken",
    version: "0.9.0",
  });
  assert.throws(() => inventoryTokenizer(manifests));
  manifests.delete(SCANNER + "/node_modules/js-tiktoken");
  manifests.delete("node_modules/js-tiktoken");
  assert.throws(() => inventoryTokenizer(manifests));
});

test("release SBOM matches an exact image ID in documentDescribes", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "sbom-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const image = { SPDXID: "SPDXRef-image", name: "image", custom: true };
  writeFileSync(
    join(dir, "inventory"),
    JSON.stringify({
      image_manifest: image.name,
      installed_npm: [],
      bundled_native: [],
    }),
  );
  function enrich(documentDescribes: unknown) {
    writeFileSync(
      join(dir, "input"),
      JSON.stringify({
        documentDescribes,
        packages: [image, { SPDXID: "SPDXRef-apk", name: "codex-security" }],
        creationInfo: { creators: [] },
        relationships: [],
      }),
    );
    execFileSync(
      process.execPath,
      [
        join(import.meta.dirname, "../release-sbom.mts"),
        "input",
        "inventory",
        "output",
      ],
      { cwd: dir, stdio: "pipe" },
    );
  }
  assert.throws(() => enrich("SPDXRef-image-other"), /documentDescribes/);
  enrich([image.SPDXID]);
  assert.deepEqual(
    JSON.parse(readFileSync(join(dir, "output"), "utf8")).packages[0],
    image,
  );
});
