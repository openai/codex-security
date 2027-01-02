// Validate the public snapshot before it enters the build. The generated
// local APK and its signing key are the only variable entries.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { hash } from "node:crypto";
import { copyFileSync, readFileSync, writeFileSync } from "node:fs";
import { basename } from "node:path";
import { canonicalJson } from "../../sdk/typescript/src/record.ts";
import { stage } from "./payload/stage.mts";
import { apkFilename, snapshot, wolfi, type Apk } from "./snapshot-builder.mts";

export type Lock = {
  packages: Apk[];
  keyring: { name: string; content: string }[];
};
const read = (file: string) => readFileSync(file, "utf8");
const inputs = JSON.parse(read("build-inputs.json"));

function checkLock(kind: "builder" | "runtime", contents: Lock) {
  const local = [];
  const rows = [];
  assert.equal(inputs.repository, wolfi);
  for (const pkg of contents.packages) {
    const { url, ...identity } = pkg;
    const scanner = pkg.name === "codex-security";
    apkFilename(pkg, scanner ? "./packages" : wolfi);
    if (scanner) local.push(pkg.name + "=" + pkg.version);
    else rows.push(identity);
  }
  // The reviewed identity hashes canonical JSON, including nested checksums.
  rows.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const canonical = canonicalJson(rows);
  assert.equal(
    hash("sha256", canonical),
    inputs.snapshots[kind].lock_identity_sha256,
    kind + ": package identities differ from the public snapshot",
  );
  assert.deepEqual(
    local,
    kind === "builder" ? [] : [inputs.local_package],
    "Unexpected local packages",
  );
  const expected = ["wolfi-signing.rsa.pub"];
  if (kind === "runtime") expected.push("melange.rsa.pub");
  assert.deepEqual(
    contents.keyring.map((k) => [basename(k.name), k.content]).sort(),
    expected.sort().map((k) => [k, read(k)]),
    kind + ": unrecognized or missing APK signing keys",
  );
}

async function render() {
  const version = process.env["SCANNER_VERSION"];
  assert(version, "Missing scanner version");
  inputs.local_package = `codex-security=${version}-r${inputs.local_package.split("-r").at(-1)}`;
  const staged = process.env["STAGED_PAYLOAD"];
  if (staged) {
    copyFileSync(staged, "src/payload.tar.gz");
    inputs.payload_sha256 = process.env["BASE_PAYLOAD_SHA"];
  } else inputs.payload_sha256 = await stage("src");
  writeFileSync("build-inputs.json", JSON.stringify(inputs, null, 2) + "\n");
  const revision = execFileSync("git", ["rev-parse", "HEAD"], {
    cwd: import.meta.dirname,
    encoding: "utf8",
  }).trim();
  const tag = process.env["SCANNER_RELEASE_TAG"] ?? version + "-wolfi-amd64";
  const recipe = `org.opencontainers.image.revision: "${revision}"\n  io.openai.codex-security.release-tag: ${JSON.stringify(tag)}`;
  for (const file of ["melange.yaml", "apko.yaml"])
    writeFileSync(
      file,
      read(file)
        .replaceAll("@SCANNER_VERSION@", version)
        .replaceAll("@LOCAL_PACKAGE@", inputs.local_package)
        .replaceAll("@PAYLOAD_SHA256@", inputs.payload_sha256)
        .replaceAll("# @RECIPE_REVISION@", recipe),
    );
}

const [action, file, output, cache] = process.argv.slice(2);
switch (action) {
  case "key":
    assert.equal(
      hash("sha256", readFileSync("wolfi-signing.rsa.pub")),
      inputs.wolfi_key_sha256,
      "Unexpected Wolfi signing key",
    );
    break;
  case "builder":
  case "runtime": {
    assert(file, "Missing lock path");
    const lock = JSON.parse(read(file));
    checkLock(action, lock.contents);
    if (action === "builder" && output) {
      // Reuse the segments apko downloaded while creating this lock.
      await snapshot(lock, output, cache);
      console.log(
        lock.contents.packages
          .map((p: Apk) => p.name + "=" + p.version)
          .join(","),
      );
    }
    break;
  }
  case "render":
    await render();
    break;
  default:
    throw new Error("Expected key, builder, runtime or render");
}
