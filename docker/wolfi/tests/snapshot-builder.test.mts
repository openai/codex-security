import assert from "node:assert/strict";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { hash } from "node:crypto";
import { snapshot, wolfi } from "../snapshot-builder.mts";

function apk(name: string, signed: boolean) {
  // Fixed digests of the ranges S, CC and DDD. Unsigned packages omit S.
  return {
    name,
    version: "1-r0",
    architecture: "x86_64",
    url: `https://packages.wolfi.dev/os/x86_64/${name}-1-r0.apk`,
    signature: signed
      ? { range: "bytes=0-0", checksum: "sha1-AqpinIsWzRekTzoO/sL+7UOTdkI=" }
      : { range: "", checksum: "" },
    control: {
      range: signed ? "bytes=1-2" : "bytes=0-1",
      checksum: "sha1-xal23ntSMfphb76sii0oBcHoTuI=",
    },
    data: {
      range: signed ? "bytes=3-5" : "bytes=2-4",
      checksum: "sha256-TF+R2EJPlSms9xGNEzqT0qbKsZFBw1wwZIN+bdV7maM=",
    },
  };
}

test("stage exact signed and unsigned APK bytes only after both validate", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "apk-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const first = apk("first", false);
  const second = apk("second", true);
  const lock = { version: "v1", contents: { packages: [first, second] } };
  const stage = (bytes: string) =>
    snapshot(lock, root, async (url, options) => {
      assert.equal(options?.redirect, "error");
      assert(options?.signal);
      return new Response(url === first.url ? "CCDDD" : bytes);
    });
  for (const changed of ["xCCDDD", "SxCDDD", "SCCxDD", "SCCDD", "SCCDDDx"]) {
    await assert.rejects(stage(changed));
    assert.deepEqual(readdirSync(root), []);
  }
  await stage("SCCDDD");
  const dir = join(root, "x86_64");
  assert.deepEqual(readdirSync(dir).sort(), [
    "first-1-r0.apk",
    "second-1-r0.apk",
  ]);
  assert.equal(readFileSync(join(dir, "first-1-r0.apk"), "utf8"), "CCDDD");
  assert.equal(readFileSync(join(dir, "second-1-r0.apk"), "utf8"), "SCCDDD");
  await assert.rejects(stage("SCCDDD"), /new or empty/);
});

test("reject gaps and unlocked origins", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "apk-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const pkg = apk("first", false);
  const stage = () =>
    snapshot(
      { version: "v1", contents: { packages: [pkg] } },
      root,
      async () => new Response("CCDDD"),
    );
  pkg.control.range = "bytes=1-1";
  await assert.rejects(stage(), /invalid control range/);
  pkg.url = "https://example.org/first-1-r0.apk";
  await assert.rejects(stage(), /Unexpected package source/);
  assert.deepEqual(readdirSync(root), []);
});

test("stage locked apko cache segments and reject a missing or corrupt segment before publication", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "cached-apk-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const output = join(root, "repository");
  const packages = [apk("unsigned", false), apk("signed", true)];
  const lock = { version: "v1", contents: { packages } };
  const stage = () => snapshot(lock, output, root);
  const cache = join(root, encodeURIComponent(wolfi), "x86_64");
  const control = hash("sha1", "CC");
  const data = hash("sha256", "DDD");
  for (const pkg of packages) {
    const dir = join(cache, pkg.name + "-1-r0");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, control + ".ctl.tar.gz"), "CC");
    writeFileSync(join(dir, data + ".dat.tar.gz"), "DDD");
  }
  const signature = join(cache, "signed-1-r0", control + ".sig.tar.gz");
  await assert.rejects(stage(), /ENOENT/);
  writeFileSync(signature, "X");
  await assert.rejects(stage(), /signature differs/);
  writeFileSync(signature, "SS");
  await assert.rejects(stage(), /invalid signature length/);
  assert.deepEqual(readdirSync(output), []);
  writeFileSync(signature, "S");
  await stage();
  const dir = join(output, "x86_64");
  assert.equal(readFileSync(join(dir, "unsigned-1-r0.apk"), "utf8"), "CCDDD");
  assert.equal(readFileSync(join(dir, "signed-1-r0.apk"), "utf8"), "SCCDDD");
});
