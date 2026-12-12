import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { hash } from "node:crypto";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

test("only publishes complete APKs that match the builder lock", (t) => {
  const root = fs.mkdtempSync(join(tmpdir(), "wolfi-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const repository = "https://packages.wolfi.dev/os";
  const cache = join(root, "cache", encodeURIComponent(repository), "x86_64");
  const control = "CC";
  function fixture(name: string, signature = "") {
    const dir = join(cache, `${name}-1-r0`);
    fs.mkdirSync(dir, { recursive: true });
    let offset = 0;
    function part(suffix: string, bytes: string, key = bytes) {
      if (!bytes) return { range: "", checksum: "" };
      const algorithm = suffix === "dat" ? "sha256" : "sha1";
      const filename = `${hash(algorithm, key)}.${suffix}.tar.gz`;
      fs.writeFileSync(join(dir, filename), bytes);
      const checksum = `${algorithm}-${hash(algorithm, bytes, "base64")}`;
      const start = offset;
      offset += Buffer.byteLength(bytes);
      return { range: `bytes=${start}-${offset - 1}`, checksum };
    }
    return {
      name,
      version: "1-r0",
      architecture: "x86_64",
      url: `${repository}/x86_64/${name}-1-r0.apk`,
      signature: part("sig", signature, control),
      control: part("ctl", control),
      data: part("dat", "\0é"),
    };
  }
  const first = fixture("first");
  const second = fixture("second", "S");
  const script = join(import.meta.dirname, "snapshot-builder.mts");
  const args = ["--experimental-strip-types", script, "lock", "cache", "out"];
  function stage(error?: RegExp, pkg = second) {
    const lock = { version: "v1", contents: { packages: [first, pkg] } };
    fs.writeFileSync(join(root, "lock"), JSON.stringify(lock));
    const { status, stderr } = spawnSync(process.execPath, args, { cwd: root });
    assert.equal(status, error ? 1 : 0, stderr.toString());
    if (error) {
      assert.match(stderr.toString(), error);
      assert.deepEqual(fs.readdirSync(root).sort(), ["cache", "lock"]);
    }
  }

  // A duplicate must not overwrite the first APK or publish a partial repository.
  stage(/EEXIST/, first);
  const mismatch = /differs from builder lock/;
  const gap = { ...second.control, range: "bytes=2-3" };
  stage(mismatch, { ...second, control: gap });
  const url = second.url.replace("packages.wolfi.dev", "example.org");
  stage(/Unexpected package source/, { ...second, url });
  const dir = join(cache, "second-1-r0");
  for (const file of fs.readdirSync(dir)) {
    const path = join(dir, file);
    const original = fs.readFileSync(path, "utf8");
    fs.unlinkSync(path);
    stage(/ENOENT/);
    const short = original.slice(1);
    for (const changed of ["X" + short, short, original + "X"]) {
      fs.writeFileSync(path, changed);
      stage(mismatch);
    }
    fs.writeFileSync(path, original);
  }
  stage();
  const apk = (name: string) =>
    fs.readFileSync(join(root, "out", "x86_64", `${name}-1-r0.apk`));
  assert.deepEqual(apk("first"), Buffer.from("CC\0é"));
  assert.deepEqual(apk("second"), Buffer.from("SCC\0é"));
});
