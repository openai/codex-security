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
  const signature = `${hash("sha1", "CC")}.sig.tar.gz`;
  const control = `${hash("sha1", "CC")}.ctl.tar.gz`;
  const data = `${hash("sha256", "DDD")}.dat.tar.gz`;
  function fixture(name: string, signed: boolean) {
    const dir = join(cache, `${name}-1-r0`);
    fs.mkdirSync(dir, { recursive: true });
    if (signed) fs.writeFileSync(join(dir, signature), "S");
    fs.writeFileSync(join(dir, control), "CC");
    fs.writeFileSync(join(dir, data), "DDD");
    return {
      name,
      version: "1-r0",
      architecture: "x86_64",
      url: `${repository}/x86_64/${name}-1-r0.apk`,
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
  const first = fixture("first", false);
  const second = fixture("second", true);
  function stage(error?: RegExp, pkg = second) {
    const lock = { version: "v1", contents: { packages: [first, pkg] } };
    fs.writeFileSync(join(root, "lock"), JSON.stringify(lock));
    const script = join(import.meta.dirname, "snapshot-builder.mts");
    const result = spawnSync(
      process.execPath,
      ["--experimental-strip-types", script, "lock", "cache", "out"],
      { cwd: root, encoding: "utf8" },
    );
    assert.equal(result.status, error ? 1 : 0, result.stderr);
    if (error) {
      assert.match(result.stderr, error);
      assert.deepEqual(fs.readdirSync(root).sort(), ["cache", "lock"]);
    }
  }

  const mismatch = /differs from builder lock/;
  const gap = { ...second.control, range: "bytes=2-3" };
  stage(mismatch, { ...second, control: gap });
  stage(/Unexpected package source/, {
    ...second,
    url: "https://example.org/",
  });
  for (const [file, text] of [
    [signature, "X"],
    [control, "CX"],
    [data, "DDX"],
    [data, "DD"],
    [data, "DDDD"],
  ] as const) {
    fs.writeFileSync(join(cache, "second-1-r0", file), text);
    stage(mismatch);
    fixture("second", true);
  }
  stage();
  const apk = (name: string) =>
    fs.readFileSync(join(root, "out", "x86_64", `${name}-1-r0.apk`), "utf8");
  assert.equal(apk("first"), "CCDDD");
  assert.equal(apk("second"), "SCCDDD");
});
