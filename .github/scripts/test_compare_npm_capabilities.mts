import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { hash } from "node:crypto";
import { test } from "node:test";
import { extname, join as joinPath } from "node:path";
import { gzipSync } from "node:zlib";
import {
  compare,
  download,
  inspect,
  review,
} from "./compare_npm_capabilities.mts";

const zeros = (size: number) => Buffer.alloc(size);
const join = (...parts: Buffer[]) => Buffer.concat(parts);
const sri = (data: Buffer, algorithm = "sha512") =>
  `${algorithm}-${hash(algorithm, data, "base64")}`;

function editHeader(entry: Buffer, offset: number, value: string | Buffer) {
  const result = Buffer.from(entry);
  Buffer.from(value).copy(result, offset);
  result.fill(32, 148, 156);
  const sum = result.subarray(0, 512).reduce((a, b) => a + b, 0);
  result.write(sum.toString(8).padStart(6, "0") + "\0 ", 148);
  return result;
}

function record(
  path: string,
  contents: string | Buffer = "",
  mode = 0o644,
  root = "package",
) {
  const data = Buffer.from(contents);
  const header = zeros(512);
  header.write(root + "/" + path, 0);
  header.write(mode.toString(8).padStart(7, "0"), 100);
  header.write(data.length.toString(8).padStart(11, "0"), 124);
  header.write("ustar\x0000", 257);
  return editHeader(
    join(header, data, zeros((512 - (data.length % 512)) % 512)),
    156,
    "0",
  );
}

type Fields = Record<string, unknown> & { name?: string; version?: string };
type Files = Record<string, string | Buffer>;
function manifest(fields: Fields = {}, root = "package") {
  return record(
    "package.json",
    JSON.stringify({ name: "example", version: "1.0.0", ...fields }),
    0o644,
    root,
  );
}
const tar = (...entries: Buffer[]) => gzipSync(join(...entries, zeros(1024)));
const archive = (...entries: Buffer[]) => tar(manifest(), ...entries);
const read = (data: Buffer, fields: Fields = {}) =>
  inspect(data, sri(data), fields.name ?? "example", fields.version ?? "1.0.0");
function snapshot(files: Files = {}, fields: Fields = {}) {
  return read(
    tar(
      manifest(fields),
      ...Object.entries(files).map(([path, data]) => record(path, data)),
    ),
    fields,
  );
}

test("directory bins expand only visible archive members and implicit folders", () => {
  const files = {
    "bin/tool": "",
    "bin/tools/nested": "",
    "bin/.hidden": "",
    "bin/tools/.hidden/private": "",
    "bin-other/outside": "",
  };
  const fields = { directories: { bin: "./bin" } };
  const report = compare(snapshot(files), snapshot(files, fields));
  assert.deepEqual(report.new_executable_members, []);
  assert.deepEqual(
    { ...report.manifest_changes["bin"] },
    {
      tool: { old: null, new: "bin/tool" },
      tools: { old: null, new: "bin/tools" },
      nested: { old: null, new: "bin/tools/nested" },
    },
  );
  assert.throws(
    () => snapshot({ ...files, "bin/nested": "" }, fields),
    /Ambiguous npm command/,
  );
});

test("normalizes scoped string, array and map bins", () => {
  const explicit = { example: "bin/example" };
  for (const bin of [
    "./bin/example",
    ["bin/example"],
    ["bin\\example"],
    explicit,
  ]) {
    const result = snapshot(
      { "bin/example": "", "other/fallback": "" },
      { name: "@scope/example", directories: { bin: "other" }, bin },
    ).capabilities;
    assert.deepEqual(result.bin, explicit);
    assert.deepEqual(result.binDirectory, {});
  }
});

test("preserves declaration order even if targets normalize to the same path", () => {
  const files = { "bin/tool": "#!/usr/bin/env node" };
  const literal = (bin: string | string[]) => ({ bin, declaration: bin });
  const map = (...entries: string[][]) => ({
    bin: Object.fromEntries(entries),
    declaration: { entries },
  });
  const alias = ["group:tool", "bin:tool"];
  const link = ["tool", "bin/tool"];
  const tool = { tool: "bin/tool" };
  for (const [before, after, expected] of [
    [literal("bin:tool"), literal("bin/tool"), { example: "bin/tool" }],
    [literal(["bin:tool"]), literal(["bin/tool"]), tool],
    [map(["tool", "bin:tool"]), map(link), tool],
    [map(alias, link), map(link, alias), tool],
  ] as const) {
    const old = snapshot(files, { bin: before.bin });
    const current = snapshot(files, { bin: after.bin });
    assert.deepEqual(old.capabilities.bin, expected);
    assert.deepEqual(current.capabilities.bin, expected);
    const changes = compare(old, current).manifest_changes;
    assert.deepEqual(changes["declarations"]?.["bin"], {
      old: before.declaration,
      new: after.declaration,
    });
  }
});

test("normalizes empty bins before expanding directories", () => {
  const files = { "bin/tool": "" };
  const directories = { bin: "bin" };
  const implicit = snapshot(files, { directories });
  for (const bin of [
    {},
    [],
    { tool: "" },
    ["."],
    ["tools/."],
    ["tools/sub/.."],
  ]) {
    const conditional = snapshot(files, { directories, bin });
    assert.deepEqual(conditional.capabilities.bin, { tool: "bin/tool" });
    assert.deepEqual(
      compare(conditional, implicit).manifest_changes["binDirectory"]?.[
        "requiresEmptyBinRemoval"
      ],
      { old: true, new: false },
    );
  }
});

test("universal Mach-O architecture tables need a complete Mach-O slice", () => {
  for (const wide of [true, false])
    for (const little of [true, false]) {
      const binary = zeros(120);
      const write32 = (value: number, at: number) =>
        little
          ? binary.writeUInt32LE(value, at)
          : binary.writeUInt32BE(value, at);
      const write = (value: number, at: number) =>
        !wide
          ? write32(value, at)
          : little
            ? binary.writeBigUInt64LE(BigInt(value), at)
            : binary.writeBigUInt64BE(BigInt(value), at);
      write32(wide ? 0xcafebabf : 0xcafebabe, 0);
      write32(2, 4);
      // PowerPC archive followed by an x86_64 Mach-O slice.
      const second = wide ? 40 : 28;
      write32(18, 8);
      write(80, 16);
      write(8, wide ? 24 : 20);
      write32(0x1000007, second);
      write(88, second + 8);
      write(32, second + (wide ? 16 : 12));
      binary.write("!<arch>\n", 80);
      binary.writeUInt32BE(0xcffaedfe, 88);
      const files = {
        tool: binary,
        partial: binary.subarray(0, -1),
        truncated: binary.subarray(0, 10),
        "wrong-slice": join(binary.subarray(0, 88), zeros(32)),
      };
      assert.deepEqual([...snapshot(files).native], ["tool"]);
    }
});

test("extensionless Node commands and native headers", () => {
  const native = {
    elf: "\x7fELF",
    macho: Buffer.from("cffaedfe", "hex"),
    wasm: "\0asm",
    pe: "MZ" + "\0".repeat(58) + "\x40\0\0\0PE\0\0",
  };
  const scripts = {
    environment: "#!/usr/bin/env node\r\nprocess.env.SETTING",
    network: "#!/usr/bin/env -S node --debug\nfetch(url)",
    filesystem: "#!/usr/bin/node\nrequire('fs')",
  };
  const report = compare(
    snapshot(),
    snapshot({
      ...native,
      ...scripts,
      shell: "#!/bin/sh\n# process.env.EXAMPLE",
      "Example.class": join(
        Buffer.from("cafebabe0000003d", "hex"),
        zeros(2048),
      ),
      text: "MZ" + "\0".repeat(70),
    }),
  );
  assert.deepEqual(report.new_native_or_wasm, Object.keys(native).sort());
  assert.deepEqual(
    report.new_static_signals.map((s) => [s.file, s.category, s.line]),
    Object.keys(scripts)
      .sort()
      .map((key) => [key, key, 2]),
  );
});

test("built-in module signals require a complete module name", () => {
  const result = compare(
    snapshot({
      "index.js": "require('planet'); require('memfs'); require('isolated-vm')",
    }),
    snapshot({
      "index.js":
        "require('net'); require('fs'); require('vm'); require('node:dns/promises')",
    }),
  );
  assert.deepEqual(result.removed_static_signals, []);
  assert.deepEqual(
    result.new_static_signals.map(({ signal }) => signal),
    ["vm", "fs", "net", "node:dns/promises"],
  );
});

test("reports the effective native install hook", () => {
  for (const [file, fields, expected] of [
    ["binding.gyp", {}, "node-gyp rebuild"],
    ["nested/binding.gyp", {}, undefined],
    ["binding.gyp", { gypfile: false }, undefined],
    ["binding.gyp", { scripts: { preinstall: "prepare" } }, undefined],
    ["binding.gyp", { scripts: { install: "custom" } }, "custom"],
  ] as const) {
    const result = compare(snapshot(), snapshot({ [file]: "" }, fields));
    assert.equal(
      result.manifest_changes["lifecycle"]?.["install"]?.new,
      expected,
    );
  }
});

test("reports changes with source locations and lifecycle hooks", () => {
  const old = snapshot({ "index.js": "process.env.A" });
  const scripts = { postinstall: "node setup.js", prepublish: "build" };
  const version = "1.1.0";
  const data = tar(
    manifest({ version, scripts: { ...scripts, test: "tests" } }),
    record("index.js", "import fs from 'node:fs';\nfetch('/'); fetch('/')"),
    record("addon.node", "native", 0o755),
  );
  const result = compare(old, read(data, { version }));
  assert.deepEqual(
    Object.fromEntries(
      Object.entries(result.manifest_changes["lifecycle"]!).map(
        ([key, value]) => [key, value.new],
      ),
    ),
    scripts,
  );
  assert.deepEqual(result.new_native_or_wasm, ["addon.node"]);
  assert.deepEqual(result.new_executable_members, ["addon.node"]);
  assert.deepEqual(
    result.new_static_signals.map((s) => [s.category, s.line]),
    [
      ["filesystem", 1],
      ["network", 2],
    ],
  );
  assert.equal(result.removed_static_signals[0]?.signal, "process.env.A");
  assert.deepEqual(
    result.changed_files.map((item) => item.file),
    ["addon.node", "index.js", "package.json"],
  );
  assert.deepEqual(result.changed_files[1], {
    file: "index.js",
    status: "modified",
    old_categories: ["environment"],
    new_categories: ["filesystem", "network"],
  });
});

test("verifies archive hash and manifest identity", () => {
  const data = archive();
  inspect(data, sri(data, "sha256"), "example", "1.0.0");
  assert.throws(
    () => inspect(join(data, Buffer.from("x")), sri(data), "example", "1.0.0"),
    /SRI mismatch/,
  );
  assert.throws(() => read(data, { name: "other" }), /identity/);
});

test("limits compressed, expanded and manifest bytes", () => {
  assert.throws(
    () => read(zeros(16 * 1024 * 1024 + 1)),
    /compressed-byte limit/,
  );
  assert.throws(
    () => read(gzipSync(zeros(48 * 1024 * 1024 + 1))),
    /decompressed-byte limit/,
  );
  assert.throws(
    () => read(tar(record("package.json", zeros(4 * 1024 * 1024 + 1)))),
    /manifest-byte limit/,
  );
});

test("accepts adjacent gzip members but rejects invalid stream boundaries and trailers", () => {
  const prefix = gzipSync(record("code.js", "eval('x')"));
  const tail = archive();
  assert.ok(read(join(prefix, tail, zeros(64))).digests.has("code.js"));
  const flags = Buffer.from(tail);
  flags[3] = flags[3]! | 32;
  const corrupt = Buffer.from(tail);
  corrupt[tail.length - 1] = corrupt[tail.length - 1]! ^ 1;
  assert.throws(() => read(join(tail, zeros(1), prefix)), /gzip padding/);
  for (const invalid of [flags, tail.subarray(0, -1), corrupt])
    assert.throws(() => read(invalid));
});

test("rejects tar records hidden after a terminator or bad checksum", () => {
  const hidden = record("extra.js", "eval('hidden')");
  const bad = record("bad.js");
  bad.write("x");
  for (const separator of [zeros(512), bad, zeros(1024)])
    assert.throws(
      () => read(archive(separator, hidden)),
      /terminator|checksum/,
    );
});

test("rejects ambiguous headers and extensions", () => {
  const member = record("hidden", record("extra.js", "eval('hidden')"));
  for (const [offset, value] of [
    [0, "package/hidden/"],
    [0, Buffer.from("package/\xff", "latin1")],
    [156, "2"],
    [157, "target"],
    [124, "0000000_2000"],
    [257, "ustar "],
    [346, "x"],
  ] as const)
    assert.throws(() => read(archive(editHeader(member, offset, value))));
  for (const pax of [
    "GNU.sparse.map=4194304,0\nGNU.sparse.size=4194304\n",
    "path=package/" + "x".repeat(10000),
  ])
    assert.throws(
      () =>
        read(
          archive(
            editHeader(record("PaxHeader", pax), 156, "x"),
            record("x.js"),
          ),
        ),
      /extension/,
    );
});

test("npm strips one root, allows timestamps and large regular members", () => {
  const data = tar(
    editHeader(manifest({}, "node"), 476, "15245630055\0".repeat(2)),
    record("large.bin", zeros(5 * 1024 * 1024), 0o644, "node"),
  );
  assert.deepEqual(
    [...read(data).digests.keys()],
    ["package.json", "large.bin"],
  );
});

test("rejects ambiguous and nonportable paths", () => {
  for (const paths of [
    ["Main.js", "main.js"],
    ["Straße.js", "STRAẞE.js"],
    ["é.js", "e\u0301.js"],
    ["C:package.json"],
    ["C:/package.json"],
    ["../escape.js"],
    ["file.js."],
    ["NUL.js"],
    ["package.json/child.js"],
    ["dir/child.js", "DIR"],
    ["bin/one.js", "BIN/two.js"],
  ])
    assert.throws(() =>
      read(archive(...paths.map((path) => record(path, "x")))),
    );
});

test("requires UTF-8 JSON for npm manifests", () => {
  const text = '{"name":"example","version":"1.0.0"}';
  for (const value of [
    Buffer.from(text, "utf16le"),
    text.slice(0, -1) + ',"x":NaN}',
  ])
    assert.throws(() => read(tar(record("package.json", value))));
});

test("reports uninspected on invalid manifests or incomplete fetch", async (t) => {
  const old = archive();
  const args = [
    "example",
    "1.0.0",
    "1.1.0",
    "--old-integrity",
    sri(old),
    "--new-integrity",
  ];
  const candidate = (fields: Fields) =>
    tar(manifest({ version: "1.1.0", ...fields }), record("bin/tool"));
  const current = candidate({});
  let response: Buffer | undefined;
  t.mock.method(globalThis, "fetch", async (url: string) => {
    const data = url.endsWith("1.0.0.tgz") ? old : response;
    if (!data) throw new Error("Incomplete read");
    return new Response(new Uint8Array(data));
  });
  response = current;
  assert.equal((await review([...args, sri(response)])).status, "inspected");
  for (response of [
    tar(
      record(
        "package.json",
        '{"name":"example","version":"1.1.0","bin":' +
          "[".repeat(1500) +
          "0" +
          "]".repeat(1500) +
          "}",
      ),
    ),
    candidate({ bin: [null] }),
    candidate({ directories: { bin: "bin\0" } }),
    candidate({ bin: ["tools\\."], directories: { bin: "bin" } }),
    candidate({ bin: ["tools/__proto__"], directories: { bin: "bin" } }),
    candidate({ bin: { example: { nested: "value" } } }),
    undefined,
  ])
    assert.equal(
      (await review([...args, sri(response ?? old)])).status,
      "uninspected",
    );
  const cli = joinPath(
    import.meta.dirname,
    "compare_npm_capabilities" + extname(import.meta.filename),
  );
  const run = spawnSync(
    process.execPath,
    [
      "--experimental-strip-types",
      cli,
      "../bad",
      ...args.slice(1),
      sri(current),
    ],
    { encoding: "utf8" },
  );
  assert.equal(run.status, 1, run.stderr);
  assert.equal(JSON.parse(run.stdout).status, "uninspected");
});

test("failed and oversized registry responses cancel the download", async (t) => {
  const chunk = new Uint8Array(8 * 1024 * 1024);
  let response: Response;
  t.mock.method(globalThis, "fetch", async () => response);
  async function check(
    init: ResponseInit,
    reason: RegExp,
    ...chunks: Uint8Array[]
  ) {
    const cancel = t.mock.fn();
    const body = new ReadableStream(
      {
        pull(controller) {
          const next = chunks.shift();
          if (next) controller.enqueue(next);
          else controller.close();
        },
        cancel,
      },
      { highWaterMark: 0 },
    );
    response = new Response(body, init);
    await assert.rejects(download("example", "1.0.0"), reason);
    assert.equal(cancel.mock.callCount(), 1);
  }
  const limit = /compressed-byte limit/;
  await check({ status: 403 }, /HTTP 403/);
  // An oversized header must be sufficient even when no body bytes arrive.
  await check({ headers: { "Content-Length": "16777217" } }, limit);
  await check({}, limit, chunk, chunk, Uint8Array.of(0));
});

test("fetch uses only the canonical registry URL and forbids redirects", async (t) => {
  const request = t.mock.method(globalThis, "fetch", async () =>
    Response.redirect("https://example.invalid/payload.tgz"),
  );
  await assert.rejects(download("@scope/example", "1.2.3"), /HTTP 302/);
  for (const name of ["https://elsewhere", "../escape", "@scope/../../escape"])
    await assert.rejects(download(name, "1.2.3"), /Invalid npm package name/);
  assert.equal(request.mock.callCount(), 1);
  const [url, options] = request.mock.calls[0]!.arguments;
  assert.equal(
    url,
    "https://registry.npmjs.org/@scope/example/-/example-1.2.3.tgz",
  );
  assert.equal(options?.redirect, "error");
});
