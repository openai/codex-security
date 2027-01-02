import { imageConfig } from "../bin/optimize-container/scripts/archive.mjs";
import { test } from "bun:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";
import {
  addTransferCosts,
  measureTransfer,
} from "../bin/optimize-container/scripts/transfer.mjs";
import {
  archive,
  octal,
  paxExtension,
  tarRecord,
} from "./package-tar-fixtures.js";

function layer(contents: string) {
  const data = Buffer.from(contents);
  const hash = createHash("sha256").update(data).digest("hex");
  const name = "blobs/sha256/" + hash;
  return {
    digest: "sha256:" + hash,
    name,
    record: tarRecord(data, { name }),
    bytes: gzipSync(data, { level: 6 }).length,
  };
}

function image(Id: string, ...layers: ReturnType<typeof layer>[]) {
  return { Id, RootFS: { Layers: layers.map((layer) => layer.digest) } };
}

function save(data: Buffer, failure?: Error) {
  const calls: string[][] = [];
  let killed = false;
  const child = {
    kill: () => {
      killed = true;
    },
  };
  async function* stream() {
    for (let i = 0; i < data.length; i += 317) yield data.subarray(i, i + 317);
  }
  return {
    calls,
    killed: () => killed,
    async invoke(
      args: string[],
      input: unknown,
      read: (p: typeof child, s: AsyncIterable<Buffer>) => Promise<unknown>,
    ) {
      assert.equal(input, undefined);
      calls.push(args);
      const stdout = await read(child, stream());
      if (failure) throw failure;
      return { stdout };
    },
  };
}

test("gzip transfer reuses identical content across parents and services", async () => {
  const base = layer("base");
  const other = layer("replacement");
  const shared = layer("shared");
  const tools = layer("tools");
  const docker = save(
    archive(
      base.record,
      other.record,
      tools.record,
      shared.record,
      tarRecord(Buffer.from("[]"), { name: "manifest.json" }),
    ),
  );
  const images = [
    image("v1", base, shared),
    image("v2", other, shared),
    image("dev", other, shared, tools),
    image("peer", tools),
  ];
  const byId = new Map(images.map((img) => [img.Id, img]));
  const candidate = {
    id: "v2",
    dev: "dev",
    layerCosts: { update: { app: "v1" } },
  };
  const first = {
    source: { id: "v1", update: "v2" },
    candidates: [candidate],
    coInstalled: [],
  };
  const config = { indexes: [0, null] };
  const report = {
    services: [
      first,
      {
        source: { id: "peer", update: "peer" },
        candidates: [],
        coInstalled: [],
      },
    ],
    coInstalled: [],
    configurations: [config],
    selected: config,
  };
  await addTransferCosts(report, byId, docker.invoke);
  assert.deepEqual(docker.calls, [
    ["image", "save", "v1", "v2", "dev", "peer"],
  ]);
  assert.deepEqual(Reflect.get(report, "transfer"), {
    method: "gzip-6",
    sourceBytes: base.bytes + shared.bytes + tools.bytes,
    sourceUpdateBytes: other.bytes,
    warnings: [],
  });
  assert.deepEqual(Reflect.get(candidate, "transfer"), {
    appBytes: other.bytes + shared.bytes,
    devBytes: other.bytes + shared.bytes + tools.bytes,
    pairBytes: other.bytes + shared.bytes + tools.bytes,
    appIncrementalBytes: other.bytes,
    updateBytes: base.bytes,
  });
  assert.deepEqual(Reflect.get(config, "transfer"), {
    appBytes: other.bytes + shared.bytes + tools.bytes,
    devBytes: other.bytes + shared.bytes + tools.bytes,
    pairBytes: other.bytes + shared.bytes + tools.bytes,
    appIncrementalBytes: other.bytes,
    updateBytes: base.bytes,
  });
});

test("a PAX layer size applies only to the next entry, including when skipped", async () => {
  // Go's tar writer uses a zero size field with a PAX override for large layers.
  const contents = "\0".repeat(1024);
  const blob = layer(contents);
  const config = layer('{"history":[]}');
  const docker = save(
    archive(
      paxExtension({ size: String(contents.length), comment: "é\n9 size=0" }),
      tarRecord(Buffer.from(contents), {
        name: blob.name,
        sizeField: octal(0, 12),
      }),
      config.record,
    ),
  );
  const img = image(config.digest, blob);
  assert.equal(
    (await imageConfig(docker.invoke, img)).toString(),
    '{"history":[]}',
  );
  assert.ok(
    (await measureTransfer([img], docker.invoke)).additional([img]) > 0,
  );
});

test("Docker save errors take precedence over an incomplete archive", async () => {
  const failure = new Error("Docker image failed (1): no space left on device");
  const docker = save(Buffer.alloc(0), failure);
  await assert.rejects(imageConfig(docker.invoke, image("app")), failure);
  assert.equal(docker.killed(), false);
});

test("fleet transfer prices retained blobs and leaves absent rebuilds unknown", async () => {
  const source = layer("original");
  const app = layer("server");
  const dev = layer("tools");
  const byId = new Map([
    ["source", image("source", source)],
    ["app", image("app", app)],
    ["dev", image("dev", app, dev)],
    ["peer", image("peer", dev)],
  ]);
  const hosts = { app: 2, dev: 1, shared: 1 };
  const pair = { id: "app", dev: "dev", layerCosts: { fleet: { hosts } } };
  const report = {
    source: { id: "source" },
    coInstalled: ["peer"],
    candidates: [pair],
  };
  await addTransferCosts(
    report,
    byId,
    save(archive(source.record, app.record, dev.record)).invoke,
  );
  const transfer = Reflect.get(pair, "transfer");
  assert.equal(transfer.updateBytes, null);
  assert.equal(transfer.pairBytes, app.bytes + dev.bytes);
  assert.equal(transfer.fleet.bytes, 4 * app.bytes);
  assert.equal(transfer.fleet.migrationBytes, 4 * app.bytes);
  assert.equal(transfer.fleet.updateBytes, null);
  assert.equal(Reflect.get(report, "transfer").sourceUpdateBytes, null);
});

test("an unavailable transfer estimate leaves the local selection untouched", async () => {
  const a = layer("first");
  const byId = new Map([["app", image("app", a)]]);
  const selected = { id: "app", dev: "app", layerCosts: {} };
  const report = {
    source: { id: "app" },
    candidates: [selected],
    selected,
    coInstalled: [],
  };
  await addTransferCosts(report, byId, save(archive()).invoke);
  assert.match(
    Reflect.get(report, "transfer").warnings[0],
    /uncompressed layer/,
  );
  assert.equal(report.selected, selected);
  assert.equal("transfer" in selected, false);
});

test("a truncated export or a blob with the wrong contents cannot yield an estimate", async () => {
  const a = layer("first");
  const bad = save(archive(tarRecord(Buffer.from("other"), { name: a.name })));
  await assert.rejects(
    measureTransfer([image("app", a)], bad.invoke),
    /does not match/,
  );
  assert.equal(bad.killed(), true);
  const damaged = archive(a.record);
  damaged[0] = 0;
  await assert.rejects(
    measureTransfer([image("app", a)], save(damaged).invoke),
    /checksum/,
  );
  await assert.rejects(
    measureTransfer([image("app", a)], save(a.record.subarray(0, 514)).invoke),
    /Truncated/,
  );
});

test("a local export reads only the requested image config in either archive layout", async () => {
  const config = layer('{"history":[]}');
  const ignored = layer("unrelated layer");
  for (const name of [config.name, config.digest.slice(7) + ".json"]) {
    const docker = save(
      archive(
        ignored.record,
        tarRecord(Buffer.from('{"history":[]}'), { name }),
      ),
    );
    const data = await imageConfig(docker.invoke, image(config.digest));
    assert.equal(data.toString(), '{"history":[]}');
    assert.deepEqual(docker.calls, [["image", "save", config.digest]]);
  }
  await assert.rejects(
    imageConfig(save(archive(ignored.record)).invoke, image(config.digest)),
    /did not include/,
  );

  // Exported configs include build commands that image inspect omits.
  const history = JSON.stringify({
    history: [{ created_by: "RUN " + "x".repeat(2 ** 20) }],
  });
  const large = layer(history);
  const docker = save(archive(large.record));
  const data = await imageConfig(docker.invoke, image(large.digest));
  assert.equal(data.toString(), history);
});
