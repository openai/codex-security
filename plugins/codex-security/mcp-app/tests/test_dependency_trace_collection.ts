import { available, nativeRules } from "./support/native-trace-rules.ts";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFile, readdir, stat, symlink, writeFile } from "node:fs/promises";
import { delimiter, join } from "node:path";
import test, { type TestContext } from "node:test";
import { promisify } from "node:util";
import {
  localProvider,
  sourceFileScopes,
} from "../src/dependency-trace/provider.ts";
import { traceInputSchema } from "../src/dependency-trace/schema.ts";
import {
  boundTraceResponse,
  traceResponse,
} from "../src/dependency-trace/response.ts";
import {
  createDependencyTracer,
  processTrace,
} from "../src/dependency-trace/trace.ts";
import type { TraceScope } from "../src/dependency-trace/types.ts";
import { traceDirectories } from "./support/dependency-trace.ts";

const native = { skip: !(await available("opengrep")) && "opengrep required" };
const hasRg = await available("rg");
const discovery = {
  skip: !(hasRg && (await available("git"))) && "rg and git required",
};
const posix = { skip: discovery.skip || process.platform === "win32" };

async function matchingFiles(root: string, count: number) {
  const files = Array.from(
    { length: count },
    (_, index) => "consumer-" + String(index).padStart(4, "0") + ".py",
  );
  for (const file of files)
    await writeFile(
      join(root, file),
      "from image_lib import decode\ndecode(data)\n",
    );
  return files;
}

async function trackedIgnoredFiles(root: string, count: number) {
  const files = await matchingFiles(root, count);
  // These two files must not combine into one multiline discovery match.
  const nonmatches = ["consumer-import-only.py", "consumer-call-only.py"];
  await writeFile(
    join(root, nonmatches[0]),
    "from image_lib import safe_operation\n",
  );
  await writeFile(join(root, nonmatches[1]), "decode(data)\n");
  await writeFile(join(root, ".gitignore"), "consumer-*.py\n");
  const git = promisify(execFile);
  await git("git", ["init", "-q", root]);
  await git("git", [
    "-C",
    root,
    "add",
    "--force",
    "--",
    ...files,
    ...nonmatches,
  ]);
  return { files, nonmatches };
}

function imageSearch(): TraceScope {
  return {
    kind: "search",
    package: "image-package",
    symbol: "decode",
    rules: nativeRules("decode"),
    source_terms: ["image_lib"],
    path: ".",
  };
}

function fileTrace(files: string[], time_budget_ms: number, max_hops = 0) {
  return {
    package: "image-package",
    symbol: "decode",
    rules: nativeRules("decode"),
    files,
    source_only: true,
    max_hops,
    time_budget_ms,
  };
}

test("requests admit more than 64 paths for both exact and discovery scopes", () => {
  const items = Array.from({ length: 65 }, (_, i) => "src/file-" + i);
  const base = fileTrace(items, 60000);
  assert.deepEqual(traceInputSchema.parse(base).files, items);
  assert.deepEqual(
    traceInputSchema.parse({ ...base, files: undefined, paths: items }).paths,
    items,
  );
});

test(
  "native exact-file results reuse unchanged batches and invalidate only a changed file's batch",
  native,
  async (t) => {
    const root = await traceDirectories(t).create("trace-exact-");
    const files = await matchingFiles(root, 65);
    const provider = localProvider(root);
    const runs = t.mock.method(provider, "run");
    const tracer = createDependencyTracer(root, provider, 2);
    t.after(() => tracer.close());
    const request = traceInputSchema.parse(fileTrace(files, 60000));
    async function hits() {
      const result = await tracer.trace(request);
      assert.equal(result.complete, true, result.limits.join(", "));
      return result.scopes
        .flatMap(({ evidence }) => evidence.map((item) => item.source))
        .sort();
    }
    assert.deepEqual(await hits(), files);
    const initial = runs.mock.callCount();
    assert(initial > 1 && initial < files.length);
    assert.deepEqual(await hits(), files);
    assert.equal(runs.mock.callCount(), initial);
    await writeFile(join(root, files[0]), "import image_lib\n");
    assert.deepEqual(await hits(), files.slice(1));
    assert.equal(runs.mock.callCount(), initial + 1);
  },
);

test(
  "ripgrep and force-tracked ignored discovery both yield all files beyond the cutoff",
  discovery,
  async (t) => {
    const root = await traceDirectories(t).create("trace-ignored-");
    const { files } = await trackedIgnoredFiles(root, 641);
    const provider = localProvider(root);
    t.after(provider.close);
    const lookup = async () => {
      const result = await provider.run(
        imageSearch(),
        new AbortController().signal,
      );
      assert.equal(result.complete, true, result.reason ?? "incomplete");
      assert.deepEqual(
        result.next.flatMap((s) => s.files),
        files,
      );
      assert(
        result.next.every(
          (scope) => scope.kind === "source_batch" && scope.files.length <= 16,
        ),
      );
    };
    await lookup();
    await writeFile(join(root, ".gitignore"), "");
    await lookup();
  },
);

test("collection completes beyond 256 batches and projection preserves the full host result", async () => {
  const files = Array.from({ length: 4097 }, (_, i) =>
    i === 0 ? "src/adapter/image.py" : "src/consumer-" + i + ".py",
  );
  const result = await processTrace(
    {
      ...fileTrace(files, 10000),
      files: undefined,
      paths: ["src/adapter", "."],
      source_terms: ["image_lib"],
    },
    async (scope) => {
      if (scope.kind === "search")
        return {
          complete: true,
          evidence: [],
          next: sourceFileScopes(
            scope,
            scope.path === "." ? files : files.slice(0, 1),
          ),
        };
      assert.equal(scope.kind, "source_batch");
      return {
        complete: true,
        next: [],
        evidence: scope.files.map((source) => ({
          source,
          line: 2,
          step: {
            from: { kind: "file", name: source },
            relation: "candidate_call",
            calleeText: "decode",
          },
        })),
        textMatches: scope.files.map((source) => ({
          source,
          line: 1,
          text: "image_lib",
        })),
      };
    },
    3,
  );
  assert.equal(result.scopes.flatMap((s) => s.evidence).length, files.length);
  const full = traceResponse(result);
  const view = boundTraceResponse(full);
  assert.equal(view.coverage.complete, true);
  assert.equal(view.truncated, true);
  assert(view.trace.length <= 128);
  assert(Buffer.byteLength(JSON.stringify(view)) <= 32 * 1024);
  const expected = files.sort();
  assert.deepEqual(full.trace.map((item) => item.from.name).sort(), expected);
  assert.deepEqual(
    full.textMatches.map((item) => item.source).sort(),
    expected,
  );
});
test("filename discovery is not cut off by the native diagnostic byte budget", async (t) => {
  if (process.platform === "win32") return t.skip("POSIX executable fixture");
  const dirs = traceDirectories(t);
  const root = await dirs.create("trace-long-filename-list-");
  const tools = await dirs.create("trace-filename-tool-");
  const linked = await dirs.create("trace-linked-tool-");
  const inheritedPath = join(tools, "inherited-path");
  await writeFile(join(root, "rg"), "#!/bin/sh\nexit 1\n", { mode: 0o755 });
  await symlink(join(root, "rg"), join(linked, "rg"));
  await writeFile(
    join(tools, "rg"),
    `#!${process.execPath}\n` +
      `process.getBuiltinModule("node:fs").writeFileSync(${JSON.stringify(inheritedPath)}, process.env.PATH);\n` +
      "const root = process.argv.at(-1);\n" +
      'const prefix = "component-".repeat(20);\n' +
      'const files = Array.from({length:8000},(_,i)=>root+"/"+prefix+"/"+prefix+"/consumer-"+i+".py");\n' +
      'process.stdout.write(files.join("\\0")+"\\0");\n',
    { mode: 0o755 },
  );
  const originalPath = process.env.PATH;
  process.env.PATH = [root, tools, linked, originalPath].join(delimiter);
  t.after(() => {
    if (originalPath === undefined) delete process.env.PATH;
    else process.env.PATH = originalPath;
  });
  const provider = localProvider(root);
  t.after(provider.close);
  const result = await provider.run(
    imageSearch(),
    new AbortController().signal,
  );
  assert.equal(
    result.complete,
    true,
    result.reason ?? "incomplete filename discovery",
  );
  const inherited = (await readFile(inheritedPath, "utf8")).split(delimiter);
  assert.equal(inherited[0], tools);
  assert.ok(!inherited.includes(root));
  assert.ok(!inherited.includes(linked));
  const files = result.next.flatMap(({ files = [] }) => files);
  assert.equal(files.length, 8000);
  assert.ok(files.at(-1)?.endsWith("consumer-999.py"));
});

test(
  "incomplete filename lists retain verified entries and report a gap",
  posix,
  async (t) => {
    const dirs = traceDirectories(t);
    const root = await dirs.create("partial-list-");
    const tools = await dirs.create("partial-list-tool-");
    const output = join(root, "match.py") + "\0" + join(root, "partial");
    await writeFile(
      join(tools, "rg"),
      `#!${process.execPath}\nprocess.stdout.write(${JSON.stringify(output)});\n`,
      { mode: 0o755 },
    );
    const originalPath = process.env.PATH;
    process.env.PATH = [tools, originalPath].join(delimiter);
    t.after(() => {
      if (originalPath === undefined) delete process.env.PATH;
      else process.env.PATH = originalPath;
    });
    const provider = localProvider(root);
    t.after(provider.close);
    const result = await provider.run(
      imageSearch(),
      new AbortController().signal,
    );
    assert.equal(result.complete, false);
    assert.match(result.reason ?? "", /Incomplete filename list/);
    assert.deepEqual(
      result.next.flatMap((scope) => scope.files ?? []),
      ["match.py"],
    );
  },
);

async function descriptorLauncherFixture(
  t: TestContext,
  mode: "closing" | "unrelated" | "abort",
) {
  const dirs = traceDirectories(t);
  const root = await dirs.create("trace-descriptor-source-");
  const tools = await dirs.create("trace-descriptor-launcher-");
  const { files, nonmatches } = await trackedIgnoredFiles(root, 20);
  const originalPath = process.env.PATH;
  const log = join(tools, "calls.jsonl");
  const started = join(tools, "stdin-started");
  await writeFile(join(tools, "package.json"), '{"type":"commonjs"}\n');
  await writeFile(
    join(tools, "rg"),
    `#!/usr/bin/env node
const fs = require('node:fs');
const {spawnSync} = require('node:child_process');
const args = process.argv.slice(2);
const fds = args.filter(arg => arg.startsWith('/dev/fd/'));
const stdin = args.includes('-');
const mode = ${JSON.stringify(mode)};
fs.appendFileSync(${JSON.stringify(log)},JSON.stringify({batch:!!fds.length,stdin})+'\\n');
if (mode==='unrelated' && fds.length) {
  process.stderr.write('synthetic unrelated rg failure: /dev/fd/999: Bad file descriptor (os error 9)\\n');
  process.exit(2);
}
// Force the fallback to rewind the input to offset zero.
for(const fd of fds) fs.readSync(Number(fd.split('/').at(-1)),Buffer.alloc(4096),0,4096,null);
if (mode==='abort' && stdin) {
  fs.writeFileSync(${JSON.stringify(started)},'ready');
  setInterval(()=>{},1000);
} else {
  const result=spawnSync('rg',args,{stdio:'inherit',env:{...process.env,PATH:${JSON.stringify(originalPath)}}});
  process.exit(result.status??1);
}
`,
    { mode: 0o755 },
  );
  process.env.PATH = tools + delimiter + originalPath;
  t.after(() => {
    if (originalPath === undefined) delete process.env.PATH;
    else process.env.PATH = originalPath;
  });
  const identities = await Promise.all(
    [...files, ...nonmatches].map((file) => stat(join(root, file))),
  );
  const provider = localProvider(root);
  t.after(provider.close);
  return {
    provider,
    files,
    started,
    calls: async () =>
      (await readFile(log, "utf8"))
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as { batch: boolean; stdin: boolean }),
    async assertClosed() {
      for (const fd of await readdir("/dev/fd")) {
        const info = await stat("/dev/fd/" + fd).catch(() => undefined);
        assert.ok(
          !info ||
            !identities.some(
              (source) => source.dev === info.dev && source.ino === info.ino,
            ),
          "source descriptor remained open",
        );
      }
    },
  };
}

const descriptorSearch: TraceScope = imageSearch();

test(
  "tracked ignored descriptor fallback preserves offset-zero matches and caches launcher support",
  posix,
  async (t) => {
    const fixture = await descriptorLauncherFixture(t, "closing");
    const result = await fixture.provider.run(
      descriptorSearch,
      new AbortController().signal,
    );
    assert.equal(
      result.complete,
      true,
      result.reason ?? "incomplete discovery",
    );
    assert.deepEqual(
      new Set(result.next.flatMap(({ files = [] }) => files)),
      new Set(fixture.files),
    );
    const calls = await fixture.calls();
    assert.equal(calls.filter((call) => call.batch).length, 1);
    assert.equal(calls.filter((call) => call.stdin).length, 22);
    await fixture.assertClosed();
  },
);

test(
  "tracked ignored descriptor errors do not retry an unrelated tool failure",
  posix,
  async (t) => {
    const fixture = await descriptorLauncherFixture(t, "unrelated");
    const result = await fixture.provider.run(
      descriptorSearch,
      new AbortController().signal,
    );
    assert.equal(result.complete, false);
    assert.match(result.reason ?? "", /synthetic unrelated rg failure/);
    const calls = await fixture.calls();
    assert.equal(calls.filter((call) => call.batch).length, 1);
    assert.equal(calls.filter((call) => call.stdin).length, 0);
    await fixture.assertClosed();
  },
);

test(
  "tracked ignored descriptor fallback propagates cancellation and closes source handles",
  { ...posix, timeout: 10000 },
  async (t) => {
    const fixture = await descriptorLauncherFixture(t, "abort");
    const controller = new AbortController();
    t.after(() => controller.abort());
    const pending = fixture.provider.run(descriptorSearch, controller.signal);
    const deadline = Date.now() + 5000;
    while (!(await stat(fixture.started).catch(() => undefined))) {
      assert.ok(Date.now() < deadline, "stdin fallback did not start");
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    controller.abort();
    await assert.rejects(pending, { name: "AbortError" });
    await fixture.assertClosed();
  },
);

test("mixed exact scopes separate language batches and route manifests directly", () => {
  const files = ["a.py", "a.js", "package.json", "b.py", "a.py", "README.md"];
  const groups = (scope: TraceScope) =>
    sourceFileScopes(scope, files)
      .map((s) => (s.kind === "source_batch" ? s.files : s.path))
      .sort();
  assert.deepEqual(groups(imageSearch()), [
    ["README.md"],
    ["a.js"],
    ["a.py", "b.py"],
    "package.json",
  ]);
  assert.deepEqual(groups({ kind: "search", path: ".", package: "sample" }), [
    "README.md",
    ["a.js"],
    ["a.py", "b.py"],
    "package.json",
  ]);
});
test(
  "exact source batches retain path and size failures alongside valid evidence",
  native,
  async (t) => {
    const dirs = traceDirectories(t);
    const root = await dirs.create("trace-batch-invalid-");
    await writeFile(
      join(root, "valid.py"),
      "def caller(data):\n    return decode(data)\n",
    );
    await writeFile(join(root, "large.py"), Buffer.alloc(1024 * 1024 + 1));
    await writeFile(
      join(root, "package.json"),
      '{"dependencies":{"image-package":"1.0.0"}}',
    );
    await writeFile(join(root, "README.md"), "image-package");
    const tracer = createDependencyTracer(root, localProvider(root), 2);
    t.after(() => tracer.close());
    const result = await tracer.trace(
      fileTrace(
        ["valid.py", "large.py", "../outside.py", "package.json", "README.md"],
        60000,
      ),
    );
    assert.equal(result.complete, false);
    const batch = result.scopes.find(
      ({ scope }) => scope.kind === "source_batch",
    )!;
    assert.equal(batch.complete, false);
    assert.match(batch.reason ?? "", /exceeds/);
    assert.match(batch.reason ?? "", /checkout/);
    assert.deepEqual(
      new Set(batch.evidence.map(({ source }) => source)),
      new Set(["valid.py"]),
    );
    const manifest = result.scopes.find(
      ({ scope }) => scope.path === "package.json",
    )!;
    assert.equal(manifest.complete, true);
    assert.ok(
      manifest.evidence.some(({ step }) => step.relation === "depends_on"),
    );
    assert.match(
      result.scopes.find(({ scope }) => scope.files?.includes("README.md"))!
        .reason ?? "",
      /skipped/,
    );
  },
);

test("cancellation reaches exact-file source batches at zero hops", async () => {
  const controller = new AbortController();
  let observed = false;
  setImmediate(() => controller.abort(new Error("cancelled")));
  await assert.rejects(
    processTrace(
      fileTrace(["a.py", "b.py"], 10000),
      async (scope, signal) => {
        assert.equal(scope.kind, "source_batch");
        await new Promise<void>((resolve) =>
          signal.addEventListener(
            "abort",
            () => {
              observed = true;
              resolve();
            },
            { once: true },
          ),
        );
        return { evidence: [], next: [], complete: true };
      },
      2,
      controller.signal,
    ).finally(() => assert.equal(observed, true)),
    /cancelled/,
  );
});

test(
  "changed source during native analysis cannot be cached for an identical retry",
  native,
  async (t) => {
    const root = await traceDirectories(t).create("trace-edit-");
    const path = join(root, "mutable.py");
    const bytes = "decode(data)\n";
    await writeFile(path, bytes);
    const provider = localProvider(root);
    const original = provider.run.bind(provider);
    let reads = 0;
    provider.run = async (scope, signal) => {
      const result = await original(scope, signal);
      if (++reads === 1) await writeFile(path, "# modified");
      return result;
    };
    const tracer = createDependencyTracer(root, provider, 2);
    t.after(() => tracer.close());
    const request = fileTrace(["mutable.py"], 60000);
    const stale = await tracer.trace(request);
    assert.equal(stale.complete, false);
    assert.match(stale.scopes[0].reason ?? "", /Source changed/);
    await writeFile(path, bytes);
    const retried = await tracer.trace(request);
    assert.equal(retried.complete, true);
    assert.equal(reads, 2);
    assert.equal(retried.scopes[0].evidence[0]?.step.calleeText, "decode");
  },
);
