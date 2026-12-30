import { available, nativeRules } from "./support/native-trace-rules.ts";
import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import fs, { mkdir, rename, rm, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test, { after, type TestContext } from "node:test";
import { promisify } from "node:util";

import { localProvider as createProvider } from "../src/dependency-trace/provider.ts";
import { importSource, syncBuiltinMocks } from "./import-module.ts";
import { traceResponse } from "../src/dependency-trace/response.ts";
import { createDependencyTracer } from "../src/dependency-trace/trace.ts";
import type { TraceScope } from "../src/dependency-trace/types.ts";
import { writeSources } from "./support/dependency-trace.ts";
import { testDirectories } from "./support/temporary-directories.ts";
import { replaceEnvironment } from "./support/environment.ts";

function localProvider(root: string) {
  const provider = createProvider(root);
  after(provider.close);
  return provider;
}

const rg = await available("rg");
const opengrep = await available("opengrep");
const native = { skip: !opengrep && "opengrep required" };
const both = { skip: (!opengrep || !rg) && "opengrep and rg required" };
const signal = new AbortController().signal;
const file: TraceScope = {
  kind: "file",
  package: "image_lib",
  symbol: "decode",
  rules: nativeRules("decode"),
  path: "example.py",
};
const search: TraceScope = { ...file, kind: "search", path: "." };

test("malformed native diagnostics cannot certify a complete trace", async (t) => {
  if (process.platform === "win32") return t.skip("POSIX fixture");
  const dirs = testDirectories(t);
  const root = await dirs.create("native-source-");
  const bin = await dirs.create("native-tool-");
  await writeFile(join(root, "example.py"), "print(1)");
  const reply = {
    results: [],
    errors: { diagnostic: "incomplete" },
    paths: { scanned: ["input-0.py"] },
  };
  await writeFile(
    join(bin, "opengrep"),
    `#!/bin/sh
if [ "$1" = --version ]; then echo fixture; else echo '${JSON.stringify(reply)}'; fi
`,
    { mode: 0o700 },
  );
  t.after(replaceEnvironment({ PATH: bin }));
  const result = await localProvider(root).run(file, signal);
  assert.equal(result.complete, false);
  assert.match(result.reason ?? "", /Invalid OpenGrep result/);
});

test("project references cite launch and CI records without assigning ownership", async (t) => {
  if (!rg) return t.skip("rg required");
  const dirs = testDirectories(t);
  const root = await dirs.create("project-references-");
  const { findProjectReferences } = localProvider(root);

  await writeSources(root, {
    "modules/render/Dockerfile": "FROM scratch\n",
    "runtime/launch.yaml":
      "services:\n  gallery:\n    build: ../modules/render/Dockerfile\n  successor:\n    build: ../modules/render-next/Dockerfile",
    ".github/workflows/test.yaml": "run: test -d modules/render\n",
  });
  assert.deepEqual(await findProjectReferences("modules/render/Dockerfile"), {
    references: [{ path: "runtime/launch.yaml", line: 3 }],
    complete: true,
  });
  const result = await findProjectReferences("modules/render");
  assert.equal(result.complete, true, result.reason ?? "incomplete search");
  assert.deepEqual(
    result.references.sort((a, b) => a.path.localeCompare(b.path)),
    [
      { path: ".github/workflows/test.yaml", line: 1 },
      { path: "runtime/launch.yaml", line: 3 },
    ],
  );
  await writeFile(
    join(root, "runtime", "launch.yaml"),
    ("# modules/render " + "x".repeat(512) + "\n").repeat(700),
  );
  const all = await findProjectReferences("modules/render");
  assert.equal(all.complete, true, all.reason ?? "incomplete references");
  assert.equal(all.references.length, 701);
  assert(
    all.references.some(
      (r) => r.path === "runtime/launch.yaml" && r.line === 700,
    ),
  );
  await assert.rejects(
    findProjectReferences("modules/render", AbortSignal.abort()),
  );
});

test("trace scopes stay inside the checkout and avoid large files", async (t) => {
  const dirs = testDirectories(t);
  const root = await dirs.create("trace-provider-");
  const external = await dirs.create("outside-trace-");
  await writeFile(join(root, "example.py"), Buffer.alloc(1024 * 1024 + 1));
  const provider = localProvider(root);
  assert.match((await provider.run(file, signal)).reason ?? "", /exceeds/);
  assert.equal(
    (await provider.run({ ...search, path: external }, signal)).complete,
    false,
  );
  await symlink(
    external,
    join(root, "linked"),
    process.platform === "win32" ? "junction" : "dir",
  );
  assert.match(
    (await provider.run({ ...search, path: "linked" }, signal)).reason ?? "",
    /symlink/,
  );
  await assert.rejects(provider.run(file, AbortSignal.abort()));
});

function rawPath(dir: string, name: string) {
  return Buffer.concat([Buffer.from(dir + "/"), Buffer.from(name, "latin1")]);
}

test("a checkout alias cannot resolve to another directory through UTF-8 replacement", async (t) => {
  if (process.platform !== "linux") return t.skip("requires raw POSIX names");
  const root = await testDirectories(t).create("trace-raw-root-");
  const raw = rawPath(root, "\xff");
  const alias = join(root, "checkout");
  await mkdir(raw);
  await symlink(raw, alias);
  await writeSources(root, {
    "\uFFFD/package.json": '{"dependencies":{"codec":"1"}}',
  });
  assert.throws(() => localProvider(alias), /UTF-8/iu);
});

test("literal discovery recurses in scope and observes dirty and added files", async (t) => {
  if (!rg) return t.skip("rg required");
  const dirs = testDirectories(t);
  const root = await dirs.create("trace-discovery-");
  const provider = localProvider(root);
  await mkdir(join(root, "sub", "deep"), { recursive: true });
  await writeFile(join(root, "excluded"), "image_lib\n");
  await writeFile(join(root, "sub", "deep", "uses.ts"), "use image_lib\n");
  const scope: TraceScope = {
    kind: "search",
    package: "image_lib",
    path: "sub",
  };
  assert.equal(await provider.fingerprint!(scope, signal), undefined);
  const result = await provider.run(scope, signal);
  assert.equal(result.complete, true, result.reason ?? "incomplete scope");
  assert.deepEqual(result.next, []);
  assert.deepEqual(result.textMatches, [
    { source: "sub/deep/uses.ts", text: "image_lib" },
  ]);
  await writeFile(join(root, "sub", "BUILD.bazel"), 'deps = ["image_lib"]');
  const manifests = await provider.run(
    { ...scope, kind: "manifests", symbol: "decode" },
    signal,
  );
  assert.deepEqual(manifests.next, []);
  assert.deepEqual(manifests.textMatches, [
    { source: "sub/BUILD.bazel", text: "image_lib" },
  ]);
  // A subsequent lookup sees the current worktree, including untracked files.
  await writeFile(join(root, "sub", "BUILD.bazel"), "");
  await writeFile(join(root, "sub", "deep", "uses.ts"), "different\n");
  await writeFile(join(root, "sub", "new.ts"), "image_lib\n");
  assert.deepEqual((await provider.run(scope, signal)).textMatches, [
    { source: "sub/new.ts", text: "image_lib" },
  ]);
});

test("source discovery treats dollar signs in JavaScript calls literally", async (t) => {
  if (!rg) return t.skip("rg required");
  const root = await testDirectories(t).create("trace-symbol-");
  const symbol = "$fs$rename$";
  await writeSources(root, {
    "consumer.js": `import api from 'image_lib';\napi.${symbol}();`,
    "other.js": "import api from 'image_lib';\napi.rename();",
    "unrelated.js": `api.${symbol}();`,
  });
  const result = await localProvider(root).run(
    {
      kind: "search",
      package: "image_lib",
      path: ".",
      source_terms: ["image_lib"],
      symbol,
      rules: nativeRules(symbol, "javascript"),
    },
    signal,
  );
  assert.equal(result.complete, true, result.reason);
  assert.deepEqual(
    result.next.map((scope) => scope.files),
    [["consumer.js"]],
  );
});

test("manifest fingerprints and declarations need no external tool", async (t) => {
  const dirs = testDirectories(t);
  const root = await dirs.create("trace-manifest-");
  const provider = localProvider(root);
  t.after(replaceEnvironment({ PATH: "" }));
  const manifest = { ...file, path: "package.json", symbol: undefined };
  await writeFile(
    join(root, manifest.path),
    '{"dependencies":{"image_lib":"1.0.0"}}',
  );
  const fingerprint = await provider.fingerprint!(manifest, signal);
  assert.ok(fingerprint);
  const result = await provider.run(manifest, signal);
  assert.equal(result.complete, true);
  assert.equal(result.fingerprint, fingerprint);
  assert.deepEqual(
    result.evidence.map(({ step }) => step.relation),
    ["depends_on"],
  );
  assert.equal(result.textMatches, undefined);
  await writeFile(join(root, manifest.path), '{"description":"image_lib"}');
  const edited = await provider.run(manifest, signal);
  assert.equal(edited.complete, true);
  assert.notEqual(edited.fingerprint, fingerprint);
  assert.deepEqual(edited.evidence, []);
  for (const [path, symbol] of [
    ["README.md", "decode"],
    ["example.py", undefined],
  ] as const) {
    await writeFile(join(root, path), "image_lib\n");
    const scope: TraceScope = { ...file, path, symbol, rules: undefined };
    assert.equal(await provider.fingerprint!(scope, signal), undefined);
    const skipped = await provider.run(scope, signal);
    assert.deepEqual(skipped.evidence, []);
    assert.equal(skipped.textMatches, undefined);
    assert.match(
      skipped.reason ?? "",
      path.endsWith(".py")
        ? /model-authored rules/
        : /supported source file and sink symbol/,
    );
  }
});

test(
  "native Python and TypeScript aliases report the actual caller without scheduling a ruleless scan",
  native,
  async (t) => {
    const root = await testDirectories(t).create("trace-alias-");
    const provider = localProvider(root);
    for (const [path, lang, source] of [
      [
        "example.py",
        "python",
        "from image_lib import decode as render\ndef wrapper(data): return render(data)\ndef outer(data): return wrapper(data)\n",
      ],
      [
        "example.mts",
        "typescript",
        'import {decode as render} from "image_lib";\nfunction wrapper(x: string){return render(x);}\nfunction outer(x: string){return wrapper(x);}\n',
      ],
    ]) {
      await writeFile(join(root, path), source);
      const result = await provider.run(
        { ...file, path, rules: nativeRules("decode", lang) },
        signal,
      );
      assert.equal(result.complete, false);
      assert.deepEqual(
        result.evidence.map(({ line, step }) => [
          line,
          step.from.name,
          step.from.scope,
          step.calleeText,
          step.relation,
        ]),
        [[2, "wrapper", path, "render", "candidate_call"]],
      );
      assert.deepEqual(result.next, []);
      assert.match(result.reason ?? "", /caller symbols/);
    }
  },
);
test(
  "Go source batches find bare and package-qualified calls",
  both,
  async (t) => {
    const dirs = testDirectories(t);
    const root = await dirs.create("trace-go-calls-");
    await writeFile(
      join(root, "consumer.go"),
      [
        "package consumer",
        'import decoder "example.com/codec"',
        "type Worker struct{}",
        "func helper(data []byte) []byte { return decoder.Decode(data) }",
        "func ordinary() { Decode(nil) }",
        "func (w *Worker) Read() ([]byte, error) { return decoder.Decode(nil), nil }",
        'func example() { _ = "decoder.Decode(nil)" }',
        "// decoder.Decode(nil)",
      ].join("\n"),
    );
    const tracer = createDependencyTracer(root);
    t.after(() => tracer.close());

    const response = traceResponse(
      await tracer.trace({
        package: "example.com/codec",
        source_terms: ["example.com/codec"],
        symbol: "decoder.Decode",
        rules: nativeRules("Decode", "go"),
        paths: ["."],
        source_only: true,
        max_hops: 0,
        time_budget_ms: 15000,
      }),
    );
    assert.equal(response.coverage.complete, true);
    assert.deepEqual(
      response.trace
        .flatMap(({ from, relation, evidence }) =>
          evidence.flatMap(({ source, lines = [] }) =>
            lines.map((line) => [line, source, from.name, relation] as const),
          ),
        )
        .sort(([a], [b]) => a - b),
      [
        [4, "consumer.go", "helper", "candidate_call"],
        [5, "consumer.go", "ordinary", "candidate_call"],
        [6, "consumer.go", "Read", "candidate_call"],
      ],
    );
  },
);

test(
  "dense native results preserve late locations and their callers",
  native,
  async (t) => {
    const root = await testDirectories(t).create("trace-dense-");
    const functions = Array.from(
      { length: 96 },
      (_, i) => "def wrapper_" + i + "(data):\n    decode(data)\n",
    );
    await writeFile(
      join(root, "example.py"),
      functions.join("") + "    decode(data)\n".repeat(545),
    );
    const found = await localProvider(root).run(file, signal);
    assert.equal(found.complete, false);
    assert.equal(found.evidence.length, 641);
    assert.equal(found.evidence.at(-1)?.line, 737);
    assert.equal(found.evidence.at(-1)?.step.from.name, "wrapper_95");
    assert.deepEqual(found.next, []);
  },
);
test(
  "source batches return inline Python worker operations as original-line text leads",
  both,
  async (t) => {
    const dirs = testDirectories(t);
    const root = await dirs.create("trace-inline-worker-");
    await writeFile(
      join(root, "example.py"),
      [
        "import subprocess",
        "import sys",
        "from image_lib import Image",
        "def ordinary(image):",
        '    image.save("normal.png")',
        'EXAMPLE = """',
        "from image_lib import Image",
        'image.save("only-prose.png")',
        '"""',
        'WORKER = r"""',
        "from image_lib import Image",
        '# image.save("only-comment.png")',
        'image.save("named.png")',
        '"""',
        'subprocess.run([sys.executable, "-c", WORKER])',
        'subprocess.run(["python3", "-c", """',
        "from image_lib import Image",
        'image.save("inline.png")',
        '"""])',
        'subprocess.run(["python3", "-c", """',
        'something.save("unrelated.png")',
        '"""])',
      ].join("\n"),
    );

    const tracer = createDependencyTracer(root);
    t.after(() => tracer.close());
    const response = traceResponse(
      await tracer.trace({
        package: "image-package",
        source_terms: ["image_lib"],
        symbol: "save",
        rules: nativeRules("save"),
        paths: ["."],
        source_only: true,
        max_hops: 0,
        time_budget_ms: 15000,
      }),
    );
    assert.equal(response.coverage.complete, true);
    assert.deepEqual(response.textMatches, [
      { source: "example.py", text: "save", lines: [13, 18] },
    ]);

    assert.deepEqual(
      response.trace.map(({ from, calleeText, evidence }) => [
        from.name,
        calleeText,
        evidence[0].lines,
      ]),
      [["ordinary", "save", [5]]],
    );
  },
);
test(
  "optional intrafile taint follows a helper argument and excludes a constant control",
  native,
  async (t) => {
    const dirs = testDirectories(t);
    const root = await dirs.create("trace-flow-");
    const provider = localProvider(root);
    const query: TraceScope = {
      ...file,
      symbol: "log_item",
      source_symbol: "read_input",
      rules: nativeRules("log_item", "python", "read_input"),
    };
    const py =
      "def format_value(x):\n    log_item(x)\n\ndef process():\n    format_value(read_input())\n    log_item('constant')\n" +
      "log_item(read_input())\ndef constants_only():\n" +
      "    log_item('constant')\n".repeat(500);
    await writeFile(join(root, "example.py"), py);
    const flow = await provider.run(query, signal);
    assert.equal(flow.complete, true, flow.reason ?? "incomplete scope");

    assert.deepEqual(
      flow.evidence.map(({ line, step }) => [
        line,
        step.from.name,
        step.relation,
        step.calleeText,
        step.sourceText,
      ]),
      [
        [2, "format_value", "candidate_flow", "log_item", "read_input"],
        [7, "example.py", "candidate_flow", "log_item", "read_input"],
      ],
    );
    assert.deepEqual(flow.next, []);
  },
);
test("discovery distinguishes text leads from files with structural analyzers", async (t) => {
  if (!rg) return t.skip("rg required");
  const root = await testDirectories(t).create("trace-discovery-");
  const recipe = "FROM debian:stable\nRUN apt-get install -y ffmpeg\n";
  const containers = {
    ".ci.Dockerfile": recipe,
    Dockerfile: recipe,
    "ci.Containerfile": recipe,
    "deploy/Containerfile.ci": recipe,
    "deploy/Dockerfile.prod": recipe,
    "prod.Dockerfile": recipe,
  };
  const manifests = [
    ".github/requirements/lint.txt",
    "dart/pubspec.lock",
    "dart/pubspec.yaml",
    "dotnet/.tools.csproj",
    "dotnet/App.csproj",
    "dotnet/Directory.Build.props",
    "dotnet/Directory.Packages.props",
    "dotnet/Lib.fsproj",
    "dotnet/Old.vbproj",
    "dotnet/packages.config",
    "dotnet/packages.lock.json",
    "elixir/mix.exs",
    "elixir/mix.lock",
    "gradle/libs.versions.toml",
    "php/composer.json",
    "php/composer.lock",
    "python/.requirements.txt",
    "python/dev-requirements.txt",
    "python/pdm.lock",
    "python/pylock.toml",
    "python/requirements/base.txt",
    "python/requirements/extras/video.txt",
    "ruby/example.gemspec",
    "swift/Package.resolved",
    "swift/Package.swift",
  ];
  await writeSources(root, {
    ...containers,
    ...Object.fromEntries(manifests.map((file) => [file, '"ffmpeg"\n'])),
    "dotnet/App.csproj.user": "ffmpeg\n",
    "docs/guide.md": "image_lib decode ffmpeg\n",
    "docs/notes.txt": "image_lib ffmpeg\n",
    "python/requirements/README.md": "ffmpeg\n",
    "batch/consumer.js": "decoder.decode(input);\n",
    "preview/consumer.js": "decoder.decode(input);\n",
    "batch/package.json": '{"dependencies":{"image_lib":"1"}}\n',
    "preview/package.json": '{"dependencies":{"image_lib":"1"}}\n',
  });
  const provider = localProvider(root);
  async function check(scope: TraceScope, next: string[], matches = next) {
    const result = await provider.run(scope, signal);
    assert.equal(result.complete, true, result.reason ?? "incomplete search");
    assert.deepEqual(result.next.map(({ path }) => path).sort(), next);
    assert.deepEqual(
      result.textMatches?.map(({ source }) => source).sort(),
      matches,
    );
  }
  await check(search, ["batch/consumer.js", "preview/consumer.js"]);
  await check({ ...search, symbol: undefined }, [
    "batch/package.json",
    "preview/package.json",
  ]);
  await check(
    { kind: "manifests", package: "ffmpeg", path: "." },
    ["Dockerfile"],
    [...Object.keys(containers), ...manifests].sort(),
  );
});

test("requirements directories are relative to the checkout, even for nested scopes", async (t) => {
  if (!rg) return t.skip("rg required");
  const root = join(
    await testDirectories(t).create("trace-nested-"),
    "requirements",
  );
  const manifest = "app/requirements/extras/base.txt";
  await writeSources(root, {
    [manifest]: "image_lib==1\n",
    "app/requirements/extras/other.txt": "different\n",
    "app/requirements-old/notes.txt": "image_lib\n",
    "notes.txt": "image_lib\n",
  });
  const provider = localProvider(root);
  for (const path of [".", "app/requirements/extras"]) {
    const result = await provider.run(
      { kind: "manifests", package: "image_lib", path },
      signal,
    );
    assert.equal(result.complete, true, result.reason);
    assert.deepEqual(result.textMatches, [
      { source: manifest, text: "image_lib" },
    ]);
    assert.deepEqual(result.next, []);
  }
});

test("unreadable text files affect coverage only for eligible manifests", async (t) => {
  if (!rg || process.platform === "win32" || process.geteuid?.() === 0)
    return t.skip("requires ripgrep and non-root POSIX permissions");
  const root = await testDirectories(t).create("trace-unreadable-");
  await writeSources(root, {
    "package.json": '{"dependencies":{"image_lib":"1"}}\n',
    "requirements/base.txt": "image_lib==1\n",
  });
  await writeFile(join(root, "notes.txt"), "image_lib\n", { mode: 0o000 });
  const provider = localProvider(root);
  async function check(kind: "search" | "manifests", unreadable?: string) {
    const result = await provider.run(
      { kind, package: "image_lib", path: "." },
      signal,
    );
    assert.equal(result.complete, !unreadable, result.reason);
    if (unreadable)
      assert.ok(result.reason?.includes(unreadable), result.reason);
    assert.deepEqual(result.textMatches?.map(({ source }) => source).sort(), [
      "package.json",
      "requirements/base.txt",
    ]);
    assert.deepEqual(
      result.next.map(({ path }) => path),
      ["package.json"],
    );
  }
  await check("search");
  await check("manifests");
  for (const name of ["dev-requirements.txt", "requirements/extra.txt"]) {
    await writeFile(join(root, name), "image_lib\n", { mode: 0o000 });
    await check("manifests", name);
    await rm(join(root, name));
  }
});

test("an unsupported symbol returns source leads and incomplete call coverage", async (t) => {
  if (!rg) return t.skip("rg required");
  const dirs = testDirectories(t);
  const root = await dirs.create("trace-symbol-");
  await writeFile(join(root, "consumer.js"), "fs$rename();\n");
  const result = await localProvider(root).run(
    { ...search, symbol: "fs$rename", rules: undefined },
    signal,
  );
  assert.equal(result.complete, false);
  assert.match(result.reason ?? "", /identifier/);
  assert.deepEqual(result.next, []);
  assert.deepEqual(result.textMatches, [
    { source: "consumer.js", text: "fs$rename" },
  ]);
});

test("Git discovery includes the worktree copy of force-tracked ignored files", async (t) => {
  if (!rg || !(await available("git"))) return t.skip("rg and git required");
  const dirs = testDirectories(t);
  const root = await dirs.create("trace-git-");
  const external = await dirs.create("outside-git-");
  const git = (...args: string[]) =>
    promisify(execFile)("git", ["-C", root, ...args]);
  await git("init", "-q");

  await writeSources(root, {
    ".gitignore": "vendor/\n",
    "vendor/.ci.Dockerfile": "before",
    "vendor/.requirements.txt": "before",
    "vendor/Requirements.txt": "before",
    "vendor/lib.py": "before",
    "vendor/package.json": "before",
    "vendor/requirements/base.txt": "before",
    "vendor/old/untrusted.py": "before",
  });
  await git("add", "-f", "vendor");
  await writeSources(root, {
    "vendor/.ci.Dockerfile": "image_lib",
    "vendor/.requirements.txt": "image_lib",
    "vendor/Requirements.txt": "image_lib",
    "vendor/lib.py": "image_lib",
    "vendor/package.json": "image_lib",
    "vendor/requirements/base.txt": "image_lib",
    "vendor/requirements/untracked.txt": "image_lib",
    "vendor/dev-requirements.txt": "image_lib",
    "vendor/ignored.py": "image_lib",
    "vendor/catalog-info.yaml": "kind: Component\n",
    "new.txt": "image_lib",
  });
  await writeFile(join(external, "untrusted.py"), "image_lib");
  await rm(join(root, "vendor", "old"), { force: true, recursive: true });
  await symlink(
    external,
    join(root, "vendor", "old"),
    process.platform === "win32" ? "junction" : "dir",
  );
  const provider = localProvider(root);
  const lookup = async (path: string, kind: "search" | "manifests") => {
    const result = await provider.run(
      { kind, package: "image_lib", path },
      signal,
    );
    assert.equal(result.complete, true, result.reason ?? "incomplete");
    const manifests = [
      "vendor/.ci.Dockerfile",
      "vendor/.requirements.txt",
      ...(["darwin", "win32"].includes(process.platform)
        ? ["vendor/Requirements.txt"]
        : []),
      "vendor/package.json",
      "vendor/requirements/base.txt",
    ];
    assert.deepEqual(
      result.textMatches?.map(({ source }) => source).sort(),
      kind === "search" ? ["vendor/lib.py", ...manifests].sort() : manifests,
    );
    return result.next.map(({ kind, path }) => [kind, path]).sort();
  };
  const file = ["file", "vendor/package.json"];
  assert.deepEqual(await lookup(".", "search"), [file]);
  assert.deepEqual(await lookup("vendor", "search"), [file]);
  assert.deepEqual(await lookup("vendor", "manifests"), [file]);
  await git("add", "-f", "vendor/catalog-info.yaml");
  assert.deepEqual(await lookup("vendor", "manifests"), [
    ["catalog", "vendor/catalog-info.yaml"],
    file,
  ]);
});

test("discovery preserves valid matches when Git lists a non-UTF-8 path", async (t) => {
  if (process.platform === "win32" || !rg || !(await available("git")))
    return t.skip("requires POSIX Git and ripgrep");
  const root = await testDirectories(t).create("trace-non-utf8-");
  const git = (...args: string[]) => execFileSync("git", ["-C", root, ...args]);
  git("init", "-q");
  await writeSources(root, {
    ".gitignore": "vendor/\n",
    "vendor/keep.js": "image_lib",
    "vendor/\uFFFD.js": "image_lib",
    "visible.js": "image_lib",
  });
  git("add", "-f", "vendor/keep.js");
  // Git can store this name in its index even on macOS, where the
  // filesystem cannot represent it. Its UTF-8 replacement is untracked.
  const oid = git("rev-parse", ":vendor/keep.js").toString().trim();
  const invalidName = "\xff.js";
  execFileSync("git", ["-C", root, "update-index", "-z", "--index-info"], {
    input: Buffer.from(`100644 ${oid}\tvendor/${invalidName}\0`, "latin1"),
  });
  if (process.platform !== "darwin")
    for (const dir of [root, join(root, "vendor")])
      await writeFile(rawPath(dir, invalidName), "image_lib");
  const result = await localProvider(root).run(
    { kind: "search", package: "image_lib", path: "." },
    signal,
  );
  assert.deepEqual(result.textMatches?.map(({ source }) => source).sort(), [
    "vendor/keep.js",
    "visible.js",
  ]);
  assert.equal(result.complete, false);
  assert.match(result.reason ?? "", /UTF-8/u);
});

test("a requirements read error preserves matches in the same and later batches", async (t) => {
  if (process.platform === "win32") return t.skip("POSIX descriptor fixture");
  const dirs = testDirectories(t);
  const root = await dirs.create("trace-requirements-");
  const bin = await dirs.create("trace-rg-");
  const files = Array.from({ length: 17 }, (_, i) => `requirements/${i}.txt`);
  await writeSources(
    root,
    Object.fromEntries(files.map((name, i) => [name, i ? "image_lib" : "bad"])),
  );
  // Emit a deterministic listing so the read error occurs in the first batch.
  await writeFile(
    join(bin, "rg"),
    `#!${process.execPath}
const fs = process.getBuiltinModule("node:fs");
const args = process.argv.slice(2);
if (args.includes("--files")) {
  for (const file of ${JSON.stringify(files)})
    process.stdout.write(args.at(-1) + "/" + file + "\\0");
}
for (const path of args.filter(arg => arg.startsWith("/dev/fd/"))) {
  if (fs.readFileSync(path, "utf8") === "bad") {
    process.stderr.write("rg: " + path + ": Input/output error (os error 5)\\n");
    process.exitCode = 2;
  } else process.stdout.write(path + "\\0");
}
`,
    { mode: 0o700 },
  );
  t.after(replaceEnvironment({ PATH: bin }));
  const result = await localProvider(root).run(
    { kind: "manifests", package: "image_lib", path: "." },
    signal,
  );
  assert.equal(result.complete, false);
  assert.match(result.reason ?? "", /Input\/output error/);
  assert.deepEqual(
    result.textMatches?.map(({ source }) => source).sort(),
    files.slice(1).sort(),
  );
});

test("scoped traces return a nearby declared Backstage component and system", async (t) => {
  if (!rg) return t.skip("rg required");
  const dirs = testDirectories(t);
  const root = await dirs.create("trace-catalog-");
  const catalog = [
    "apiVersion: backstage.io/v1alpha1",
    "kind: Component",
    "metadata:",
    "  namespace: messaging",
    "  name: delivery",
    "spec:",
    "  type: service",
    "  system: 'System:products/PostOffice'",
  ].join("\n");
  await writeSources(root, {
    "apps/mail/package.json": '{"dependencies":{"image_lib":"1"}}',
    "apps/mail/another.yaml": catalog.replace("PostOffice", "Incorrect"),
    "apps/other/catalog-info.yaml":
      catalog.replace("PostOffice", "Unrelated") + "\n# image_lib",
    "catalog-info.yaml": catalog.replace("PostOffice", "Outside"),
  });
  const descriptor = join(root, "apps", "mail", "catalog-info.yml");
  const tracer = createDependencyTracer(root);
  t.after(() => tracer.close());
  const query = async (max_hops = 1) => {
    const result = await tracer.trace({
      package: "image_lib",
      paths: ["apps"],
      time_budget_ms: 5000,
      max_hops,
    });
    return result.scopes.flatMap(({ evidence }) => evidence);
  };
  const systems = async (max_hops?: number) =>
    (await query(max_hops)).filter(({ step }) => step.relation === "part_of");
  assert.deepEqual(await systems(), []);
  await writeFile(descriptor, catalog);
  assert.deepEqual(await systems(0), []);
  assert.deepEqual(await systems(), [
    {
      source: "apps/mail/catalog-info.yml",
      line: 8,
      step: {
        from: { kind: "component", name: "messaging/delivery" },
        relation: "part_of",
        to: { kind: "system", name: "products/postoffice" },
      },
    },
  ]);
  await writeFile(
    descriptor,
    catalog.replace("System:products/PostOffice", "accounts"),
  );
  assert.deepEqual((await systems())[0]?.step.to, {
    kind: "system",
    name: "messaging/accounts",
  });
  await writeFile(
    descriptor,
    catalog.replace("type: service", "type: library"),
  );
  assert.deepEqual((await systems())[0]?.step.from, {
    kind: "component",
    name: "messaging/delivery",
  });
  await writeFile(descriptor, catalog.split("\n  system:")[0]!);
  const descriptorEvidence = (await query()).filter(
    ({ step }) => step.relation === "declares",
  );
  assert.deepEqual(descriptorEvidence, [
    {
      source: "apps/mail/catalog-info.yml",
      line: 7,
      step: {
        from: { kind: "file", name: "apps/mail/catalog-info.yml" },
        relation: "declares",
        to: { kind: "component", name: "messaging/delivery" },
      },
    },
  ]);
  await writeFile(
    descriptor,
    catalog.replace("System:products/PostOffice", "component:default/other"),
  );
  assert.deepEqual(await systems(), []);
  await writeFile(descriptor, catalog + "\n---\n" + catalog);
  assert.deepEqual(await systems(), []);
  await writeFile(descriptor, "bad: [\nimage_lib\n");
  const observations = await query();
  assert.ok(
    observations.some(({ source }) => source === "apps/mail/package.json"),
  );
  assert.ok(
    !observations.some(({ source }) => source === "apps/mail/catalog-info.yml"),
  );
  assert.ok(!observations.some(({ step }) => step.relation === "part_of"));
});

async function checkoutPair(t: TestContext) {
  const base = await testDirectories(t).create("trace-checkout-");
  const root = join(base, "checkout");
  const other = join(base, "other");
  for (const [dir, name] of [
    [root, "original"],
    [other, "outside-marker"],
  ]) {
    await writeSources(dir, {
      "app/package.json": '{"dependencies":{"codec":"1"}}',
      "app/catalog-info.yaml": `apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata:\n  name: ${name}\nspec:\n  type: service\n`,
      [`app/${name}.js`]: "codec",
      [`${name}.yaml`]: "build: app",
    });
  }
  return { root, other, moved: join(base, "moved") };
}

test("a replaced checkout cannot supply graph evidence, cached results, or service references", async (t) => {
  if (!rg) return t.skip("rg required");
  const { root, other, moved } = await checkoutPair(t);
  const { createDependencyGraphSession } = await importSource(
    "src/dependency-trace/session.ts",
  );
  const session = await createDependencyGraphSession(root, false, {
    productionDiscovery: true,
  });
  t.after(session.close);
  const request = { package: "codec", time_budget_ms: 5000, max_hops: 2 };
  const discover = () =>
    session.call("trace-code", { ...request, paths: ["app"] });
  const exact = () =>
    session.call("trace-code", { ...request, files: ["app/package.json"] });
  const references = () => session.call("resolve-services", { project: "app" });
  assert.match(JSON.stringify((await discover()).trace), /original/);
  assert.equal((await exact()).coverage.complete, true);
  assert.deepEqual((await references()).references, [
    { path: "original.yaml", line: 1 },
  ]);

  async function checkReplacement() {
    for (const trace of [discover, exact]) {
      const reply = await trace();
      assert.equal(reply.coverage.complete, false);
      assert.deepEqual(reply.trace, []);
    }
    const reply = await references();
    assert.equal(reply.complete, false);
    assert.deepEqual(reply.references, []);
    const graph = await session.call("query-graph", {
      search: "outside-marker",
    });
    assert.equal(graph.matches_found, 0);
  }

  await rename(root, moved);
  await symlink(other, root, "junction");
  await checkReplacement();
  await rm(root);
  await rename(other, root);
  await checkReplacement();
});

for (const [kind, path, replacement] of [
  ["catalog", "app/catalog-info.yaml", "symlink"],
  ["search", "app", "symlink"],
  ["search", "app", "directory"],
  ["search", ".", "symlink"],
] as const) {
  test(`a directory swapped for a ${replacement} during ${kind} cannot supply results for ${path}`, async (t) => {
    if (kind === "search" && !rg) return t.skip("rg required");
    const { root, other, moved } = await checkoutPair(t);
    const target = path === "." ? "app/original.js" : path;
    if (path === ".") {
      if (!(await available("git"))) return t.skip("git required");
      await writeFile(join(root, ".gitignore"), "app/\n");
      await writeFile(join(other, target), "codec");
      execFileSync("git", ["-C", root, "init", "-q"]);
      execFileSync("git", ["-C", root, "add", "-f", target]);
    }
    const provider = localProvider(root);
    const run = () => provider.run({ kind, path, package: "codec" }, signal);
    assert.match(JSON.stringify(await run()), /original/);

    const realpath = fs.realpath;
    let swapped = false;
    async function swap(...args: Parameters<typeof realpath>) {
      const result = await realpath(...args);
      if (!swapped && args[0] === join(root, target)) {
        const app = join(root, "app");
        await rename(app, moved);
        if (replacement === "symlink")
          await symlink(join(other, "app"), app, "junction");
        else await rename(join(other, "app"), app);
        swapped = true;
      }
      return result;
    }
    t.mock.method(fs, "realpath", swap);
    syncBuiltinMocks(t);

    const result = await run();
    assert.ok(swapped);
    assert.equal(result.complete, false);
    assert.deepEqual(result.evidence, []);
    assert.deepEqual(result.next, []);
    assert.deepEqual(result.textMatches ?? [], []);
    assert.doesNotMatch(JSON.stringify(result), /outside-marker/);
  });
}
