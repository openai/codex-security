import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";
import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join, toNamespacedPath } from "node:path";
import { afterEach, describe, expect, test } from "bun:test";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { parseJsonLines } from "./support/json.js";

const node = Bun.which("node")!;
const helper = join(PLUGIN_ROOT, "mcp", "helpers.mjs");
const launcher = join(PLUGIN_ROOT, "scripts", "launch_codex_security_mcp");
const roots = createTemporaryDirectoriesSync(true);
type Row = Record<string, unknown>;
type Result = SpawnSyncReturns<string>;
type Fixture = ReturnType<typeof fixture>;
const location = (
  path = "app/routes.py",
  start_line = 2,
  role = "entrypoint",
) => ({ path, start_line, role });
const candidate = (locations: Row[] = [location()], extra: Row = {}) => ({
  cwe_ids: ["CWE-89"],
  locations,
  summary: "Request input reaches an unsafe operation",
  evidence: "The input reaches the operation without a check",
  ...extra,
});
function write(path: string, data: string | Buffer): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, data);
}
function fixture() {
  const root = roots.create("candidate-normalizer-");
  const repo = join(root, "İrepository");
  for (const path of [
    "app/routes.py",
    "app/query.py",
    "app/export.py",
    "helpers/shared.py",
  ])
    write(join(repo, path), "one\ntwo\nthree\nfour\nfive\n");
  const scope = join(root, "in-scope.txt");
  write(scope, "\r\napp/routes.py\r\napp/query.py\napp/export.py");
  return { root, repo, scope, output: join(root, "combined.jsonl") };
}
function run(
  f: Fixture,
  groups: Row[][],
  extra: string[] = [],
  env = process.env,
) {
  const inputs = groups.map((rows, index) => {
    const input = join(f.root, `candidates-${index}.jsonl`);
    write(input, rows.map((row) => JSON.stringify(row)).join("\n") + "\n");
    return input;
  });
  return invoke(f, inputs, extra, env);
}
function invoke(
  f: Fixture,
  inputs: string[],
  extra: string[] = [],
  env = process.env,
) {
  return spawnSync(node, [helper, ...normalizerArgs(f, inputs), ...extra], {
    encoding: "utf8",
    env,
    cwd: f.root,
    maxBuffer: Infinity,
  });
}
function normalizerArgs(f: Fixture, inputs: string[]) {
  return [
    "normalize-candidates",
    "--input",
    ...inputs,
    "--out",
    f.output,
    "--repo-root",
    f.repo,
    "--in-scope-files",
    f.scope,
  ];
}
function ledger(f: Fixture): Row[] {
  return parseJsonLines<Row>(readFileSync(f.output, "utf8"));
}
function expectStatus(result: Result, expected: number) {
  const { status, signal, stdout = null, stderr = null } = result;
  const error: NodeJS.ErrnoException | undefined = result.error;
  const diagnostics =
    status === expected
      ? undefined
      : JSON.stringify({
          status,
          signal,
          error: error ? { code: error.code, message: error.message } : null,
          stdout,
          stderr,
        });
  expect(status, diagnostics).toBe(expected);
}
function expectRejected(result: Result, ...messages: string[]) {
  expectStatus(result, 2);
  for (const message of messages) expect(result.stderr).toContain(message);
}
afterEach(roots.cleanup);

describe("built candidate normalizer", () => {
  test.skipIf(process.platform === "win32")(
    "retains the output error when temporary-file cleanup also fails",
    () => {
      const f = fixture();
      const preload = join(f.root, "fail-filesystem.cjs");
      write(
        preload,
        `
const fs = require("node:fs");
fs.renameSync = () => { throw new Error("Synthetic output rename failed"); };
fs.unlinkSync = () => { throw new Error("Synthetic temporary unlink failed" + String.fromCharCode(27, 155)); };
require("node:module").syncBuiltinESMExports();
`,
      );
      const result = run(f, [[candidate()]], [], {
        ...process.env,
        NODE_OPTIONS: `--require ${JSON.stringify(preload)}`,
      });
      expectRejected(
        result,
        "Synthetic output rename failed",
        "Synthetic temporary unlink failed",
      );
      expect(result.stderr).not.toContain("\u001b");
      expect(result.stderr).not.toContain("\u009b");
      expect(existsSync(f.output)).toBe(false);
    },
  );

  test.skipIf(process.platform !== "linux")(
    "accepts many input paths through the packaged launcher",
    () => {
      const f = fixture();
      const row = `${JSON.stringify(candidate())}\n`;
      const inputs = Array.from({ length: 700 }, (_, index) => {
        const path = join(
          f.root,
          `worker-${index}-${"input".repeat(16)}.jsonl`,
        );
        write(path, row);
        return path;
      });
      const result = spawnSync(
        launcher,
        ["--helper", ...normalizerArgs(f, inputs)],
        {
          cwd: f.root,
          env: { ...process.env, CODEX_MCP_NODE_PATH: node },
          encoding: "utf8",
        },
      );
      expectStatus(result, 0);
      expect(result.stdout).toBe(
        `Combined 700 candidate rows into 1 rows in ${f.output}\n`,
      );
      expect(ledger(f)).toHaveLength(1);
    },
  );

  test("combines canonical code paths without Python, preserving instances and stable bytes through recombination", () => {
    const f = fixture();
    const locations = [
      location("app/query.py", 4, "sink"),
      location("./app/routes.py"),
      location("app/query.py", 3, "root_control"),
    ];
    const first = candidate(locations, {
      cwe_ids: ["cwe-089", "CWE-89"],
      summary: "Z: request reaches SQL\nA: query runs",
      evidence: "First trace",
      context: "First review",
    });
    const second = candidate(
      [...locations].reverse().concat(location("app/query.py", 4, "sink")),
      {
        summary: "A second review",
        evidence: "Second trace",
        context: "Second review",
      },
    );
    const separate = candidate(locations, { instance: "sort parameter" });
    const result = run(f, [[first, separate], [second]], [], {
      ...process.env,
      PATH: "",
    });
    expectStatus(result, 0);
    expect(result.stdout).toBe(
      `Combined 3 candidate rows into 2 rows in ${toNamespacedPath(f.output)}\n`,
    );
    const rows = ledger(f);
    expect(rows).toHaveLength(2);
    const merged = rows.find((row) => row["instance"] === undefined)!;
    expect(merged["cwe_ids"]).toEqual(["CWE-89"]);
    expect(merged["locations"]).toEqual([
      { path: "app/routes.py", start_line: 2, end_line: 2, role: "entrypoint" },
      {
        path: "app/query.py",
        start_line: 3,
        end_line: 3,
        role: "root_control",
      },
      { path: "app/query.py", start_line: 4, end_line: 4, role: "sink" },
    ]);
    expect(merged["summary"]).toBe(
      "A second review\nZ: request reaches SQL\nA: query runs",
    );
    expect(merged["evidence"]).toBe("First trace\nSecond trace");
    expect(merged["context"]).toBe("First review\nSecond review");
    expect(rows.some((row) => row["instance"] === "sort parameter")).toBe(true);
    if (process.platform !== "win32")
      expect(statSync(f.output).mode & 0o777).toBe(0o600);
    const expected = readFileSync(f.output);
    expectStatus(run(f, [[second], [separate, first]]), 0);
    expect(readFileSync(f.output)).toEqual(expected);
    const input = join(f.root, "previous.jsonl");
    write(input, expected);
    const alias =
      process.platform === "win32" ? input : join(f.root, "input-alias.jsonl");
    if (alias !== input) symlinkSync(input, alias);
    const recombined = invoke(f, [input, alias]);
    expectStatus(recombined, 0);
    expect(recombined.stdout).toContain(
      "Combined 2 candidate rows into 2 rows",
    );
    expect(readFileSync(f.output)).toEqual(expected);
  });

  test("keeps different entrypoints and sinks and allows supporting files outside scope", () => {
    const f = fixture();
    const shared = location("helpers/shared.py", 3, "root_control");
    const rows = [
      ["app/routes.py", "app/query.py"],
      ["app/routes.py", "app/export.py"],
      ["app/export.py", "app/query.py"],
    ].map(([entry, sink]) =>
      candidate([location(entry), shared, location(sink, 4, "sink")], {
        cwe_ids: [],
      }),
    );
    expectStatus(run(f, [rows]), 0);
    expect(ledger(f).map((row) => row["cwe_ids"])).toEqual([[], [], []]);
    expectRejected(
      run(f, [[candidate([shared])]]),
      "expected at least one in-scope file",
    );
  });

  test("normalizes Unicode candidates deterministically with native string order", () => {
    const f = fixture();
    const names = ["app/\u{10000}.py", "app/\ue000.py"];
    for (const name of names) write(join(f.repo, name), "line\n");
    write(f.scope, names.join("\n") + "\n");
    const row = candidate(
      [...names].reverse().map((name) => location(name, 1, "evidence")),
      {
        cwe_ids: ["CWE-002", "cwe-0089", "CWE-89", "CWE-9007199254740993"],
        summary: " \ufeffSummary\u00a0",
        evidence: "\u{10000}",
      },
    );
    const result = run(f, [[row, { ...row, evidence: "\ue000" }]]);
    expectStatus(result, 0);
    const value = ledger(f)[0]!;
    expect(value["cwe_ids"]).toEqual([
      "CWE-2",
      "CWE-89",
      "CWE-9007199254740993",
    ]);
    expect((value["locations"] as Row[]).map((item) => item["path"])).toEqual(
      names,
    );
    expect(value["summary"]).toBe("Summary");
    expect(value["evidence"]).toBe("\u{10000}\n\ue000");
    expect(value["candidate_id"]).toMatch(/^candidate-[0-9a-f]{16}$/);
  });

  test("counts source lines as bytes separated by CR, LF, or CRLF", () => {
    const f = fixture();
    const atLine = (line: number) =>
      run(f, [[candidate([location("app/routes.py", line)])]]);
    for (const [contents, count] of [
      [Buffer.from("a\rb\r\nc\n"), 3],
      [
        Buffer.concat([
          Buffer.from([0xff, 0x0a, 0xfe]),
          Buffer.from("\v\f\u0085\u2028"),
        ]),
        2,
      ],
      [Buffer.alloc(0), 0],
    ] as const) {
      write(join(f.repo, "app/routes.py"), contents);
      if (count > 0) expectStatus(atLine(count), 0);
      expectRejected(atLine(count + 1), `exceeds app/routes.py:${count}`);
    }
  });

  test("rejects malformed JSONL and invalid UTF-8 at byte 191 atomically", () => {
    const f = fixture();
    const input = join(f.root, "raw.jsonl");
    write(f.output, "previous output\n");
    const prefix = Buffer.from(
      JSON.stringify(
        candidate(undefined, { cwe_ids: [], summary: "s", evidence: "" }),
      ).slice(0, -2),
    );
    const invalidLongJson = Buffer.concat([
      prefix,
      Buffer.alloc(191 - prefix.length, 0x61),
      Buffer.from([0xff]),
      Buffer.from('"}'),
    ]);
    for (const invalid of [
      invalidLongJson,
      "\ufeff" + JSON.stringify(candidate()),
      "[]",
    ]) {
      write(input, invalid);
      expectRejected(invoke(f, [input]));
      expect(readFileSync(f.output, "utf8")).toBe("previous output\n");
    }
    write(input, JSON.stringify(candidate()) + "\r\n\nnot-json\n");
    expectRejected(invoke(f, [input]), "raw.jsonl row 3:");
    expect(readFileSync(f.output, "utf8")).toBe("previous output\n");
    expect(readdirSync(f.root).some((name) => name.endsWith(".tmp"))).toBe(
      false,
    );
  });

  test("reports rejected candidate input rows without replacing existing output", () => {
    const f = fixture();
    const invalidStart = "start_line: expected a positive integer";
    const cases: [Row, string][] = [
      [candidate([location("app/missing.py")]), "missing.py"],
      [
        candidate([location("../outside.py")]),
        "repository-relative path without traversal",
      ],
      [
        candidate([location(f.repo)]),
        "repository-relative path without traversal",
      ],
      [candidate([location("app")]), "path: expected a regular file"],
      [candidate([location("app/routes.py", 0)]), invalidStart],
      [candidate([location("app/routes.py", 1.5)]), invalidStart],
      [candidate([{ ...location(), start_line: "1" }]), invalidStart],
      [
        candidate([{ ...location(), end_line: 2.5 }]),
        "end_line: expected a positive integer",
      ],
      [
        candidate(undefined, { technically_validated: true }),
        "unsupported fields technically_validated",
      ],
    ];
    write(f.output, "previous output\n");
    for (const [row, message] of cases) {
      expectRejected(
        run(f, [[candidate(), row]]),
        "candidates-0.jsonl row 2:",
        message,
      );
      expect(readFileSync(f.output, "utf8")).toBe("previous output\n");
    }
  });

  test.skipIf(process.platform === "win32")(
    "rejects unsupported surrogate paths before replacement-character sibling lookup",
    () => {
      const f = fixture();
      write(join(f.repo, "\ufffd.py"), "replacement sibling\n");
      write(f.scope, "\ufffd.py\n");
      write(f.output, "previous output\n");
      for (const name of ["\ud800.py", "\udc00.py"]) {
        expectRejected(
          run(f, [[candidate([location(name, 1)])]]),
          "unpaired surrogate",
        );
        expect(readFileSync(f.output, "utf8")).toBe("previous output\n");
      }
    },
  );

  test("writes valid long output basenames through a short exclusive temporary name", () => {
    const f = fixture();
    f.output = join(f.root, `${"x".repeat(249)}.jsonl`);
    expectStatus(run(f, [[candidate()]]), 0);
    expect(ledger(f)).toHaveLength(1);
    expect(readdirSync(f.root).some((name) => name.endsWith(".tmp"))).toBe(
      false,
    );
  });

  test.skipIf(process.platform === "win32")(
    "rejects scope symlink loops without replacing existing output",
    () => {
      const f = fixture();
      const loop = join(f.repo, "app/loop.py");
      symlinkSync(loop, loop);
      write(f.scope, "app/loop.py\n");
      write(f.output, "previous output\n");
      expectRejected(run(f, [[candidate()]]), "in-scope file row 1:");
      expect(readFileSync(f.output, "utf8")).toBe("previous output\n");
    },
  );

  test("handles empty ledgers and protects resolved input and inventory destinations", () => {
    const f = fixture();
    expectStatus(run(f, [[]]), 0);
    expect(readFileSync(f.output, "utf8")).toBe("");
    const source = join(f.root, "candidates-0.jsonl");
    const writeTo = (output: string) => invoke({ ...f, output }, [source]);
    expectRejected(writeTo(source), "--out: must not also be an input");
    const scopeBefore = readFileSync(f.scope);
    expectRejected(
      writeTo(f.scope),
      "--out: must not replace --in-scope-files",
    );
    expect(readFileSync(f.scope)).toEqual(scopeBefore);
    if (process.platform !== "win32") {
      const alias = join(f.root, "output-alias");
      symlinkSync(source, alias);
      expectRejected(writeTo(alias), "--out: must not also be an input");
      const missing = join(f.root, "missing.jsonl");
      const dangling = join(f.root, "dangling-output");
      symlinkSync(missing, dangling);
      expectRejected(run({ ...f, output: dangling }, [[candidate()]]));
      expect(existsSync(missing)).toBe(false);

      symlinkSync(f.root, join(f.root, "directory-alias"), "dir");
      for (const protectedPath of [source, f.scope]) {
        const before = readFileSync(protectedPath);
        const output = `${f.root}/missing/../directory-alias/${basename(protectedPath)}`;
        expectRejected(writeTo(output));
        expect(readFileSync(protectedPath)).toEqual(before);
      }
      expect(existsSync(join(f.root, "missing"))).toBe(false);
    }
    const nested = {
      ...f,
      output: join(f.root, "new", "nested", "ledger.jsonl"),
    };
    expectStatus(run(nested, [[candidate()]]), 0);
    expect(ledger(nested)).toHaveLength(1);
  });

  test("allows deleted inventory paths only when requested and keeps candidate files strict", () => {
    const f = fixture();
    write(f.scope, "app/deleted.py\napp/routes.py\n");
    const allowMissing = (path?: string) =>
      run(f, [[candidate([location(path)])]], ["--allow-missing-in-scope"]);
    expectRejected(run(f, [[candidate()]]), "in-scope file row 1:");
    expectStatus(allowMissing(), 0);
    expectRejected(allowMissing("app/deleted.py"));
    write(f.scope, "../deleted.py\napp/routes.py\n");
    expectRejected(allowMissing());
    if (process.platform !== "win32") {
      const outside = join(f.root, "outside");
      mkdirSync(outside);
      symlinkSync(outside, join(f.repo, "outside"), "dir");
      write(f.scope, "outside/deleted.py\napp/routes.py\n");
      expectRejected(allowMissing(), "path escapes repository");
    }
  });

  test.skipIf(process.platform === "win32")(
    "preserves literal POSIX names and rejects incompatible candidate paths",
    () => {
      const f = fixture();
      const name = " 路径\r\v\f\u0085\u2028\u2029résumé.py ";
      write(join(f.repo, name), "line\n");
      write(f.scope, name + "\n");
      const result = run(f, [[candidate([location(name, 1)])]]);
      expectStatus(result, 0);
      expect((ledger(f)[0]!["locations"] as Row[])[0]!["path"]).toBe(name);
      for (const name of ["app/literal\\name.py", "C:foo.py", "   "]) {
        write(join(f.repo, name), "line\n");
        write(f.scope, name + "\n");
        expectRejected(
          run(f, [[candidate([location(name, 1)])]]),
          "safe repository-relative POSIX path",
        );
      }
    },
  );

  test.skipIf(process.platform !== "win32")(
    "normalizes Windows separators and rejects drive-qualified locations",
    () => {
      const f = fixture();
      write(f.scope, "app\\routes.py\r\n");
      expectStatus(run(f, [[candidate([location("app\\routes.py")])]]), 0);
      expect((ledger(f)[0]!["locations"] as Row[])[0]!["path"]).toBe(
        "app/routes.py",
      );
      expectRejected(
        run(f, [[candidate([location("C:routes.py")])]]),
        "repository-relative path without traversal",
      );
    },
  );

  test.skipIf(process.platform !== "linux")(
    "preserves an invalid filename byte near the end of a longer launcher payload",
    () => {
      const f = fixture();
      const input = Buffer.concat([
        Buffer.from(join(f.root, "candidates-")),
        Buffer.from([0xff]),
      ]);
      writeFileSync(input, JSON.stringify(candidate()) + "\n");
      write(join(f.root, "candidates-\ufffd"), "wrong input\n");
      const args = [
        "normalize-candidates",
        "--repo-root",
        "İrepository",
        "--in-scope-files",
        "in-scope.txt",
        "--out",
        "combined.jsonl",
        "--input",
      ];
      // The invalid byte sits at offset 191, where Node 20's decoder lost it.
      const padding =
        191 - Buffer.byteLength(["x", "", ...args, "candidates-"].join("\0"));
      const result = spawnSync(
        "/bin/sh",
        [
          "-c",
          'exec "$@" "candidates-$(printf \'\\377\')"',
          "helper-test",
          launcher,
          "--helper",
          ...args,
        ],
        {
          cwd: f.root,
          env: {
            ...process.env,
            HOME: "h".repeat(padding),
            CODEX_MCP_NODE_PATH: node,
          },
          encoding: "utf8",
        },
      );
      expectStatus(result, 0);
      expect(ledger(f)).toHaveLength(1);
      expect(readFileSync(join(f.root, "candidates-\ufffd"), "utf8")).toBe(
        "wrong input\n",
      );
    },
  );

  test.skipIf(process.platform === "win32")(
    "preserves canonical byte paths and rejects links outside the repository",
    () => {
      const f = fixture();
      const raw = Buffer.concat([
        Buffer.from(f.root + "/repository-"),
        process.platform === "darwin" ? Buffer.from("é") : Buffer.from([0xff]),
      ]);
      mkdirSync(raw);
      writeFileSync(Buffer.concat([raw, Buffer.from("/entry.py")]), "one\n");
      const alias = join(f.root, "alias");
      symlinkSync(raw, alias, "dir");
      write(f.scope, "entry.py\n");
      const result = run({ ...f, repo: alias }, [
        [candidate([location("entry.py", 1)])],
      ]);
      expectStatus(result, 0);
      expect((ledger(f)[0]!["locations"] as Row[])[0]!["path"]).toBe(
        "entry.py",
      );
      const outside = join(f.root, "outside.py");
      write(outside, "one\n");
      symlinkSync(outside, join(f.repo, "outside.py"));
      write(f.scope, "app/routes.py\n");
      expectRejected(
        run(f, [[candidate([location(), location("outside.py", 1, "sink")])]]),
        "must resolve inside --repo-root",
      );
    },
  );

  test.skipIf(process.platform !== "win32")(
    "keeps Unicode sibling directories outside candidate and deleted-file scope",
    () => {
      const f = fixture();
      const sibling = join(f.root, "i\u0307repository");
      write(join(sibling, "source.py"), "one\n");
      symlinkSync(sibling, join(f.repo, "outside"), "junction");
      expectRejected(
        run(f, [
          [candidate([location(), location("outside/source.py", 1, "sink")])],
        ]),
        "must resolve inside --repo-root",
      );
      write(f.scope, "app/routes.py\noutside/deleted.py\n");
      expectRejected(
        run(f, [[candidate()]], ["--allow-missing-in-scope"]),
        "path escapes repository",
      );
      expect(existsSync(f.output)).toBe(false);
    },
  );

  test("accepts documented options, multiple inputs, home expansion, and literal dash output", () => {
    const f = fixture();
    const input = join(f.root, "input.jsonl");
    write(input, JSON.stringify(candidate()) + "\n");
    const cli = (...args: string[]) =>
      spawnSync(node, [helper, "normalize-candidates", ...args], {
        cwd: f.root,
        env: { ...process.env, HOME: f.root, USERPROFILE: f.root },
        encoding: "utf8",
      });
    expectStatus(
      cli(
        "--input",
        input,
        input,
        "--out=-",
        "--repo-root",
        "~/İrepository",
        "--in-scope-files=~/in-scope.txt",
      ),
      0,
    );
    expect(JSON.parse(readFileSync(join(f.root, "-"), "utf8"))).toHaveProperty(
      "candidate_id",
    );
    expectStatus(cli("--help"), 0);
    for (const args of [
      [],
      ["--input"],
      ["--unknown", input],
      ["--allow-missing-in-scope=true"],
    ])
      expectRejected(cli(...args));
  });
});
