import assert from "node:assert/strict";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { bundledMcpDefine, importSource } from "./import-module.ts";
import { temporaryDirectory } from "./support/temporary-directories.ts";

const { normalizeCandidateBatch, normalizeCandidatesCommand } =
  await importSource("src/helpers/normalize-candidates.ts", {
    define: bundledMcpDefine("helpers"),
  });

test("normalizer preserves filename whitespace and accepts a missing scope file only with the diff option", async (t) => {
  const root = await temporaryDirectory("normalize-candidates-");
  t.after(() => rm(root, { recursive: true, force: true }));
  const repo = join(root, "repo");
  await mkdir(repo);
  const file = " file.ts";
  await writeFile(join(repo, file), "source\n");
  const inventory = join(root, "inventory.txt");
  const input = join(root, "input.jsonl");
  const output = join(root, "output.jsonl");
  await writeFile(
    input,
    JSON.stringify({
      cwe_ids: ["CWE-20"],
      locations: [{ path: file, start_line: 1, role: "entrypoint" }],
      summary: "Synthetic candidate",
      evidence: "Synthetic evidence",
    }),
  );
  const args = [
    "--input",
    input,
    "--out",
    output,
    "--repo-root",
    repo,
    "--in-scope-files",
    inventory,
  ];
  const errors: string[] = [];
  t.mock.method(console, "log", () => {});
  t.mock.method(console, "error", (message: string) => errors.push(message));

  await writeFile(inventory, "\ndeleted\r\n" + file);
  assert.equal(normalizeCandidatesCommand(args), 2);
  assert.match(
    errors.join("\n"),
    /in-scope file row 2:.*(?:ENOENT|Windows filesystem error 2:)/u,
  );
  await assert.rejects(readFile(output), { code: "ENOENT" });
  assert.equal(
    normalizeCandidatesCommand([...args, "--allow-missing-in-scope"]),
    0,
  );
  assert.equal(
    JSON.parse(await readFile(output, "utf8")).locations[0].path,
    file,
  );
  await writeFile(inventory, file + "\r\n");
  assert.equal(normalizeCandidatesCommand(args), 0);
});

test("line 1 anchors an empty changed file, on disk or at a revision", async (t) => {
  const repoRoot = await temporaryDirectory("empty-policy-");
  t.after(() => rm(repoRoot, { recursive: true, force: true }));
  const path = "policy.conf";
  const inventory = Buffer.from(path);
  await writeFile(join(repoRoot, path), "");
  for (const sources of [
    undefined,
    new Map([[path, { path, lineCount: 0 }]]),
  ]) {
    const submit = (line: number) =>
      normalizeCandidateBatch({
        repoRoot,
        inventory,
        sources,
        allowMissing: false,
        candidates: [
          {
            cwe_ids: ["CWE-862"],
            locations: [{ path, start_line: line, role: "entrypoint" }],
            summary: "The empty policy disables access checks.",
            evidence: "The deny rule was removed.",
          },
        ],
      });
    assert.doesNotThrow(() => submit(1));
    assert.throws(() => submit(2), /exceeds/);
  }
});

test("reports the candidate field that invalidates the second batch row", async (t) => {
  const root = await temporaryDirectory("normalize-candidates-");
  t.after(() => rm(root, { recursive: true, force: true }));
  const inventory = Buffer.from("source.ts\n");
  await writeFile(join(root, "source.ts"), "one\ntwo\n");
  const location = { path: "source.ts", start_line: 2, role: "entrypoint" };
  const valid = {
    cwe_ids: ["CWE-89"],
    locations: [location],
    summary: "Synthetic candidate",
    evidence: "Synthetic evidence",
  };

  for (const [change, error] of [
    [{ cwe_ids: null }, "cwe_ids: expected an array"],
    [{ cwe_ids: [12] }, "cwe_ids: expected CWE strings"],
    [
      { cwe_ids: ["SQL injection"] },
      'cwe_ids: unsupported value "SQL injection"',
    ],
    [{ cwe_ids: ["CWE-0"] }, 'cwe_ids: unsupported value "CWE-0"'],
    [{ locations: [] }, "locations: expected a non-empty array"],
    [{ locations: [null] }, "locations: expected location objects"],
    [
      { locations: [{ ...location, start_line: "2" }] },
      "start_line: expected a positive integer",
    ],
    [
      { locations: [{ ...location, start_line: 1.5 }] },
      "start_line: expected a positive integer",
    ],
    [
      { locations: [{ ...location, end_line: 1 }] },
      "end_line: must be greater than or equal to start_line",
    ],
    [
      { locations: [{ ...location, role: "rootControl" }] },
      "role: unsupported value rootControl",
    ],
    [
      { locations: [{ ...location, line: 2 }] },
      "locations: unsupported fields line",
    ],
    [{ disposition: "reportable" }, "unsupported fields disposition"],
    [{ candidate_id: " " }, "candidate_id: expected a non-empty string"],
    [{ summary: " \t\r\n" }, "summary: expected a non-empty string"],
    [{ evidence: null }, "evidence: expected a non-empty string"],
    [{ context: " " }, "context: expected a non-empty string"],
    [{ instance: false }, "instance: expected a non-empty string"],
  ] as const) {
    assert.throws(
      () =>
        normalizeCandidateBatch({
          repoRoot: root,
          inventory,
          allowMissing: false,
          candidates: [valid, { ...valid, ...change }],
        }),
      { message: `discovery candidates: candidate input row 2: ${error}` },
    );
  }
});

test(
  "POSIX inventories distinguish CRLF from a literal trailing carriage return",
  {
    skip: process.platform === "win32",
  },
  async (t) => {
    const repoRoot = await temporaryDirectory("scope-endings-");
    t.after(() => rm(repoRoot, { recursive: true, force: true }));
    for (const name of ["file", "file\r", "plain", "literal\r"])
      await writeFile(join(repoRoot, name), "one\n");
    const normalize = (inventory: string, path: string, allowMissing = false) =>
      normalizeCandidateBatch({
        repoRoot,
        inventory: Buffer.from(inventory),
        allowMissing,
        candidates: [
          {
            cwe_ids: ["CWE-20"],
            locations: [{ path, start_line: 1, role: "entrypoint" }],
            summary: "Synthetic candidate",
            evidence: "Synthetic evidence",
          },
        ],
      });
    const ambiguous = /in-scope file row 1: ambiguous carriage-return paths/;
    assert.throws(() => normalize("file\r\n", "file"), ambiguous);
    assert.throws(() => normalize("literal\r\n", "literal\r", true), ambiguous);
    assert.doesNotThrow(() => normalize("file\r\nplain\r\n", "file"));
    assert.doesNotThrow(() => normalize("file\r\nliteral\r\n", "file\r"));
    assert.throws(
      () => normalize("file\r\nplain\r\nliteral\r\n", "file"),
      ambiguous,
    );
    assert.doesNotThrow(() => normalize("file\r", "file\r"));
  },
);
