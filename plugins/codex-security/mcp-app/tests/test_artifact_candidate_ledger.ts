import assert from "node:assert/strict";
import { mkdir, readFile, rename, symlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { after, test } from "node:test";
import { importSource } from "./import-module.ts";
import { jsonLines, readJsonLines } from "./support/json.ts";
import { createTemporaryDirectories } from "./support/temporary-directories.ts";

const {
  candidateAttackPathsInputSchema,
  candidateValidationsInputSchema,
  recordCodexSecurityCandidateAttackPaths: writeAttackPaths,
  recordCodexSecurityCandidateValidations: writeValidations,
} = await importSource("src/artifact-candidate-ledger.ts");

const { listCodexSecurityCandidates } = await importSource(
  "src/artifact-discovery.ts",
);
const scanId = "11111111-1111-4111-8111-111111111111";
const directories = createTemporaryDirectories(true);
after(() => directories.cleanup());

async function fixture(rows: unknown[]) {
  const root = await directories.create("candidate-ledger-");
  const ledger = join(
    root,
    "artifacts",
    "02_discovery",
    "candidate_ledger.jsonl",
  );
  await mkdir(dirname(ledger), { recursive: true });
  await writeFile(ledger, jsonLines(rows));
  return { context: { root, repoRoot: root, layout: "scan" }, ledger };
}

function candidate(candidate_id: string) {
  return {
    candidate_id,
    cwe_ids: ["CWE-79"],
    locations: [
      {
        path: `src/${candidate_id}.ts`,
        start_line: 1,
        end_line: 1,
        role: "sink",
      },
    ],
    summary: "Unescaped template",
    evidence: "Template renders request input.",
    discovery_extension: { reviewer: "one" },
  };
}

const validation = {
  disposition: "reportable",
  method: "static trace",
  confidence: "high",
  confidence_rationale: "Unescaped input.",
  rubric: ["Attacker-controlled", { criterion: "Reachable", satisfied: true }],
  evidence: ["Template reads request body."],
  counterevidence_or_proof_gap: "No escaping.",
  remaining_uncertainty: "",
  extension: { reviewed: true },
};
const attackPath = {
  decision: "reportable",
  dataflow: "Request to template.",
  reachability: "Public route.",
  counterevidence: "No escaping.",
  impact: "high",
  likelihood: "medium",
  severity: "high",
  severity_rationale: "Script injection.",
  change_conditions: "Escape the output.",
  extension: { reviewed: true },
};
const deferred = {
  ...attackPath,
  decision: "deferred",
  proof_gap: "Deployment unknown.",
};

test("attack path decisions require matching severity and proof gaps", () => {
  const accepts = (fields: object) =>
    candidateAttackPathsInputSchema.safeParse({
      scanId,
      attackPaths: [
        { candidateId: "a", attackPath: { ...attackPath, ...fields } },
      ],
    }).success;
  for (const severity of ["critical", "high", "medium", "low"])
    assert.ok(accepts({ severity }));
  assert.equal(accepts({ severity: "ignore" }), false);
  assert.equal(accepts({ decision: "ignore" }), false);
  assert.ok(accepts({ decision: "ignore", severity: "ignore" }));
  assert.equal(accepts({ decision: "deferred" }), false);
  assert.ok(accepts(deferred));
});

test("validation requires a supported disposition", () => {
  assert.equal(
    candidateValidationsInputSchema.safeParse({
      scanId,
      validations: [
        {
          candidateId: "a",
          validation: { ...validation, disposition: "partially_validated" },
        },
      ],
    }).success,
    false,
  );
});

test("enrichment matches candidates by id and preserves discovery data, order and previous phases on retry", async () => {
  const a = candidate("a");
  const b = candidate("b");
  const c = candidate("c");
  const { context, ledger } = await fixture([a, b, c]);
  const gap = { ...validation, disposition: "deferred" };
  const suppressed = { ...validation, disposition: "suppressed" };
  const validations = [
    { candidateId: "c", validation: suppressed },
    { candidateId: "b", validation: gap },
    { candidateId: "a", validation },
  ];
  const payload = candidateValidationsInputSchema.parse({
    scanId,
    validations,
  });
  assert.deepEqual(await writeValidations(context, payload), {
    kind: "candidate_validations",
    operation: "replace",
    rowsWritten: 3,
  });
  const attackPaths = [
    { candidateId: "b", attackPath: deferred },
    { candidateId: "a", attackPath },
  ];
  assert.deepEqual(
    await writeAttackPaths(
      context,
      candidateAttackPathsInputSchema.parse({ scanId, attackPaths }),
    ),
    {
      kind: "candidate_attack_paths",
      operation: "replace",
      rowsWritten: 2,
    },
  );
  const expected = [
    { ...a, validation, attack_path: attackPath },
    { ...b, validation: gap, attack_path: deferred },
    { ...c, validation: suppressed },
  ];
  assert.deepEqual(await readJsonLines(ledger), expected);
  await writeValidations(context, payload);
  assert.deepEqual(
    (await listCodexSecurityCandidates({}, context)).rows,
    expected,
  );
});

const eligible = { ...candidate("a"), validation };

test("revalidation retires a deferred attack path only when the candidate becomes ineligible", async () => {
  const { context } = await fixture([eligible]);
  await writeAttackPaths(context, {
    attackPaths: [{ candidateId: "a", attackPath: deferred }],
  });
  for (const disposition of ["reportable", "deferred", "suppressed"]) {
    const updated = { ...validation, disposition };
    await writeValidations(context, {
      validations: [{ candidateId: "a", validation: updated }],
    });
    assert.deepEqual((await listCodexSecurityCandidates({}, context)).rows, [
      {
        ...eligible,
        validation: updated,
        ...(disposition !== "suppressed" && { attack_path: deferred }),
      },
    ]);
  }
});

test("listing and both ledger updates reject the same malformed normalized rows", async () => {
  for (const row of [
    { ...eligible, candidate_id: " " },
    { ...eligible, locations: [{ ...eligible.locations[0], start_line: 2 }] },
  ]) {
    const { context, ledger } = await fixture([row]);
    const error = /row 1 does not match its artifact schema/;
    await assert.rejects(listCodexSecurityCandidates({}, context), error);
    await assert.rejects(writeValidations(context, { validations: [] }), error);
    await assert.rejects(writeAttackPaths(context, { attackPaths: [] }), error);
    assert.equal(await readFile(ledger, "utf8"), jsonLines([row]));
  }
});

for (const [phase, schema, write, payload] of [
  [
    "validation",
    candidateValidationsInputSchema,
    writeValidations,
    (...ids: string[]) => ({
      validations: ids.map((candidateId) => ({ candidateId, validation })),
    }),
  ],
  [
    "attack path",
    candidateAttackPathsInputSchema,
    writeAttackPaths,
    (...ids: string[]) => ({
      attackPaths: ids.map((candidateId) => ({ candidateId, attackPath })),
    }),
  ],
] as const) {
  test(`${phase} batches must cover each eligible id exactly once before replacing any rows`, async () => {
    const rows = [
      eligible,
      {
        ...candidate("b"),
        validation: { ...validation, disposition: "deferred" },
      },
    ];
    const { context, ledger } = await fixture(rows);
    for (const [input, expected] of [
      [payload("a"), /missing b/],
      [payload("a", "b", "extra"), /unknown candidate extra/],
      [payload("a", "b", "a"), /repeats candidate a/],
    ] as const) {
      await assert.rejects(write(context, input), expected);
      assert.equal(await readFile(ledger, "utf8"), jsonLines(rows));
    }
    await assert.rejects(
      write({ ...context, layout: "worker" }, payload("a", "b")),
      /scan-bound/,
    );
    assert.equal(await readFile(ledger, "utf8"), jsonLines(rows));
  });

  test(`${phase} accepts a scan-bound empty ledger`, async () => {
    const { context, ledger } = await fixture([]);
    const input = payload();
    assert.equal(schema.safeParse(input).success, false);
    assert.equal(
      schema.safeParse({ scanId, ...input, path: "elsewhere" }).success,
      false,
    );
    assert.equal(
      (await write(context, schema.parse({ scanId, ...input }))).rowsWritten,
      0,
    );
    assert.equal(await readFile(ledger, "utf8"), "");
  });
}

test("attack paths reject candidates without an eligible validation", async () => {
  const rows = [
    {
      ...candidate("a"),
      validation: { ...validation, disposition: "suppressed" },
    },
    {
      ...candidate("b"),
      validation: { ...validation, disposition: "not_applicable" },
    },
    candidate("c"),
  ];
  const { context, ledger } = await fixture(rows);
  for (const { candidate_id } of rows) {
    await assert.rejects(
      writeAttackPaths(context, {
        attackPaths: [{ candidateId: candidate_id, attackPath }],
      }),
      /reportable or deferred validation/,
    );
    assert.equal(await readFile(ledger, "utf8"), jsonLines(rows));
  }
});

test("corrupt ledger input prevents replacement", async () => {
  const { context, ledger } = await fixture([]);
  for (const [input, expected] of [
    [jsonLines([eligible, eligible]), /repeats candidate a/],
    [jsonLines([eligible]) + "{bad\n", /row 2 is not valid JSON/],
  ] as const) {
    await writeFile(ledger, input);
    await assert.rejects(listCodexSecurityCandidates({}, context), expected);
    await assert.rejects(
      writeValidations(context, {
        validations: [{ candidateId: "a", validation }],
      }),
      expected,
    );
    assert.equal(await readFile(ledger, "utf8"), input);
  }
});

test(
  "validation refuses to follow a symlinked candidate ledger",
  { skip: process.platform === "win32" },
  async () => {
    const row = candidate("a");
    const { context, ledger } = await fixture([row]);
    const outside = join(
      await directories.create("outside-scan-"),
      "ledger.jsonl",
    );
    await rename(ledger, outside);
    await symlink(outside, ledger);
    await assert.rejects(
      writeValidations(context, {
        validations: [{ candidateId: "a", validation }],
      }),
      /regular/,
    );
    assert.deepEqual(await readJsonLines(outside), [row]);
  },
);
