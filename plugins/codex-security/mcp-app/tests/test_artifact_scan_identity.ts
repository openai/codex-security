import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  mkdir,
  readFile,
  readdir,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import test, { type TestContext } from "node:test";
import { readJson, writeJson } from "./support/json.ts";
import { reviewSurface } from "./scan-draft-fixture.ts";
import {
  draftApi,
  draftFixture,
  fixture,
  interruptDraftWrite,
} from "./scan-draft-recovery-fixture.ts";
import {
  type FixtureFinding,
  type RecoveredFinding,
  type DraftFixture,
  finding,
  recoveryPair,
  savedWorker,
  recoverAndFinalize,
  dateDraftFiles,
} from "./scan-identity-recovery-fixture.ts";

const candidate = (title: string, candidateId = "shared", workerId?: string) =>
  finding(title, {
    provenance: {
      source: "local_plugin",
      candidateId,
      ...(workerId && { workerId }),
    },
  });
const location = (line: number) => ({
  path: "src/example.py",
  startLine: line,
});
const annotated = {
  source: "authored",
  version: 1,
  description: "Initial annotation",
};

async function worker(parent: DraftFixture, id = "reviewer") {
  const root = path.join(parent.root, id);
  await mkdir(root, { recursive: true });
  return draftFixture(root, "worker");
}

async function saved(writer: DraftFixture): Promise<FixtureFinding[]> {
  return (await readJson(writer.findingsPath)).findings;
}
async function fromWorker(writer: DraftFixture, workerId = "reviewer") {
  return (await saved(writer)).map((row) => ({
    ...row,
    provenance: { ...row.provenance, workerId },
  }));
}

function sameFindings(
  result: Awaited<ReturnType<typeof recoverAndFinalize>>,
  count: number,
) {
  assert.deepEqual(result.warnings, []);
  assert.equal(result.recovered.length, count);
  const byId = (rows: RecoveredFinding[]) =>
    rows.toSorted((a, b) => a.findingId.localeCompare(b.findingId));
  assert.deepEqual(byId(result.recovered), byId(result.normal));
  return result.recovered;
}

// Publish the same revisions normally and with interrupted writes. A worker's
// normal result passes through parent publication before finalization.
async function revisions(t: TestContext, layout: "parent" | "worker") {
  const { normal, recovered, recover } = await recoveryPair(
    t,
    layout === "parent" ? "standard" : "deep",
  );
  const writer = layout === "worker" ? await worker(normal) : normal;
  const interrupted = layout === "worker" ? await worker(recovered) : recovered;
  let time = 100;
  async function write(
    rows: FixtureFinding[],
    stage: "published" | "checkpoint" | "before result",
    complete = false,
  ) {
    // Keep prior observations older, even on filesystems with coarse clocks.
    await dateDraftFiles(interrupted.root, time++, true);
    await writer.writeFindings(rows, { complete });
    const commit = () => interrupted.writeFindings(rows, { complete });
    if (stage === "published") await commit();
    else if (stage === "checkpoint")
      await interrupted.checkpoint(
        interrupted.findingsDraft(rows, { complete }),
      );
    else await interruptDraftWrite(interrupted.findingsPath, commit);
  }
  async function finish(provenanceDetails = false) {
    if (layout === "worker")
      await normal.writeFindings(await fromWorker(writer));
    return recover({
      workers: layout === "worker" ? [savedWorker(interrupted.root)] : [],
      provenanceDetails,
    });
  }
  return { writer, interrupted, write, finish };
}

test("the first checkpoint seals with the same readable anchors and sibling instances as publication", async (t) => {
  const pair = await revisions(t, "parent");
  const rows = [
    finding("Café /réview._"),
    candidate("Unicode candidate", "Évidence /réview._"),
    finding("Extension candidate", {
      extensions: { candidateId: "from-extension" },
    }),
    { ...candidate("First"), extensions: { reportId: "Report One" } },
    { ...candidate("Second"), extensions: { ledgerRowId: "Ledger Two" } },
    candidate("Third"),
    finding("Other first", { extensions: { ledgerRowId: "shared-ledger" } }),
    finding("Other second", { extensions: { ledgerRowId: "shared-ledger" } }),
  ];
  await pair.write(rows, "checkpoint");
  const reports = sameFindings(await pair.finish(), rows.length);
  assert.deepEqual(
    reports
      .filter((r) => r.identity.anchor === "shared")
      .map((r) => r.identity.instance)
      .sort(),
    ["ledger-two", "report-one", "third"],
  );
});

test("only a nonblank candidate, report or ledger connects evidence that moved to a new path", async (t) => {
  const { write, finish } = await revisions(t, "parent");
  // Python's default strip() and JavaScript trim() differ on the BOM and control characters.
  const inputs = [
    candidate("blank", "\ufeff \u00a0\u2003\u3000"),
    finding("empty extension", {
      extensions: {
        candidateId: "\ufeff",
        reportId: "\ufeff",
        ledgerRowId: "\ufeff",
      },
    }),
    candidate("next line", "\u0085"),
    candidate("separator", "\u001c"),
    {
      ...candidate("extension fallback", "\ufeff"),
      extensions: { candidateId: "candidate-1" },
    },
    finding("report fallback", {
      extensions: { candidateId: "\ufeff", reportId: "report-1" },
    }),
    finding("ledger fallback", {
      extensions: { reportId: "\ufeff", ledgerRowId: "ledger-1" },
    }),
  ];
  for (const file of ["first.py", "second.py"])
    await write(
      inputs.map((row, i) => ({
        ...row,
        ruleId: `fixture.rule-${i}`,
        locations: [{ path: file, startLine: 1 }],
      })),
      "checkpoint",
    );
  const reports = sameFindings(await finish(), 9);
  assert.deepEqual(
    reports
      .filter((r) => r.locations[0]!.path === "first.py")
      .map((r) => r.title)
      .sort(),
    ["blank", "empty extension"],
  );
  assert.deepEqual(
    reports
      .filter((r) => r.locations[0]!.path === "second.py")
      .map((r) => r.title)
      .sort(),
    inputs.map((r) => r.title).sort(),
  );
});

test("only a change to the primary worker location or its explicit range splits the report", async (t) => {
  const { write, finish } = await revisions(t, "worker");
  const a = location(1),
    b = { path: "second.py", startLine: 2 },
    c = location(3);
  const originals = ["path", "range", "secondary"].map((label) =>
    finding(label, { ruleId: `fixture.${label}`, locations: [a, b, c] }),
  );
  const revisedLocations = [
    [b, a, c],
    [{ ...a, endLine: 1 }, b, c],
    [a, c, b],
  ];
  const revised = originals.map((row, i) => ({
    ...row,
    title: `Revised ${row.title}`,
    locations: revisedLocations[i]!,
  }));
  await write(originals, "published");
  await write(revised, "checkpoint");
  const result = await finish(true);
  const histories = (rows: RecoveredFinding[]) =>
    rows.map(({ evidenceProvenance, ...row }) => ({
      ...row,
      history: evidenceProvenance!.previousFindings.map(
        ({ title, summary, locations }) => ({ title, summary, locations }),
      ),
    }));
  const reports = histories(result.recovered);
  sameFindings(
    { ...result, normal: histories(result.normal), recovered: reports },
    5,
  );
  assert.deepEqual(reports.map((r) => r.title).sort(), [
    "Revised path",
    "Revised range",
    "Revised secondary",
    "path",
    "range",
  ]);
  for (const row of reports) {
    const { title, summary, locations } = originals[2]!;
    assert.deepEqual(
      row.history,
      row.title === "Revised secondary" ? [{ title, summary, locations }] : [],
    );
  }
});

const digestName = (bytes: string) =>
  createHash("sha256").update(bytes).digest("hex") + ".json";
async function importCheckpoint(writer: DraftFixture, bytes: string) {
  const directory = path.join(writer.root, "checkpoints");
  await writeFile(path.join(directory, digestName(bytes)), bytes);
}

for (const layout of ["parent", "worker"] as const)
  test(`${layout} matches reordered JSON observations across integer and decimal spellings, keeping booleans distinct`, async (t) => {
    const { write, writer, interrupted, finish } = await revisions(t, layout);
    const observations = [true, 1, false, 0].map((value) =>
      finding("Review", { extensions: { observations: [{ value }] } }),
    );
    await write(observations, layout === "parent" ? "published" : "checkpoint");
    await dateDraftFiles(interrupted.root, 100);
    const reversed = observations.toReversed();
    await writer.writeFindings(reversed);
    const bytes = JSON.stringify(interrupted.findingsDraft(reversed))
      .replace('"value":1', '"value":1.0')
      .replace('"value":0', '"value":-0.0');
    await importCheckpoint(interrupted, bytes);
    const reports = sameFindings(await finish(), 4);
    assert.deepEqual(
      new Set(reports.map((r) => r.extensions?.observations)),
      new Set(observations.map((r) => r.extensions?.observations)),
    );
  });

async function jsonBytes(root: string) {
  const names = await readdir(root, { recursive: true });
  const bytes = new Map<string, Buffer>();
  for (const name of names.filter((n) => n.endsWith(".json")))
    bytes.set(name, await readFile(path.join(root, name)));
  return bytes;
}
test("a terminal worker rewrite keeps independent evidence and removes redundant observations without altering saved sources", async (t) => {
  const { write, interrupted, finish } = await revisions(t, "worker");
  const observe = (title: string, value: boolean | number, extra: boolean) =>
    finding(title, {
      ruleId: `fixture.${title}`,
      extensions: {
        observation: { value, ...(extra && { note: "Additional evidence" }) },
        ...(extra && { reportId: "report-1" }),
      },
    });
  const enriched = observe("enriched", true, true),
    numeric = observe("numeric", 1, true);
  const repeated = finding("Repeated", {
    ruleId: "fixture.repeated",
    extensions: { ledgerRowId: "ledger-1" },
  });
  const moved = finding("Moved", { ruleId: "fixture.moved" });
  const pinned = { ...moved, extensions: { reportId: "report-2" } };
  await write(
    [
      enriched,
      observe("enriched", true, false),
      numeric,
      observe("numeric", true, false),
      repeated,
      repeated,
      moved,
      pinned,
    ],
    "published",
    true,
  );
  await write(
    [
      enriched,
      numeric,
      repeated,
      { ...moved, locations: [location(2)] },
      pinned,
    ],
    "checkpoint",
    true,
  );
  const before = await jsonBytes(interrupted.root);
  const reports = sameFindings(await finish(), 6);
  assert.deepEqual(reports.map((r) => r.title).sort(), [
    "Moved",
    "Moved",
    "Repeated",
    "enriched",
    "numeric",
    "numeric",
  ]);
  for (const [file, bytes] of before)
    assert.deepEqual(await readFile(path.join(interrupted.root, file)), bytes);
});

test("opaque worker annotations survive repeat writes and parent recovery", async (t) => {
  const w = await fixture(t, "worker");
  const findings = [{ id: "object" }, ["array"], "string"].map((workerId) =>
    finding("Review", {
      provenance: { source: "local_plugin", candidateId: "shared", workerId },
    }),
  );
  await w.writeFindings(findings);
  await w.writeFindings(findings);
  const rows = await saved(w);
  assert.deepEqual(rows, findings);
  const { write, finish } = await revisions(t, "parent");
  await write(rows, "published");
  const reports = sameFindings(await finish(), rows.length);
  assert.deepEqual(
    reports.map((r) => r.workerMetadata),
    rows.map((r) => r.provenance.workerId),
  );
});

test("legacy canonical rows recover distinct siblings while collapsing the same candidate's duplicate", async (t) => {
  const { normal, recovered, recover } = await recoveryPair(t, "standard");
  const candidates = [
    candidate("First"),
    candidate("Second"),
    finding("Other", { extensions: { candidateId: "other-1" } }),
  ];
  const added = { ...candidates[2]!, extensions: { candidateId: "other-2" } };
  await normal.writeFindings([...candidates, added]);
  await recovered.writeFindings(candidates);
  const doc = await readJson(recovered.findingsPath);
  delete doc.findings[0].identity;
  delete doc.findings[1].identity;
  doc.findings.push(candidates[2]!, added);
  await writeJson(recovered.findingsPath, doc);
  const result = await recover();
  assert.deepEqual(result.warnings, [
    "Skipped malformed finding 4: duplicate logical finding.",
  ]);
  assert.equal(result.recovered.length, 4);
  assert.deepEqual(result.recovered, result.normal);
});

test("canonical revisions restore missing identities and respect authored changes", async (t) => {
  const { normal, recovered, recover } = await recoveryPair(t, "standard");
  const old = finding("Legacy", {
    identity: {
      anchor: "legacy",
      instance: "r1",
      description: "Saved annotation",
    },
  });
  const changed = finding("Authored", { identity: { anchor: "old" } });
  for (const f of [normal, recovered]) await f.writeFindings([old, changed]);
  const { identity: _omitted, ...legacy } = old;
  const rows = [
    { ...legacy, summary: "Revised legacy report" },
    { ...changed, identity: { anchor: "updated", instance: "r2" } },
  ];
  await normal.writeFindings(rows);
  const doc = await readJson(recovered.findingsPath);
  doc.findings = rows;
  await writeJson(recovered.findingsPath, doc);
  const reports = sameFindings(await recover(), 3);
  assert.deepEqual(
    reports.find((r) => r.title === old.title)?.identity,
    old.identity,
  );
});

for (const cut of ["checkpoint", "before result"] as const)
  test(`successive interruptions at ${cut} retain the allocated identity when a report acquires a candidate`, async (t) => {
    const { write, finish } = await revisions(t, "parent");
    const report = finding("Report", { extensions: { reportId: "report-1" } });
    const plain = finding("Plain", { ruleId: "fixture.other" });
    await write([report, plain], cut);
    await write(
      [
        {
          ...report,
          provenance: { ...report.provenance, candidateId: "linked" },
        },
        { ...plain, extensions: { candidateId: "added" } },
      ],
      cut,
    );
    const reports = sameFindings(await finish(), 2);
    assert.equal(
      reports.find((r) => r.title === "Report")?.candidateId,
      "linked",
    );
    assert.equal(
      reports.find((r) => r.title === "Plain")?.extensions?.candidateId,
      "added",
    );
  });

test("changing a report identifier separates siblings unless they share an authored identity", async (t) => {
  const { write, finish } = await revisions(t, "parent");
  const snapshot = (id: string) => [
    { ...candidate("Report", "a"), extensions: { reportId: id } },
    { ...candidate("Ledger", "b"), extensions: { ledgerRowId: id } },
    {
      ...candidate("Authored", "c"),
      identity: { anchor: "stable" },
      extensions: { reportId: id },
    },
  ];
  await write(snapshot("before"), "published");
  await write(snapshot("after"), "checkpoint", true);
  const reports = sameFindings(await finish(), 5);
  assert.deepEqual(reports.map((r) => r.title).sort(), [
    "Authored",
    "Ledger",
    "Ledger",
    "Report",
    "Report",
  ]);
});

test("a changed report ID in history stays historical through an empty retry", async (t) => {
  const f = await fixture(t, "diff");
  await f.writeFindings([
    finding("Review", { extensions: { reportId: "old" } }),
  ]);
  const initial = (await saved(f))[0]!;
  await f.writeFindings([{ ...initial, extensions: { reportId: "new" } }]);
  await f.write(f.draft());
  const reports = await saved(f);
  assert.equal(reports.length, 1);
  const current = reports[0]!;
  assert.deepEqual(current.identity, initial.identity);
  assert.equal(current.extensions?.reportId, "new");
  assert.ok(
    (current.provenance.previousFindings as FixtureFinding[]).some(
      (r) => r.extensions?.reportId === "old",
    ),
  );
});

test("recovery can grow a published singleton into a pair before findings.json is replaced", async (t) => {
  const { write, finish } = await revisions(t, "parent");
  const first = candidate("First"),
    second = candidate("Second");
  await write([first], "published");
  await write([first, second], "before result");
  sameFindings(await finish(), 2);
});

test("a later authored anchor is independent from a raw candidate's generated anchor", async (t) => {
  const { write, finish } = await revisions(t, "parent");
  const row = candidate("Review");
  await write([row], "checkpoint");
  await write([{ ...row, identity: { anchor: "authored" } }], "checkpoint");
  assert.deepEqual(
    sameFindings(await finish(), 2)
      .map((r) => r.identity.anchor)
      .sort(),
    ["authored", "shared"],
  );
});

test("a growing candidate group matches its two historical locations one to one", async (t) => {
  const { write, finish } = await revisions(t, "parent");
  const a = finding("Review", { extensions: { candidateId: "same" } });
  const b = { ...a, locations: [location(2)] };
  for (const rows of [[a], [b], [b, a]]) await write(rows, "checkpoint");
  assert.deepEqual(
    sameFindings(await finish(), 2)
      .map((r) => r.locations[0]!.startLine)
      .sort(),
    [1, 2],
  );
});

test("repeated publication of siblings sharing a ledger keeps both IDs through a revision", async (t) => {
  const { write, finish } = await revisions(t, "parent");
  const first = {
    ...candidate("First"),
    extensions: { ledgerRowId: "ledger-1" },
  };
  const second = { ...first, title: "Second" };
  await write([first, second], "published");
  await write([first, second], "published");
  await write([{ ...first, summary: "Revised" }, second], "checkpoint");
  const reports = sameFindings(await finish(), 2);
  assert.equal(new Set(reports.map((r) => r.findingId)).size, 2);
});

test("an exact raw match gets priority over a candidate-enriched copy in the same batch", async (t) => {
  const { write, finish } = await revisions(t, "parent");
  const first = finding("First");
  await write([first], "checkpoint");
  await write([candidate("First"), first], "checkpoint");
  sameFindings(await finish(), 2);
});

test("the unreported revision matches its unreported predecessor alongside an independent report", async (t) => {
  const { write, finish } = await revisions(t, "parent");
  const first = finding("First");
  await write([first], "checkpoint");
  await write(
    [
      finding("Other", { extensions: { reportId: "r2" } }),
      { ...first, summary: "Revised", severity: { level: "high" } },
    ],
    "checkpoint",
  );
  sameFindings(await finish(), 2);
});

test("an unmatched new sibling cannot absorb another sibling after an exact match", async (t) => {
  const { write, finish } = await revisions(t, "parent");
  const second = finding("Second");
  await write([finding("First"), second], "published");
  await write([candidate("Added"), second], "checkpoint");
  const reports = sameFindings(await finish(), 3);
  assert.deepEqual(reports.map((r) => r.title).sort(), [
    "Added",
    "First",
    "Second",
  ]);
});

test("a report-backed sibling retains its identity while the containing candidate is revised", async (t) => {
  const { write, writer, finish } = await revisions(t, "parent");
  const first = candidate("Review");
  const second = { ...first, extensions: { reportId: "r1" } };
  await write([first, second], "published");
  const ids = (await saved(writer)).map((r) => r.identity);
  await write([{ ...first, summary: "Revised" }, second], "checkpoint");
  assert.deepEqual(
    sameFindings(await finish(), 2).map((r) => r.identity),
    ids,
  );
});

test("an enriched first report remains identifiable amongst unreported siblings", async (t) => {
  const { write, finish } = await revisions(t, "worker");
  const first = finding("First");
  await write([first, finding("Second")], "published");
  await write(
    [
      {
        ...first,
        summary: "Revised",
        severity: { level: "high" },
        extensions: { ledgerRowId: "ledger-1" },
      },
    ],
    "checkpoint",
  );
  sameFindings(await finish(), 2);
});

test("a published explicit sibling reserves its identity before matching a renamed, anonymous sibling", async (t) => {
  const { write, finish } = await revisions(t, "parent");
  const first = { ...candidate("First"), identity: { anchor: "saved-a" } };
  const second = { ...candidate("Second"), identity: { anchor: "saved-b" } };
  await write([first, second], "published");
  await write([candidate("Revised"), second], "published");
  const rows = sameFindings(await finish(), 2);
  assert.deepEqual(
    rows.find((r) => r.title === "Revised")?.identity,
    first.identity,
  );
  assert.deepEqual(
    rows.find((r) => r.title === "Second")?.identity,
    second.identity,
  );
});

test("ambiguous revisions preserve both authored siblings as independent active reports", async (t) => {
  const { write, finish } = await revisions(t, "parent");
  const first = { ...candidate("First"), identity: { anchor: "saved-a" } };
  const second = { ...candidate("Second"), identity: { anchor: "saved-b" } };
  await write([first, second], "published");
  await write([candidate("New second"), candidate("New first")], "published");
  const reports = sameFindings(await finish(), 4);
  assert.deepEqual(
    reports.find((r) => r.title === first.title)?.identity,
    first.identity,
  );
  assert.deepEqual(
    reports.find((r) => r.title === second.title)?.identity,
    second.identity,
  );
});

test("worker retries preserve each colliding authored identity after a single-report terminal update and empty replay", async (t) => {
  const w = await fixture(t, "worker");
  const rows = [1, 2].map((line) => ({
    ...candidate("Review"),
    identity: { anchor: "same" },
    locations: [location(line)],
  }));
  await w.writeFindings(rows);
  for (const update of [[rows[1]!], []]) {
    await w.writeFindings(update, { complete: true });
    assert.deepEqual(
      (await saved(w)).map((r) => r.locations[0]!.startLine).sort(),
      [1, 2],
    );
  }
});

test("a content-only terminal retry enriches one report and retains both ambiguous authored instances", async (t) => {
  const f = await fixture(t, "worker");
  const row = candidate("Review");
  const rows = ["first", "second"].map((instance) => ({
    ...row,
    identity: { anchor: "shared", instance },
  }));
  await f.writeFindings(rows);
  const enriched = { ...row, extensions: { reportId: "r1" } };
  for (const update of [row, enriched, enriched]) {
    await f.writeFindings([update], { complete: true });
    const reports = await saved(f);
    assert.deepEqual(reports.map((r) => r.identity?.instance).sort(), [
      "first",
      "second",
    ]);
  }
  assert.ok((await saved(f)).some((r) => r.extensions?.reportId === "r1"));
});

test("worker metadata enrichment keeps a report, while differently cased candidate IDs remain independent", async (t) => {
  const { write, finish } = await revisions(t, "worker");
  const report = finding("Report", {
    ruleId: "fixture.report",
    extensions: { reportId: "report-1" },
  });
  const blank = {
    ...candidate("Blank", "blank"),
    ruleId: "fixture.blank",
    extensions: { ledgerRowId: " \t " },
  };
  await write([report, blank, candidate("First", "CASE")], "published");
  await write(
    [
      { ...report, provenance: { ...report.provenance, candidateId: "new" } },
      { ...blank, extensions: { ledgerRowId: "ledger-1" } },
      candidate("Second", "case"),
    ],
    "checkpoint",
  );
  const rows = sameFindings(await finish(), 4);
  assert.equal(rows.find((r) => r.title === "Report")?.candidateId, "new");
  assert.equal(
    rows.find((r) => r.title === "Blank")?.extensions?.ledgerRowId,
    "ledger-1",
  );
});

test("an explicit worker revision keeps its authored anchor and history even when it joins another candidate", async (t) => {
  const { write, writer, finish } = await revisions(t, "worker");
  const first = finding("First", { identity: { anchor: "authored-review" } });
  const sibling = { ...candidate("Second"), locations: [location(2)] };
  const revised = { ...candidate("Revised"), identity: first.identity };
  await write([first, sibling], "published");
  await write([sibling, revised], "checkpoint");
  const reports = sameFindings(await finish(), 2);
  assert.deepEqual(
    reports.find((r) => r.title === "Revised")?.identity,
    first.identity,
  );
  const result = await saved(writer);
  assert.deepEqual(
    result.find((r) => r.title === "Revised")?.provenance.previousFindings,
    [first],
  );
  assert.deepEqual(
    result.find((r) => r.title === "Second"),
    sibling,
  );
});

test("a newly authored worker revision cannot absorb its unidentified candidate sibling", async (t) => {
  const w = await fixture(t, "worker");
  const first = candidate("First"),
    second = candidate("Second");
  await w.writeFindings([second, first]);
  const revised = {
    ...first,
    identity: { anchor: "authored" },
    summary: "Revised",
  };
  await w.writeFindings([revised]);
  const rows = await saved(w);
  assert.equal(rows.length, 2);
  assert.deepEqual(
    rows.find((r) => r.title === "Second"),
    second,
  );
  const current = rows.find((r) => r.title === "First")!;
  assert.deepEqual(current.identity, revised.identity);
  assert.deepEqual(current.provenance.previousFindings, [first]);
});

test("a refined worker location keeps the original and a distinct report at the old location", async (t) => {
  const { write, finish } = await revisions(t, "worker");
  const first = { ...candidate("First"), severity: { level: "high" } };
  await write([first], "checkpoint");
  await write(
    [{ ...first, locations: [location(2)] }, candidate("Second")],
    "checkpoint",
  );
  assert.deepEqual(
    sameFindings(await finish(), 3)
      .map((r) => r.title)
      .sort(),
    ["First", "First", "Second"],
  );
});

test("a worker revision can acquire a report ID and a range after publication", async (t) => {
  const { write, finish } = await revisions(t, "worker");
  const first = finding("First", { extensions: { candidateId: "shared" } });
  await write([first], "published");
  await write(
    [
      {
        ...first,
        summary: "Revised",
        locations: [{ ...location(1), endLine: 2 }],
        extensions: { ...first.extensions, reportId: "report-1" },
      },
    ],
    "checkpoint",
  );
  assert.equal(sameFindings(await finish(), 1)[0]!.summary, "Revised");
});

test("interrupting a worker before its reconciled checkpoint preserves ambiguous siblings from the raw input", async (t) => {
  const { write, writer, interrupted, finish } = await revisions(t, "worker");
  const first = candidate("First"),
    second = candidate("Second");
  await write([first, second], "published");
  await dateDraftFiles(interrupted.root, 100);
  const update = [candidate("New"), second];
  await writer.writeFindings(update);
  const head = await readJson(writer.root, "checkpoint-head.json");
  await interruptDraftWrite(
    path.join(interrupted.root, "checkpoints", head.checkpoint),
    () => interrupted.writeFindings(update),
  );
  const before = await jsonBytes(interrupted.root);
  assert.deepEqual(
    sameFindings(await finish(), 3)
      .map((r) => r.title)
      .sort(),
    ["First", "New", "Second"],
  );
  for (const [file, bytes] of before)
    assert.deepEqual(await readFile(path.join(interrupted.root, file)), bytes);
});

test("a previously unnamed owner can be enriched while a newly independent owner remains separate", async (t) => {
  const { write, finish } = await revisions(t, "parent");
  const first = {
    ...candidate("Review"),
    identity: { anchor: "authored-first" },
  };
  await write([first], "published");
  await write(
    [
      { ...candidate("Review", "shared", "a"), identity: first.identity },
      {
        ...candidate("Review", "shared", "b"),
        identity: { anchor: "authored-b" },
      },
    ],
    "checkpoint",
  );
  const rows = sameFindings(await finish(), 2);
  assert.deepEqual(
    rows.find((r) => r.workerMetadata === "a")?.identity,
    first.identity,
  );
  assert.deepEqual(rows.find((r) => r.workerMetadata === "b")?.identity, {
    anchor: "authored-b",
  });
});

for (const initial of ["checkpoint", "published"] as const)
  test(`an ownerless report keeps its original ${initial} identity when an owned copy is added`, async (t) => {
    const { write, writer, finish } = await revisions(t, "parent");
    const first = candidate("Review");
    await write([first], initial);
    const [published] = await saved(writer);
    await write(
      [candidate("Review", "shared", "a"), first],
      initial === "published" ? "before result" : "checkpoint",
    );
    const result = await finish();
    assert.deepEqual(result.warnings, []);
    assert.equal(result.recovered.length, 2);
    assert.equal(new Set(result.recovered.map((r) => r.occurrenceId)).size, 2);
    const original = result.recovered.find((r) => r.workerMetadata === null)!;
    assert.deepEqual(original.identity, published!.identity);
    assert.equal(
      result.recovered.find((r) => r.workerMetadata === "a")?.candidateId,
      "shared",
    );
  });

test("renamed candidate siblings keep separate worker identities and histories on replay", async (t) => {
  const { write, finish } = await revisions(t, "parent");
  const first = {
    ...candidate("First", "shared", "a"),
    identity: { anchor: "saved-a" },
  };
  const second = {
    ...candidate("Second", "shared", "b"),
    identity: { anchor: "saved-b" },
  };
  await write([first, second], "published");
  const renamed = [
    candidate("Second", "shared", "a"),
    candidate("Third", "shared", "b"),
  ];
  await write(renamed, "published");
  await write(renamed, "published");
  const { normal, recovered, warnings } = await finish(true);
  assert.deepEqual(warnings, []);
  for (const rows of [normal, recovered]) {
    for (const original of [first, second]) {
      const match = rows.filter(
        (r) => r.identity.anchor === original.identity.anchor,
      );
      assert.deepEqual(
        match.map((r) => r.workerMetadata),
        [original.provenance.workerId],
      );
    }
    for (const row of rows)
      for (const prior of row.evidenceProvenance!.previousFindings)
        assert.equal(prior.provenance.workerId, row.workerMetadata);
  }
});

test("candidate normalization and a rejection are local to each worker before publication", async (t) => {
  const { normal, recovered, recover } = await recoveryPair(t, "deep");
  const a = await worker(recovered, "a"),
    b = await worker(recovered, "b");
  const alias = (id: string) => candidate("Alias", id);
  const rejected = { ...candidate("Review"), ruleId: "fixture.disposition" };
  await a.writeFindings([alias("Case"), rejected]);
  await b.writeFindings([alias("Caſe"), rejected]);
  await b.writeReviewState(
    {
      surfaces: [
        {
          id: "close",
          label: "Reviewed",
          candidateId: "shared",
          disposition: "rejected",
        },
      ],
    },
    true,
  );
  await normal.writeFindings([
    ...(await fromWorker(a, "a")),
    ...(await fromWorker(b, "b")),
  ]);
  const reports = sameFindings(
    await recover({
      workers: [savedWorker(a.root, "a"), savedWorker(b.root, "b")],
    }),
    3,
  );
  assert.equal(reports.find((r) => r.title === "Review")?.workerMetadata, "a");
});

test("worker binding keeps anonymous reports independent despite shared owner metadata", async (t) => {
  const { normal, recovered, recover } = await recoveryPair(t, "deep");
  const workers = [],
    rows = [];
  for (const id of ["a", "b"]) {
    const w = await worker(recovered, id);
    await w.writeFindings([candidate("Review", "shared", "discovery")]);
    assert.equal((await saved(w))[0].provenance.workerId, "discovery");
    rows.push(...(await fromWorker(w, id)));
    workers.push(savedWorker(w.root, id));
  }
  await normal.writeFindings(rows);
  sameFindings(await recover({ workers }), 2);
});

test("a bound worker revises its own owner alias on an authored report", async (t) => {
  const { normal, recovered, recover } = await recoveryPair(t, "deep");
  const w = await worker(recovered),
    published = await worker(normal);
  for (const alias of ["discovery", "revised"]) {
    const row = {
      ...candidate("Review", "shared", alias),
      identity: { anchor: "authored" },
    };
    await published.writeFindings([row]);
    await w.checkpoint(w.findingsDraft([row]));
  }
  const { input } = await draftApi.recoverSavedDraft(
    { ...w.context, scanRoot: recovered.root },
    [],
  );
  assert.equal(input.findings[0].provenance.workerId, "revised");
  assert.deepEqual(input.findings, await saved(published));
  await normal.writeFindings(await fromWorker(published));
  const [row] = sameFindings(
    await recover({ workers: [savedWorker(w.root)] }),
    1,
  );
  assert.equal(row!.workerMetadata, "reviewer");
});

test("enriching an unowned checkpoint with its local worker ID cannot join separate workers", async (t) => {
  const { normal, recovered, recover } = await recoveryPair(t, "deep");
  const workers = [],
    rows = [];
  for (const id of ["a", "b"]) {
    const w = await worker(recovered, id);
    const enriched = candidate("Review", "shared", id);
    await w.checkpoint(w.findingsDraft([candidate("Review")]));
    await w.checkpoint(w.findingsDraft([enriched]));
    rows.push(enriched);
    workers.push(savedWorker(w.root, id));
  }
  await normal.writeFindings(rows);
  const reports = sameFindings(await recover({ workers }), 2);
  assert.deepEqual(reports.map((r) => r.workerMetadata).sort(), ["a", "b"]);
});

test("authored annotations reserve semantic instances before parent-generated siblings are allocated", async (t) => {
  const { write, finish } = await revisions(t, "parent");
  const authored = {
    ...candidate("First"),
    identity: { anchor: "shared", instance: "second", ...annotated },
  };
  const generated = { ...candidate("Second"), locations: [location(2)] };
  const reserved = { ...candidate("Second 2"), locations: [location(3)] };
  await write([generated, reserved, authored], "checkpoint");
  const reports = sameFindings(await finish(), 3);
  assert.deepEqual(
    reports.find((r) => r.title === "First")?.identity,
    authored.identity,
  );
  assert.equal(
    reports.find((r) => r.title === "Second")?.identity.instance,
    "second-3",
  );
  assert.equal(
    reports.find((r) => r.title === "Second 2")?.identity.instance,
    "second-2",
  );
});

test("an authored worker collision skips the instance reserved by a later worker", async (t) => {
  const { normal, recovered, recover } = await recoveryPair(t, "deep");
  const workers = [],
    rows = [];
  const reserved = { anchor: "shared", instance: "saved-2", ...annotated };
  for (const index of [1, 2, 3]) {
    const id = `worker-${index}`;
    const w = await worker(recovered, id);
    const row = {
      ...candidate(id, "shared", id),
      identity: index === 3 ? reserved : { anchor: "shared" },
      locations: [location(index)],
    };
    await w.writeFindings([row]);
    rows.push(row);
    workers.push(savedWorker(w.root, id));
  }
  await normal.writeFindings(rows);
  const reports = sameFindings(await recover({ workers }), 3);
  assert.deepEqual(
    reports.find((r) => r.title === "worker-3")?.identity,
    reserved,
  );
  assert.equal(
    reports.find((r) => r.title === "worker-2")?.identity.instance,
    "saved-3",
  );
});

test("a newer checkpoint wins over filename order for revised annotations and candidate enrichment", async (t) => {
  const { write, writer, interrupted, finish } = await revisions(t, "worker");
  const first = {
    ...candidate("Authored"),
    identity: { anchor: "review", instance: "r1", ...annotated },
  };
  const plain = finding("Plain", {
    ruleId: "fixture.plain",
    severity: { level: "high" },
  });
  await write([first, plain], "checkpoint");
  await dateDraftFiles(interrupted.root, 100);
  const changed = {
    ...first,
    summary: "Revised",
    identity: {
      ...first.identity,
      source: "updated",
      version: 2,
      description: "Amended",
    },
  };
  const enriched = {
    ...plain,
    severity: { level: "low" },
    summary: "Revised",
    extensions: { candidateId: "linked" },
  };
  const next = writer.findingsDraft([changed, enriched]);
  await writer.write(next);
  const previous = await readdir(path.join(interrupted.root, "checkpoints"));
  let bytes = JSON.stringify(next);
  while (previous.some((name) => digestName(bytes) > name)) bytes += " ";
  await importCheckpoint(interrupted, bytes);
  const reports = sameFindings(await finish(), 2);
  assert.deepEqual(
    reports.find((r) => r.title === "Authored")?.identity,
    changed.identity,
  );
  const current = reports.find((r) => r.title === "Plain")!;
  assert.equal(current.severity.level, "low");
  assert.equal(current.extensions?.candidateId, "linked");
});

for (const layout of ["parent", "worker"] as const)
  test(`an invalid ${layout} sibling is discarded before allocating the valid candidate's identity`, async (t) => {
    const { write, interrupted, finish } = await revisions(t, layout);
    const valid = candidate(
      "Valid",
      "shared",
      layout === "worker" ? "reviewer" : undefined,
    );
    await write([valid], "published");
    const { summary: _missing, ...invalid } = {
      ...valid,
      locations: [location(2)],
    };
    const doc = await readJson(interrupted.findingsPath);
    doc.findings = [invalid, valid];
    await writeJson(interrupted.findingsPath, doc);
    if (layout === "parent")
      await rm(path.join(interrupted.root, "checkpoints"), { recursive: true });
    const result = await finish();
    assert.match(String(result.warnings[0]), /Skipped malformed finding/);
    assert.equal(result.recovered.length, 1);
    assert.deepEqual(result.recovered, result.normal);
  });

for (const archived of [false, true])
  for (const source of ["result", "checkpoint"])
    test(`stopping skips an invalid worker duplicate in a ${source}, archived=${archived}`, async (t) => {
      const { normal, recovered, recover } = await recoveryPair(t, "deep");
      const current = await worker(recovered);
      const target = archived
        ? await worker(current, "attempts/attempt-1")
        : current;
      const valid = candidate("Valid");
      const independent = candidate("Sibling", "other");
      const draft = target.findingsDraft([
        valid,
        { ...valid, severity: "high" },
        independent,
      ]);
      if (source === "result") await writeJson(target.findingsPath, draft);
      else await target.checkpoint(draft);
      await normal.writeFindings([valid, independent], { complete: true });
      const result = await recover({
        workers: [{ ...savedWorker(current.root), attempt: archived ? 2 : 1 }],
      });
      assert.deepEqual(result.recovered.map((row) => row.title).sort(), [
        "Sibling",
        "Valid",
      ]);
      assert.match(String(result.warnings), /Skipped malformed finding 2/);
    });

for (const [layout, update] of [
  ["parent", "omitted"],
  ["worker", "partial"],
] as const)
  test(`${layout} retains prior evidence through ${update} provenance updates`, async (t) => {
    const { write, finish } = await revisions(t, layout);
    const raw = {
      ...candidate("Review", "shared", "reviewer"),
      identity: { anchor: "stable" },
    };
    const sources = (ids: string[]) => ({
      ...raw,
      provenance: {
        ...raw.provenance,
        sourceFindingIds: ids,
        sourceFindings: ids.map((id) => ({
          id,
          finding: { ...raw, summary: id },
        })),
        previousFindings: ids.map((id) => ({
          ...raw,
          summary: "history-" + id,
        })),
        originalCandidates: ids.map((id) => ({ id: "shared", summary: id })),
      },
    });
    await write([sources(["origin:0", "origin:1"])], "published");
    await write(
      [update === "omitted" ? raw : sources(["origin:2", "origin:0"])],
      "checkpoint",
    );

    const row = sameFindings(await finish(true), 1)[0]!;
    const evidence = row.evidenceProvenance!;
    const expected =
      update === "omitted"
        ? ["origin:0", "origin:1"]
        : ["origin:0", "origin:1", "origin:2"];
    assert.deepEqual(evidence.sourceFindingIds.toSorted(), expected);
    assert.deepEqual(evidence.sourceFindings.map((r) => r.id).sort(), expected);
    assert.deepEqual(
      evidence.originalCandidates.map((r) => r.summary).sort(),
      expected,
    );
    assert.ok(
      expected.every((id) =>
        evidence.previousFindings.some((r) => r.summary === "history-" + id),
      ),
    );
  });

test("a renamed report with a new anchor still retains its predecessor's nested ancestry", async (t) => {
  const { write, finish } = await revisions(t, "parent");
  const source = finding("Review", {
    identity: { anchor: "source" },
    summary: "Original",
  });
  const ancestor = { ...source, summary: "Ancestor" };
  await write(
    [
      {
        ...source,
        provenance: { ...source.provenance, previousFindings: [ancestor] },
      },
    ],
    "published",
  );
  const revised = {
    ...source,
    summary: "Revised",
    identity: { anchor: "revised" },
    provenance: { ...source.provenance, previousFindings: [source] },
  };
  await write([revised], "published");
  await write([revised], "published");
  function hasAncestor(r: FixtureFinding): boolean {
    const previous = r.provenance.previousFindings as
      FixtureFinding[] | undefined;
    return r.summary === "Ancestor" || (previous ?? []).some(hasAncestor);
  }
  const result = await finish(true);
  assert.deepEqual(result.warnings, []);
  for (const rows of [result.normal, result.recovered]) {
    assert.deepEqual(
      rows.find((row) => row.summary === "Revised")?.identity,
      revised.identity,
    );
    assert.ok(
      rows.some((r) =>
        r.evidenceProvenance!.previousFindings.some(hasAncestor),
      ),
    );
  }
});

for (const layout of ["parent", "worker"] as const)
  test(`a ${layout} revision inherits its stable ID from history after successive interrupted publications`, async (t) => {
    const { write, finish } = await revisions(t, layout);
    const original = { ...candidate("Review"), identity: { anchor: "stable" } };
    const { identity: _omitted, ...live } = original;
    const revised = {
      ...live,
      summary: "Revised",
      provenance: { ...original.provenance, previousFindings: [original] },
    };
    await write([original], "published");
    await write([revised], "before result");
    await write([revised], "before result");
    const row = sameFindings(await finish(), 1)[0]!;
    assert.deepEqual(row.identity, original.identity);
    assert.equal(row.summary, revised.summary);
  });

test("a claimed historical match leaves its independently authored sibling active on replay", async (t) => {
  const w = await fixture(t, "worker");
  const raw = candidate("Review");
  const first = { ...raw, identity: { anchor: "shared", instance: "first" } };
  const second = { ...raw, identity: { anchor: "shared", instance: "second" } };
  const revised = {
    ...first,
    summary: "Revised",
    provenance: { ...first.provenance, previousFindings: [raw] },
  };
  await w.writeFindings([second, first]);
  await w.writeFindings([revised]);
  const before = await saved(w);
  assert.equal(before.length, 2);
  assert.deepEqual(
    before.find((r) => r.identity?.instance === "second"),
    second,
  );
  assert.equal(
    before.find((r) => r.identity?.instance === "first")?.summary,
    "Revised",
  );
  await w.writeFindings([revised]);
  assert.deepEqual(await saved(w), before);
});

test("reordered terminal checkpoints preserve each sibling's original candidate even without the result file", async (t) => {
  const { write, interrupted, finish } = await revisions(t, "worker");
  const row = candidate("Review");
  const rows = ["first", "second"].map((id) => ({
    ...row,
    provenance: { ...row.provenance, originalCandidates: [{ id }] },
  }));
  await write(rows, "published", true);
  await write(rows.toReversed(), "published", true);
  await rm(interrupted.findingsPath);
  sameFindings(await finish(true), 2);
});

test("typed and opaque preservedIdentity annotations survive a raw revision", async (t) => {
  const { write, finish } = await revisions(t, "worker");
  const annotations = [
    "citation",
    { description: "notes" },
    { anchor: "authored", description: "saved" },
  ];
  const initial = annotations.map((preservedIdentity, index) => {
    const raw = candidate(`Review ${index}`, "shared", "reviewer");
    return {
      ...raw,
      ruleId: `fixture.rule-${index}`,
      identity:
        typeof preservedIdentity === "object" && preservedIdentity.anchor
          ? preservedIdentity
          : { anchor: "authored" },
      provenance: { ...raw.provenance, preservedIdentity },
    };
  });
  await write(initial, "published");
  await write(
    initial.map(({ identity: _omitted, ...row }) => ({
      ...row,
      summary: "Revised",
      severity: { level: "high" },
    })),
    "checkpoint",
  );
  const rows = sameFindings(await finish(), annotations.length);
  for (const [i, annotation] of annotations.entries()) {
    const row = rows.find((r) => r.title === `Review ${i}`)!;
    assert.deepEqual(row.preservedIdentity, annotation);
    assert.equal(row.severity.level, "high");
  }
});

test("an absorbed worker source leaves its independent candidate sibling visible", async (t) => {
  const { normal, recovered, recover } = await recoveryPair(t, "deep");
  const w = await worker(recovered);
  const first = candidate("First", "shared", "reviewer");
  const second = {
    ...first,
    title: "Independent",
    summary: "Additional evidence",
    severity: { level: "high" },
  };
  const parent = {
    ...first,
    identity: { anchor: "shared" },
    summary: "Consolidated",
    provenance: {
      ...first.provenance,
      sourceFindingIds: ["reviewer:0"],
      sourceFindings: [{ id: "reviewer:0", finding: first }],
    },
  };
  await w.writeFindings([first], { complete: true });
  for (const f of [normal, recovered])
    await f.writeFindings([parent], { complete: true });
  await dateDraftFiles(recovered.root, 200);
  await dateDraftFiles(w.root, 100);
  await w.checkpoint(w.findingsDraft([first, second]));
  await normal.writeFindings([parent, second], { complete: true });
  sameFindings(await recover({ workers: [savedWorker(w.root)] }), 2);
});

test("a legacy canonical parent restores its identity and absorbs an older worker source", async (t) => {
  const { normal, recovered, recover } = await recoveryPair(t, "standard");
  const source = candidate("Worker", "worker");
  const parent = finding("Consolidated", {
    identity: { anchor: "consolidated" },
    provenance: {
      source: "local_plugin",
      candidateId: "parent",
      sourceFindingIds: ["reviewer:0"],
      sourceFindings: [{ id: "reviewer:0", finding: source }],
    },
  });
  for (const f of [normal, recovered])
    await f.writeFindings([parent], { complete: true });
  const doc = await readJson(recovered.findingsPath);
  delete doc.findings[0].identity;
  await writeJson(recovered.findingsPath, doc);
  const w = await worker(recovered);
  await w.writeFindings([source], { complete: true });
  await dateDraftFiles(recovered.root, 300);
  await dateDraftFiles(path.join(recovered.root, "checkpoints"), 200);
  await dateDraftFiles(w.root, 100);
  assert.deepEqual(
    sameFindings(await recover({ workers: [savedWorker(w.root)] }), 1)[0]!
      .identity,
    parent.identity,
  );
});

const assessment = (level: string, summary: string) => ({
  ...candidate("Review", "shared", "reviewer"),
  identity: { anchor: "shared" },
  severity: { level },
  summary,
});
for (const layout of ["parent", "worker"] as const)
  test(`a ${layout} terminal assessment remains active when progress arrives later`, async (t) => {
    const { write, finish } = await revisions(t, layout);
    await write([assessment("high", "Completed")], "published", true);
    await write([assessment("low", "Incomplete")], "checkpoint");
    const result = await finish(true);
    assert.deepEqual(result.warnings, []);
    for (const rows of [result.normal, result.recovered]) {
      assert.equal(rows.length, 1);
      assert.equal(rows[0]!.severity.level, "high");
      assert.equal(rows[0]!.summary, "Completed");
    }
    assert.ok(
      result.recovered[0]!.evidenceProvenance!.previousFindings.some(
        (r) => r.summary === "Incomplete",
      ),
    );
  });

test("at tied timestamps both the head and the legacy worker result outrank filename order", async (t) => {
  const { normal, recovered, recover } = await recoveryPair(t, "deep");
  const w = await worker(recovered);
  const old = w.findingsDraft([assessment("low", "Old")], { complete: true });
  await w.write(old);
  await w.writeFindings([assessment("high", "Latest")], { complete: true });
  await normal.writeFindings(await saved(w), { complete: true });
  // Vary JSON whitespace to put stale evidence last in directory order.
  const previous = await readdir(path.join(w.root, "checkpoints"));
  let bytes = JSON.stringify(old);
  while (previous.some((name) => name > digestName(bytes))) bytes += " ";
  await importCheckpoint(w, bytes);
  await dateDraftFiles(w.root, 100);
  async function check() {
    const rows = sameFindings(
      await recover({ workers: [savedWorker(w.root)] }),
      1,
    );
    assert.equal(rows[0]!.severity.level, "high");
  }
  await check();
  await rm(path.join(w.root, "checkpoint-head.json"));
  await check();
});

test("resumed workers keep their published collision instances through revisions", async (t) => {
  const { normal, recovered, recover } = await recoveryPair(t, "deep");
  const rows = [1, 2].map((i) => ({
    ...assessment("low", "Old"),
    title: `Review ${i}`,
    locations: [location(i)],
  }));
  const w = await worker(recovered);
  for (const f of [w, normal, recovered])
    await f.writeFindings(rows, { complete: true });
  await dateDraftFiles(recovered.root, 100);
  const latest = rows.map((r) => ({ ...r, summary: "Updated" }));
  await w.writeFindings(latest, { complete: true });
  await normal.writeFindings(latest, { complete: true });
  const reports = sameFindings(
    await recover({ workers: [savedWorker(w.root)] }),
    2,
  );
  assert.equal(
    reports.find((r) => r.title === "Review 2")?.identity.instance,
    "saved-2",
  );
});

test("attempt order excludes a future-dated archive before comparing the current worker and parent times", async (t) => {
  const { normal, recovered, recover } = await recoveryPair(t, "deep");
  const current = await worker(recovered);
  const archived = await worker(current, "attempts/attempt-1");
  await archived.writeFindings([assessment("high", "Archived")], {
    complete: true,
  });
  const workerRows = [assessment("low", "Current")];
  await current.writeFindings(workerRows, { complete: true });
  await normal.writeFindings(workerRows, { complete: true });
  await dateDraftFiles(current.root, 100);
  await dateDraftFiles(archived.root, 300);
  const check = async (summary: string) => {
    const result = await recover({
      workers: [{ ...savedWorker(current.root), attempt: 2 }],
    });
    assert.equal(sameFindings(result, 1)[0]!.summary, summary);
  };
  await check("Current");
  for (const f of [normal, recovered])
    await f.writeFindings([assessment("medium", "Parent")], { complete: true });
  await dateDraftFiles(recovered.root, 200);
  await dateDraftFiles(current.root, 100);
  await dateDraftFiles(archived.root, 300);
  await check("Parent");
});

const rejection = {
  id: "review",
  candidateId: "shared",
  label: "Rejected candidate",
  disposition: "rejected",
  receiptRefs: [],
};

// Unlike a loose checkpoint, a selected checkpoint advances the worker head.
function selectedCheckpoint(w: DraftFixture) {
  return (input: ReturnType<typeof w.findingsDraft>) =>
    draftApi.saveScanDraftCheckpoint(w.context, input);
}

for (const moved of [false, true])
  test(`a partial worker revision respects the selected paths, moved=${moved}`, async (t) => {
    const { normal, recovered, recover } = await recoveryPair(t, "deep");
    // Older workers received "." when the host selected multiple files.
    (
      normal.context.targetContract!.scope as Record<string, unknown>
    ).requiredIncludePaths = ["src/example.py", "src/sibling.py"];
    const w = await worker(recovered);
    const first = assessment("high", "First");
    const revision = {
      ...first,
      summary: "Revised",
      locations: [
        { path: moved ? "outside.py" : "src/example.py", startLine: 2 },
      ],
    };
    const extra = candidate("Independent", "other");
    const save = selectedCheckpoint(w);
    await save(w.findingsDraft([first]));
    await dateDraftFiles(w.root, 100);
    await save(w.findingsDraft([revision, extra]));
    const expected = moved ? first : revision;
    await normal.writeFindings([expected, extra], { complete: true });
    const result = await recover({ workers: [savedWorker(w.root)] });
    assert.deepEqual(result.recovered.map((row) => row.title).sort(), [
      "Independent",
      "Review",
    ]);
    const selected = result.recovered.find(
      (row) => row.candidateId === "shared",
    );
    assert.equal(selected?.summary, expected.summary);
    assert.deepEqual(selected?.locations, expected.locations);
    if (moved) assert.match(String(result.warnings), /out-of-scope/);
    else assert.deepEqual(result.warnings, []);
  });

for (const receipt of ["missing", "local", "shared", "deleted", "generic"])
  test(`a selected rejection needs its referenced receipt, receipt=${receipt}`, async (t) => {
    const { normal, recovered, recover } = await recoveryPair(t, "deep");
    const w = await worker(
      recovered,
      "artifacts/deep_discovery/reviewer/output",
    );
    w.context.scanRoot = recovered.root;
    const extra = candidate("Independent", "other");
    const succeeded = receipt === "deleted";
    const save = succeeded ? w.write : selectedCheckpoint(w);
    await save(w.findingsDraft([candidate("Reported")]));
    await dateDraftFiles(w.root, 100);
    const ref = "artifacts/review.txt";
    const dir = receipt === "shared" ? recovered.root : w.root;
    if (receipt !== "missing") {
      await mkdir(path.join(dir, "artifacts"), { recursive: true });
      await writeFile(path.join(dir, ref), "Verified rejection.");
    }
    // A surface ID alone cannot reject the candidate with that ID.
    const surface =
      receipt === "generic"
        ? reviewSurface("shared", "General review", "rejected", [ref])
        : { ...rejection, receiptRefs: [ref] };
    await save({
      ...w.draft({ surfaces: [surface] }, true),
      findings: [extra],
    });
    if (succeeded) await rm(path.join(dir, ref));
    await normal.writeFindings([extra], { complete: true });
    const status = succeeded ? "succeeded" : "canceled";
    const result = await recover({
      workers: [savedWorker(w.root, "reviewer", status)],
    });
    const unavailable = receipt === "missing" || receipt === "deleted";
    assert.deepEqual(
      result.recovered.map((row) => row.title).sort(),
      unavailable || receipt === "generic"
        ? ["Independent", "Reported"]
        : ["Independent"],
    );
    if (receipt === "generic") {
      const rows = result.recoveredCoverage.surfaces as {
        disposition: string;
      }[];
      assert.ok(rows.some((row) => row.disposition === "rejected"));
    }
    if (unavailable)
      assert.match(String(result.warnings), /missing scan artifact/);
    else assert.deepEqual(result.warnings, []);
  });

for (const reject of [true, false]) {
  test(`an unselected checkpoint adds evidence without withdrawing a selected report, rejection=${reject}`, async (t) => {
    const { normal, recovered, recover } = await recoveryPair(t, "deep");
    const w = await worker(recovered);
    const report = candidate("Accepted");
    const extra = candidate("Independent", "other");
    await w.writeFindings([report], { complete: true });
    await dateDraftFiles(w.root, 100);
    const surfaces = reject ? [rejection] : [];
    await w.checkpoint({ ...w.draft({ surfaces }, true), findings: [extra] });
    await normal.writeFindings([report, extra], { complete: true });
    const results = await recover({
      workers: [savedWorker(w.root, "reviewer", "succeeded")],
    });
    assert.deepEqual(results.recovered.map((row) => row.title).sort(), [
      "Accepted",
      "Independent",
    ]);
  });
}

async function archiveFixture(t: TestContext, live = false) {
  const { normal, recovered, recover } = await recoveryPair(t, "deep");
  const current = await worker(
    recovered,
    live ? "artifacts/deep_discovery/workers/reviewer/output" : "reviewer",
  );
  const w = live ? current : await worker(current, "attempts/attempt-1");
  const task = { id: "task", reason: "Inspect tests" };
  const report = candidate("Accepted");
  const extra = candidate("Independent", "other");
  const selected = (receiptRefs: string[] = []) => ({
    ...w.draft({
      deferred: [task],
      surfaces: [
        { ...rejection, id: "settled", candidateId: "settled", receiptRefs },
      ],
    }),
    findings: [report],
  });
  const loose = (complete: boolean) => ({
    ...w.draft(
      {
        surfaces: [rejection],
        ...(complete && {
          resolvedDeferred: [{ id: task.id, reason: "Done" }],
        }),
      },
      complete,
    ),
    findings: [extra, candidate("Resolved", "settled")],
  });
  async function check(missing = false) {
    await normal.writeFindings([report, extra], { complete: true });
    const result = await recover({
      workers: [{ ...savedWorker(current.root), attempt: 2 }],
    });
    assert.deepEqual(result.recovered.map((row) => row.title).sort(), [
      "Accepted",
      "Independent",
      ...(missing ? ["Resolved"] : []),
    ]);
    assert.ok(
      (result.recoveredCoverage.deferred as { reason: string }[]).some(
        (row) => row.reason === task.reason,
      ),
    );
  }
  return { w, selected, loose, check, scanRoot: recovered.root };
}

async function checkArchivedDecisions(
  t: TestContext,
  variant: "partial" | "sparse" | "terminal",
) {
  const { w, selected, loose, check } = await archiveFixture(t);
  const save = selectedCheckpoint(w);
  await save(selected());
  await dateDraftFiles(w.root, 100);
  if (variant === "sparse") {
    await save(w.draft());
    await dateDraftFiles(w.root, 200, true);
  }
  await w.checkpoint(loose(variant === "terminal"));
  await check();
}
test("a loose archived checkpoint cannot reverse the selected worker decisions", (t) =>
  checkArchivedDecisions(t, "partial"));
test("a sparse partial head preserves earlier decisions in the same archive", (t) =>
  checkArchivedDecisions(t, "sparse"));
test("an unselected terminal checkpoint cannot close an archived review task", (t) =>
  checkArchivedDecisions(t, "terminal"));

async function checkPartialRetry(
  t: TestContext,
  receipt?: "present" | "missing",
) {
  const { w, selected, loose, check, scanRoot } = await archiveFixture(t, true);
  const ref = "artifacts/receipt.txt";
  if (receipt) {
    w.context.scanRoot = scanRoot;
    await mkdir(path.join(w.root, "artifacts"), { recursive: true });
    await writeFile(path.join(w.root, ref), "Checked the earlier caller.");
  }
  await w.write(selected(receipt ? [ref] : []));
  await dateDraftFiles(w.root, 100);
  await interruptDraftWrite(w.headPath, () => w.write(loose(true)));
  const archive = path.join(path.dirname(w.root), "attempts", "attempt-1");
  await mkdir(path.dirname(archive), { recursive: true });
  await rename(w.root, archive);
  await mkdir(w.root);
  if (receipt === "missing") {
    await rm(path.join(archive, ref));
    await mkdir(path.join(w.root, "artifacts"));
    await writeFile(path.join(w.root, ref), "A different review.");
  }
  await w.writeFindings([]);
  await check(receipt === "missing");
}
test("a partial retry retains selected findings and tasks after an interrupted archive", (t) =>
  checkPartialRetry(t));
test("a retry honors a rejection backed by the archived receipt", (t) =>
  checkPartialRetry(t, "present"));
test("a retry cannot replace a missing archived receipt with a new local file", (t) =>
  checkPartialRetry(t, "missing"));

for (const interrupted of [false, true])
  test(`a loose checkpoint cannot reopen a selected worker rejection, interrupted=${interrupted}`, async (t) => {
    const { normal, recovered, recover } = await recoveryPair(t, "deep");
    const w = await worker(recovered);
    await w.writeFindings([candidate("Rejected")]);
    const reject = () => w.finishReview({ surfaces: [rejection] });
    if (interrupted) await interruptDraftWrite(w.findingsPath, reject);
    else await reject();
    await dateDraftFiles(w.root, 100);
    const extra = candidate("Independent", rejection.id);
    await w.checkpoint(
      w.findingsDraft([candidate("Rejected"), extra], { complete: true }),
    );
    await normal.writeFindings([extra], { complete: true });
    const result = await recover({ workers: [savedWorker(w.root)] });
    assert.deepEqual(
      result.recovered.map((row) => [row.title, row.candidateId]),
      [["Independent", rejection.id]],
    );
  });

test("a selected report sharing a surface ID does not undo a loose rejection of another candidate", async (t) => {
  const { normal, recovered, recover } = await recoveryPair(t, "deep");
  const w = await worker(recovered);
  const report = candidate("Accepted", rejection.id);
  await w.writeFindings([report], { complete: true });
  await dateDraftFiles(w.root, 100);
  await w.checkpoint(w.findingsDraft([candidate("Rejected")]));
  await dateDraftFiles(w.root, 200, true);
  await w.checkpoint(w.draft({ surfaces: [rejection] }, true));
  await normal.writeFindings([report], { complete: true });
  const result = await recover({ workers: [savedWorker(w.root)] });
  assert.deepEqual(
    result.recovered.map((row) => [row.title, row.candidateId]),
    [["Accepted", rejection.id]],
  );
});

test("a worker rejection only consumes evidence for its explicit candidate", async (t) => {
  const w = await fixture(t, "worker");
  await w.writeFindings([
    candidate("Independent", rejection.id),
    candidate("Rejected"),
  ]);
  await w.finishReview({ surfaces: [rejection] });
  assert.deepEqual(
    (await saved(w)).map((row) => row.title),
    ["Independent"],
  );
  assert.equal((await w.read()).surfaces[0].finding.title, "Rejected");
});

test("a rejection cannot borrow deferred evidence from a candidate named after its surface", async (t) => {
  const w = await fixture(t, "worker");
  const pending = {
    id: "pending",
    candidateId: rejection.id,
    reason: "Review remains.",
    candidate: { title: "Independent" },
  };
  await w.writeReviewState({ deferred: [pending] });
  await w.finishReview({ surfaces: [rejection] });
  const review = await w.read();
  assert.deepEqual(review.deferred, [pending]);
  assert.equal(review.surfaces[0].candidate, undefined);
});

test("derived IDs tell titles in every script apart and ignore list order", () => {
  const rows = [
    "Résumé review",
    "Kullanıcı girişi",
    "安全检查",
    "订单导出存在 SQL 注入",
    "用户搜索存在 SQL 注入",
    "البحث لا يتحقق من المالك",
    "Экспорт не проверяет владельца",
    "πόδια",
    "ποδιά",
  ].map((title) => ({ ruleId: "example", title }));
  const anchors = (input: typeof rows) =>
    Object.fromEntries(
      draftApi
        .buildFindings(input)
        .map((row: RecoveredFinding) => [row.title, row.identity.anchor]),
    );
  const original = anchors(rows);
  assert.equal(new Set(Object.values(original)).size, rows.length);
  assert.deepEqual(anchors(rows.toReversed()), original);
  const decomposed = "ποδιά".normalize("NFD");
  assert.equal(
    anchors([{ ruleId: "example", title: decomposed }])[decomposed],
    original["ποδιά"],
  );
  // Saved scans already use these slugs for Latin-script titles.
  assert.equal(original["Résumé review"], "resume-review");
  assert.equal(original["Kullanıcı girişi"], "kullan-c-girisi");
});

test("numbered candidates distinguish titles and locations independent of order", () => {
  const row = (candidateId: string, title = "Export") => ({
    ruleId: "example",
    title,
    provenance: { candidateId },
  });
  const anchor = (...rows: object[]) =>
    draftApi.buildFindings(rows)[0].identity.anchor;
  const ids = ["7", "#2", " Finding #3 ", "xss-1", "候选-1", "w1-CAND-1"];
  for (const id of ids)
    assert.notEqual(anchor(row(id)), anchor(row(id, "Search")));
  const hashed = ["candidate-df40069928449289", "candidate-4006992844928912"];
  for (const id of ["cve-2026-1234", "export-owner", ...hashed])
    assert.equal(anchor(row(id)), id);

  const first = row("CAND-001");
  const second = row("CAND-002");
  assert.notEqual(anchor(first), anchor(second));
  assert.equal(anchor(second), anchor(second, first));
  const at = (...locations: object[]) => anchor({ ...first, locations });
  const a = { path: "a.ts", startLine: 1 };
  const b = { path: "b.ts", startLine: 1 };
  assert.notEqual(at(a), at(b));
  assert.notEqual(at(a), at({ ...a, startLine: 2 }));
  assert.equal(at(a, b), at(b, { ...a, endLine: 1 }));
  assert.equal(anchor({ ...first, identity: { anchor: "kept" } }), "kept");
});

test("duplicate instances share suffixes with unnamed findings and skip authored IDs", () => {
  const rows = [
    undefined,
    "saved",
    undefined,
    "saved-2",
    "saved",
    undefined,
  ].map((instance) => ({
    ruleId: "example",
    title: "Example",
    identity: { anchor: "anchor", ...(instance && { instance }) },
    provenance: { workerId: "reviewer" },
  }));
  const snapshot = structuredClone(rows);
  const result = draftApi.buildFindings(rows, "deep");
  assert.deepEqual(rows, snapshot);
  assert.deepEqual(
    result.map((row: (typeof rows)[number]) => row.identity.instance),
    [undefined, "saved", "saved-3", "saved-2", "saved-4", "saved-5"],
  );
  for (const index of [2, 4, 5])
    assert.deepEqual(
      result[index].provenance.preservedIdentity,
      rows[index].identity,
    );
  assert.deepEqual(draftApi.buildFindings(rows, "standard"), snapshot);
});
