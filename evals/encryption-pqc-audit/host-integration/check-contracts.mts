import assert, { AssertionError } from "node:assert/strict";
import { mkdirSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { parseArgs } from "node:util";
import { Ajv2020 } from "../../../sdk/typescript/node_modules/ajv/dist/2020.js";
import { regexes } from "../../../sdk/typescript/node_modules/zod/index.js";
import { manifest, fileHash, read } from "../inputs.mts";

const {
  values: { proposal, "host-plugin": host, output },
} = parseArgs({
  options: {
    proposal: { type: "string" },
    "host-plugin": { type: "string" },
    output: { type: "string" },
  },
});
assert(proposal && host && output, "Expected --proposal DIR --host-plugin DIR --output FILE");
const root = join(proposal, "evals/encryption-pqc-audit/host-integration");
const reportPath = join(
  proposal,
  "plugins/codex-security/skills/encryption-pqc-audit/assets/report.schema.json",
);
const report = read(reportPath);
const ajv = new Ajv2020({ strict: false });
ajv.addFormat("date-time", regexes.datetime({ offset: true }));
ajv.addFormat("uuid", regexes.guid);
const schema_sha256: Record<string, string> = {
  "report.schema.json": fileHash(reportPath),
};
let schema_registry_resources = 0;
for (const [name, hash] of Object.entries(manifest(join(host, "schemas")))) {
  if (!name.endsWith(".json")) continue;
  const path = "schemas/" + name;
  schema_sha256[path] = hash;
  const schema = read(join(host, path));
  if (schema.$id) {
    ajv.addSchema(schema, path);
    schema_registry_resources++;
  }
}
const receipt = {
  tests: 0,
  failures: 0,
  errors: 0,
  skipped: 0,
  host_version: read(join(host, ".codex-plugin/plugin.json")).version,
  schema_sha256,
  schema_registry_resources,
  network_used: false,
  host_tools_invoked: false,
  upstream_ci_run: false,
  synthetic_only: true,
};
function check(run: () => void) {
  receipt.tests++;
  try {
    run();
  } catch (error) {
    console.error(error);
    if (error instanceof AssertionError) receipt.failures++;
    else receipt.errors++;
    process.exitCode = 1;
  }
}
const example = (name: string) => read(join(root, "contract-examples", name + ".json"));
const validator = (name: string, fragment = "") =>
  ajv.getSchema("schemas/" + name + ".schema.json" + fragment)!;
const discovery = () =>
  validator("tools/discovery-candidates", "#/$defs/workbenchRecordDiscoveryCandidatesInput");
const draft = () => validator("tools/scan-draft");

check(() => {
  const valid = ajv.compile(report.properties.guidance);
  const row: Record<string, unknown> = {
    catalog_id: "FIPS 203",
    url: "https://csrc.nist.gov/pubs/fips/203/final",
    revision: "2024",
    publication_status: "final",
    authority_type: "standard",
    published_at: "2024-08-13",
    retrieved_at: null,
    scope: "ML-KEM",
    applicability: "Key establishment",
    currency_status: "Offline. Check errata.",
  };
  assert(valid([row]));
  for (const field of ["retrieved_at", "catalog_id"]) assert(!valid([{ ...row, [field]: 123 }]));
  for (const field of ["catalog_id", "url", "retrieved_at", "applicability", "currency_status"]) {
    const copy = { ...row };
    delete copy[field];
    assert(!valid([copy]));
  }
});
check(() => {
  const reviewed = read(join(root, "fixtures.sha256.json"));
  assert(reviewed.synthetic_only);
  assert.deepEqual(manifest(join(root, "fixtures")), reviewed.files);
  for (const { fixture } of read(join(root, "cases.json")).guided)
    assert(statSync(join(root, "fixtures", fixture)).isDirectory());
});
check(() => assert(discovery()(example("discovery"))));
check(() => {
  for (const field of ["findingId", "severity", "fingerprints"]) {
    const bad = example("discovery");
    bad.candidates[0][field] = "invented";
    assert(!discovery()(bad));
  }
});
check(() => {
  const valid = validator("tools/candidate-validations");
  const row = example("validation");
  assert(valid(row));
  for (const state of ["reportable", "suppressed", "not_applicable", "deferred", "confirmed"]) {
    row.validations[0].validation.disposition = state;
    assert.equal(valid(row), state !== "confirmed");
  }
});
check(() => assert(draft()(example("scan-draft"))));
check(() => {
  for (const field of ["findingId", "occurrenceId", "fingerprints"]) {
    const bad = example("scan-draft");
    bad.findings[0][field] = "invented";
    assert(!draft()(bad));
  }
  for (const field of ["inventoryStrategy", "receiptRefs", "scanId"]) {
    const bad = example("scan-draft");
    bad.reviewState[field] = "invented";
    assert(!draft()(bad));
  }
});
check(() => {
  for (const severity of ["Very High", "Critical", null]) {
    const bad = example("scan-draft");
    bad.findings[0].severity.level = severity;
    assert(!draft()(bad));
  }
  for (const path of ["/tmp/source.py", "../source.py", "C:\\source.py"]) {
    const bad = example("scan-draft");
    bad.findings[0].locations[0].path = path;
    assert(!draft()(bad));
  }
});
check(() => assert(!validator("findings")(example("scan-draft"))));
check(() => {
  const valid = ajv.compile({
    $defs: report.$defs,
    $ref: "#/$defs/native_finding",
  });
  const document = read(join(host, "examples/completed-scan/findings.json"));
  assert(validator("findings")(document));
  const { findingId, occurrenceId } = document.findings[0];
  const binding: Record<string, string> = {
    scanId: document.scanId,
    findingId,
    occurrenceId,
  };
  assert(valid(binding));
  for (const field of Object.keys(binding)) {
    const bad = { ...binding };
    delete bad[field];
    assert(!valid(bad));
  }
  assert(!valid({ ...binding, findingId: "draft" }));
  assert(!valid({ ...binding, severity: "high" }));
});
mkdirSync(dirname(output), { recursive: true });
writeFileSync(output, JSON.stringify(receipt, null, 2) + "\n", { flag: "wx" });
