import { afterEach, expect, test } from "bun:test";
import { cp, mkdir, readFile, unlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import {
  readThreatModelPath,
  writeThreatModel,
} from "../src/artifact-export.js";
import {
  loadContract,
  readScanFile,
  requireScanFile,
} from "../src/contract.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { writeJson } from "./support/json.js";
import { useTestDirectory } from "./support/temporary-directories.js";
import {
  trackingFixture,
  validateTrackingSource,
} from "./support/tracking-fixture.js";

const temporaryDirectory = useTestDirectory(
  afterEach,
  "sealed-contract-validation-",
);
const fixture = async (count = 1) =>
  trackingFixture(await temporaryDirectory(), count);
type Scan = Awaited<ReturnType<typeof fixture>>;

const saveManifest = (scan: Scan) =>
  writeJson(join(scan.scanDir, "scan-manifest.json"), scan.manifest);

async function profiles(
  scan: Scan,
  tracking: string,
  sdk = tracking,
  pluginRoot = PLUGIN_ROOT,
) {
  const { startedAt, completedAt, target } = scan.manifest.scan;
  const input = JSON.stringify([startedAt, completedAt, target.remote]);
  const tracked = validateTrackingSource(scan.scanDir, { pluginRoot });
  if (tracking === "accept") {
    const ids = (await tracked).map(({ findingId }) => findingId);
    expect(ids).toEqual(
      scan.findings.findings.map(({ findingId }) => findingId),
    );
  } else await expect(tracked, input).rejects.toThrow(tracking);

  const loaded = loadContract(scan.scanDir, { pluginRoot });
  if (sdk !== "accept") {
    await expect(loaded, input).rejects.toThrow(sdk);
    return;
  }
  const contract = await loaded;
  expect(contract.manifest).toEqual(scan.manifest);
  expect(contract.findings).toEqual(scan.findings);
  return contract.review;
}

async function artifact(scan: Scan, path: string) {
  const filename = join(scan.scanDir, path);
  await mkdir(dirname(filename), { recursive: true });
  await writeFile(filename, "receipt");
  scan.manifest.scan.artifacts.push({
    path,
    sha256: "",
    mediaType: "text/plain",
  });
  return filename;
}

async function customSchema(name: string) {
  const pluginRoot = await temporaryDirectory();
  await cp(join(PLUGIN_ROOT, "schemas"), join(pluginRoot, "schemas"), {
    recursive: true,
  });
  const path = join(pluginRoot, "schemas", name + ".schema.json");
  const schema = JSON.parse(await readFile(path, "utf8"));
  return { pluginRoot, schema, save: () => writeJson(path, schema) };
}

test("tracking requires a display name even with an optional SDK field", async () => {
  const scan = await fixture();
  Reflect.deleteProperty(scan.manifest.scan.target, "displayName");
  await scan.save();
  const custom = await customSchema("scan-manifest");
  const target = custom.schema.properties.scan.properties.target;
  target.required = target.required.filter(
    (key: string) => key !== "displayName",
  );
  await custom.save();
  await profiles(scan, "scan.target.displayName", "accept", custom.pluginRoot);
});

test.each(["deferred", "receiptRefs"])(
  "omitted %s follows the selected coverage schema",
  async (field) => {
    const custom = await customSchema("coverage");
    const schema =
      field === "deferred"
        ? custom.schema
        : custom.schema.properties.surfaces.items;
    schema.required = schema.required.filter((key: string) => key !== field);
    await custom.save();

    const scan = await fixture();
    const target =
      field === "deferred" ? scan.coverage : scan.coverage.surfaces[0]!;
    Reflect.set(target, field, null);
    await scan.save();
    await profiles(scan, field, field, custom.pluginRoot);
    Reflect.deleteProperty(target, field);
    await scan.save();
    await profiles(scan, field);
    const review = await profiles(
      scan,
      "accept",
      field === "deferred" ? "accept" : "",
      custom.pluginRoot,
    );
    if (field === "deferred")
      expect(review).not.toHaveProperty("deferredCount");
  },
);

const safePath = "safe scan-relative POSIX path";
const pattern = "must match pattern";
const receipt = "artifacts/receipt.json";
test("tracking resolves receipt aliases and seals the original coverage and receipt bytes", async () => {
  const scan = await fixture();
  const file = await artifact(scan, receipt);
  const surface = scan.coverage.surfaces[0]!;
  surface.receiptRefs = ["artifacts//./receipt.json/"];
  await scan.save();
  await profiles(scan, "accept");
  surface.receiptRefs = [".//./artifacts/receipt.json"];
  await scan.save();
  const path = join(scan.scanDir, "coverage.json");
  const bytes = await readFile(path);
  await profiles(scan, "accept", "coverage.json");
  expect(await readFile(path)).toEqual(bytes);

  surface.receiptRefs = [receipt];
  await writeJson(path, scan.coverage);
  const track = () => validateTrackingSource(scan.scanDir);
  await expect(track()).rejects.toThrow("sealed artifact changed");
  await writeFile(path, bytes);
  await writeFile(file, "changed");
  await expect(track()).rejects.toThrow("sealed artifact changed");
  await unlink(file);
  await expect(track()).rejects.toThrow("expected a file");
});

test("normalization cannot turn traversal into a sealed receipt or authorize an unsealed file", async () => {
  const scan = await fixture();
  await artifact(scan, receipt);
  scan.coverage.surfaces[0]!.receiptRefs = ["artifacts/sub/../receipt.json"];
  await scan.save();
  await profiles(scan, safePath, pattern);
  scan.coverage.surfaces[0]!.receiptRefs = [receipt];
  scan.manifest.scan.artifacts.pop();
  await scan.save();
  const unsealed = "missing from sealed artifacts";
  await profiles(scan, unsealed);
});

test.each([
  ["\ufeff", safePath],
  ["\u0085", safePath],
  ["artifacts/CON\u2028", pattern],
  ["artifacts/x\u2029y", pattern],
])("both readers reject invalid artifact path %j", async (path, reason) => {
  const scan = await fixture();
  await artifact(scan, path);
  if (path.startsWith("artifacts/"))
    scan.coverage.surfaces[0]!.receiptRefs = [path];
  await scan.save();
  await profiles(scan, reason);
  if (path === "\ufeff") {
    await expect(readScanFile(scan.scanDir, path, "file")).rejects.toThrow(
      safePath,
    );
    await expect(requireScanFile(scan.scanDir, path, "file")).rejects.toThrow(
      safePath,
    );
  }
});

test.each(["CON\u0131N$", "CON\u0130N$.txt", "CON.\u2028txt"])(
  "both readers refuse reserved name %j before opening it",
  async (component) => {
    const scan = await fixture();
    scan.manifest.scan.artifacts.push({
      path: "artifacts/" + component,
      sha256: "0".repeat(64),
      mediaType: "text/plain",
    });
    await saveManifest(scan);
    await profiles(scan, component.includes("\u2028") ? pattern : safePath);
  },
);

const evidence = {
  id: "proof",
  label: "Proof",
  path: "src/example.ts",
  startLine: 41,
  endLine: 41,
  code: "example()",
  explanation: "Example.",
};

test("both readers check evidence ranges while tracking requires distinct snippets and canonical fingerprints", async () => {
  const scan = await fixture();
  const finding = scan.findings.findings[0]!;
  finding.codeEvidence = [evidence, evidence];
  await scan.save();
  await profiles(scan, "duplicate code-evidence id", "accept");
  finding.codeEvidence = [{ ...evidence, endLine: evidence.startLine - 1 }];
  await scan.save();
  await profiles(
    scan,
    "codeEvidence[0].endLine: expected an integer >= startLine.",
  );
  finding.codeEvidence = [{ ...evidence, code: " \u001c" }];
  await scan.save();
  await profiles(scan, ".code: expected a non-empty string", "accept");
  finding.codeEvidence = [evidence];
  finding.fingerprints["extra"] = "unexpected";
  await scan.save();
  await profiles(scan, "does not match derived fingerprint", "accept");
});

test("both readers require distinct surfaces and resolved work with no active ID or candidate", async () => {
  const scan = await fixture();
  const { coverage } = scan;
  coverage.surfaces.push(coverage.surfaces[0]!);
  await scan.save();
  await profiles(scan, "duplicate surface id");
  coverage.surfaces.pop();
  const resolved = { id: "task", reason: "Done" };
  coverage.resolvedDeferred = [resolved, resolved];
  await scan.save();
  await profiles(scan, "duplicate resolved deferred id");
  coverage.deferred = [
    { id: "task", candidateId: "candidate", reason: "Pending" },
  ];
  for (const id of ["task", "candidate"]) {
    coverage.resolvedDeferred = [{ ...resolved, id }];
    await scan.save();
    await profiles(scan, "deferred work is still active");
  }
  coverage.resolvedDeferred = [{ id: "finished", reason: " " }];
  await scan.save();
  await profiles(scan, ".reason: expected a non-empty string");
});

test("both readers require meaningful producer, revision and coverage labels", async () => {
  const scan = await fixture();
  const { producer, target } = scan.manifest.scan;
  target.kind = "git_revision";
  for (const [object, key] of [
    [producer, "name"],
    [target, "revision"],
    [scan.coverage.surfaces[0]!, "label"],
  ] as const) {
    const value = Reflect.get(object, key);
    Reflect.set(object, key, " ");
    await scan.save();
    const reason = "." + key + ": expected a non-empty string";
    await profiles(scan, reason);
    Reflect.set(object, key, value);
  }
});

test("both readers apply the published whitespace pattern to threat models", async () => {
  const scan = await fixture();
  scan.manifest.scan.threatModel = { format: "markdown", content: "\u0085" };
  await scan.save();
  await profiles(scan, "accept");
  scan.manifest.scan.threatModel.content = "\ufeff";
  await scan.save();
  await profiles(scan, "scan-manifest.json");
});

test.each([
  ["\u0085", "41"],
  ["# Model", "41.0"],
] as const)(
  "saved Markdown %j matches its canonical projection with line %s",
  async (content, line) => {
    const scan = await fixture();
    scan.manifest.scan.threatModel = { format: "markdown", content };
    const finding = scan.findings.findings[0]!;
    finding.locations = [{ path: evidence.path, startLine: 123456 }];
    await scan.save(JSON.stringify(scan.findings).replace("123456", line));
    const { manifest } = await loadContract(scan.scanDir, {
      pluginRoot: PLUGIN_ROOT,
    });
    await writeThreatModel(scan.scanDir);
    expect(await readThreatModelPath(scan.scanDir, { manifest })).toBe(
      join(scan.scanDir, "threatmodel.md"),
    );
  },
);

test.each([
  ["evidence ID", "/findings/0/codeEvidence/0/id"],
  ["writeup path", "/findings/0/writeup/reportPath"],
  ["snapshot digest", "/scan/target/snapshotDigest"],
] as const)(
  "both readers reject a final newline in %s",
  async (field, path) => {
    const scan = await fixture();
    const finding = scan.findings.findings[0]!;
    if (field === "evidence ID")
      finding.codeEvidence = [{ ...evidence, id: "proof\n" }];
    else if (field === "writeup path")
      finding.writeup = { reportPath: "findings/proof/proof.md\n" };
    else scan.manifest.scan.target.snapshotDigest += "\n";
    await scan.save();
    await profiles(scan, path);
  },
);

test.each(["ruleId", "anchor", "instance"] as const)(
  "both readers reject a final newline in %s",
  async (field) => {
    const scan = await fixture();
    const finding = scan.findings.findings[0]!;
    if (field === "ruleId") finding.ruleId = "proof\n";
    else finding.identity[field] = "proof\n";
    await scan.save();
    await profiles(scan, pattern);
  },
);

const unicode = "expected well-formed Unicode JSON strings";
test("tracking checks Unicode after discarding invalid legacy evidence and unknown references", async () => {
  const scan = await fixture(2);
  const finding = scan.findings.findings[0]!;
  Object.assign(scan.findings.findings[1]!, { code_evidence: "\ud800" });
  finding.code_evidence = [
    { id: "legacy", code: "example()" },
    { id: "legacy", code: "duplicate()", discarded: "\ud800" },
  ];
  finding.rootCause = { summary: "Cause", evidenceRefs: ["\ud800"] };
  await scan.save();
  const file = join(scan.scanDir, "findings.json");
  const raw = await readFile(file);
  await profiles(scan, "accept", unicode);
  expect(await readFile(file)).toEqual(raw);
  finding.codeEvidence = [{ ...evidence, code: "\ud800" }];
  await scan.save();
  await profiles(scan, unicode);
});

const remoteError = "expected a sanitized canonical absolute URL";
test("both readers validate the supplied remote authority", async () => {
  const scan = await fixture();
  for (const [remote, expected] of [
    [" https://example.test/repo", remoteError],
    ["\u00a0https://example.test/repo", remoteError],
    ["https://example.test ", remoteError],
    ["https://example.123/repo", remoteError],
    ["file://localhost/repo", remoteError],
    ["file://example.com:123/repo", remoteError],
    ["https://exa%40mple.test/repo", remoteError],
    ["ssh://exa\u00a0mple.test/repo", remoteError],
    ["ssh://exa\ufeffmple.test/repo", remoteError],
    ["ssh://exa\uff20mple.test/repo", remoteError],
    ["ssh://exa\u2100mple.test/repo", remoteError],
    ["ssh://[fe80::1%25eth0]/repo", remoteError],
    ["ssh://[fe80::1%]/repo", remoteError],
    ["ssh://[fe80::1%a%b]/repo", remoteError],
    ["ssh://[not-ip%zone]/repo", remoteError],
    ["ssh://[::1]suffix/repo", remoteError],
    ["ssh://example.test:65536/repo", remoteError],
    ["ssh://example.test:+22/repo", remoteError],
    ["ssh://[::1]:65535/repo", "accept"],
    ["https://example.test/org/repo", "accept"],
  ] as const) {
    scan.manifest.scan.target.remote = remote;
    await saveManifest(scan);
    await profiles(scan, expected);
  }
});

test("a permissive remote schema still rejects credentials and nonempty query or fragment", async () => {
  const custom = await customSchema("scan-manifest");
  delete custom.schema.properties.scan.properties.target.properties.remote
    .pattern;
  await custom.save();
  const scan = await fixture();
  const reason = "must not contain credentials, query, or fragment";
  for (const [remote, expected] of [
    ["ssh://example.test/repo?#", "accept"],
    ["ssh://example.test/repo?token", reason],
    ["ssh://example.test/repo#?", reason],
    ["ssh://@example.test/repo", reason],
    ["https://example.test\t/repo", remoteError],
  ] as const) {
    scan.manifest.scan.target.remote = remote;
    await saveManifest(scan);
    await profiles(scan, expected, expected, custom.pluginRoot);
  }
});

const timestamp = 'must match format "date-time"';
test("both readers check RFC 3339 calendar, clock and offset boundaries", async () => {
  const scan = await fixture();
  for (const [field, value, expected] of [
    ["completedAt", "2026-02-30T18:00:00Z", timestamp],
    ["completedAt", "0000-01-01T00:00:00Z", timestamp],
    ["completedAt", "1900-02-29T00:00:00Z", timestamp],
    ["completedAt", "2026-01-01T24:00:00Z", timestamp],
    ["completedAt", "2026-01-01T00:00:60Z", timestamp],
    ["completedAt", "2026-01-01T00:00:00+24:00", timestamp],
    ["completedAt", "2026-01-01T00:00Z", timestamp],
    ["completedAt", "2026-01-01T00:00:00Z\n", timestamp],
    ["completedAt", "2026-05-31t18:09:00z", "accept"],
    ["completedAt", "0001-01-01T00:00:00Z", "accept"],
    ["completedAt", "2000-02-29T23:59:59.123456+23:59", "accept"],
    ["startedAt", "2026-01-02T03:04:05+00:60", timestamp],
    ["startedAt", "2026-01-02T03:04:05-23:60", timestamp],
  ] as const) {
    const original = scan.manifest.scan[field];
    scan.manifest.scan[field] = value;
    await saveManifest(scan);
    await profiles(scan, expected);
    scan.manifest.scan[field] = original;
  }
});

test.each(["findings.json", "coverage.json"])(
  "requires exactly one seal for %s",
  async (path) => {
    const scan = await fixture();
    const { artifacts } = scan.manifest.scan;
    const seal = artifacts.find((a) => a.path === path)!;
    scan.manifest.scan.artifacts = artifacts.filter((a) => a.path !== path);
    await scan.save();
    await profiles(scan, "scan-manifest.json");
    scan.manifest.scan.artifacts.push(seal, seal);
    await scan.save();
    await profiles(scan, "schema validation failed");
  },
);

test.each([
  ["locations", "startLine", "41.0"],
  ["codeEvidence", "endLine", "41e0"],
] as const)(
  "both readers require an integer value at %s.%s",
  async (group, field, token) => {
    const scan = await fixture();
    const finding = scan.findings.findings[0]!;
    finding.locations = [{ path: evidence.path, startLine: 41, endLine: 41 }];
    finding.codeEvidence = [{ ...evidence }];
    const row = finding[group]![0]!;
    row[field] = 123456;
    await scan.save(JSON.stringify(scan.findings).replace("123456", token));
    row[field] = 41;
    await profiles(scan, "accept");
    row[field] = 41.5;
    await scan.save();
    await profiles(scan, "must be integer");
  },
);

test("legacy finding details, Unicode paths and ordinary decimal values remain readable", async () => {
  const scan = await fixture();
  const finding = scan.findings.findings[0]!;
  finding.locations[0]!.path = "é:helper.ts";
  finding.code_evidence = [
    { id: "legacy", code: "example()" },
    { id: "legacy", code: "duplicate()" },
    { id: " ", code: " " },
  ];
  finding.attackPath = { dataFlow: { evidenceRefs: ["missing"] } };
  finding.extensions = { startLine: 41.5 };
  finding.severity.score = 5;
  finding.severity.scoringSystem = "Synthetic";
  const raw = JSON.stringify(scan.findings).replace('"score":5', '"score":5.0');
  await scan.save(raw);
  await profiles(scan, "accept");
  expect(await readFile(join(scan.scanDir, "findings.json"), "utf8")).toBe(raw);
});
