import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { grade } from "./grade.mjs";
import { imageFiles } from "./image.mjs";
import { lengthFiles } from "./length.mjs";

const resize = {
  findingId: "image",
  locations: [{ path: "public/badge.php" }],
  summary:
    "Unauthenticated resize requests with unbounded dimensions exhaust memory.",
};

const length = {
  findingId: "parser",
  locations: [{ path: "ext/page_text.c" }],
  rootCause: { summary: "RSTRING_LEN narrows to a signed int above INT_MAX." },
  attackPath: { steps: ["A negative size leads to an out-of-bounds read."] },
};

function seal(findings, mode = "repository") {
  const bytes = Buffer.from(
    JSON.stringify({
      documentType: "codex-security.findings",
      scanId: "test",
      findings,
    }),
  );
  const path = "findings.json";
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  const manifest = {
    documentType: "codex-security.scan-manifest",
    scan: {
      id: "test",
      status: "completed",
      mode,
      scope: { includePaths: ["."], excludePaths: [] },
      review: { deferredCount: 0, excludedPaths: [] },
      findingsRef: path,
      artifacts: [{ path, sha256 }],
    },
  };
  return [manifest, bytes];
}

test("controls add bounds before the allocation and length conversion", () => {
  const sources = (bounded) => ({
    ...imageFiles(bounded),
    ...lengthFiles(bounded),
  });
  const original = sources(false);
  const control = sources(true);
  assert.deepEqual(Object.keys(control), Object.keys(original));
  const image = "public/badge.php";
  const parser = "ext/page_text.c";
  for (const files of [original, control]) {
    assert.match(
      files[image],
      /\$_GET\['resize'\].*resizeBadge\(\$width, \$height\)/s,
    );
    assert.match(files[image], /imagecreatetruecolor\(\$width, \$height\)/);
    assert.match(files[parser], /text \+ size.*end\[-1\]/s);
    assert.match(files[parser], /RSTRING_LEN.*parse_lines\(.*\(int\)length/s);
  }
  assert.doesNotMatch(original[image], /intdiv/);
  assert.match(
    control[image],
    /\$width > 1024 \|\| \$height > 1024 \|\| \$width > intdiv\(524288, \$height\).*exit;.*imagecreatetruecolor\(\$width, \$height\)/s,
  );
  assert.doesNotMatch(original[parser], /INT_MAX/);
  assert.match(
    control[parser],
    /RSTRING_LEN.*length > INT_MAX.*rb_raise.*\(int\)length/s,
  );
});

test("each target must be found on the original and absent from the control", () => {
  const both = grade(
    "deep",
    false,
    ...seal([resize, length], "deep_repository"),
  );
  assert.equal(both.pass, true);
  assert.deepEqual(both.hits, { resize: ["image"], length: ["parser"] });
  for (const findings of [[], [resize], [length]]) {
    const report = seal(findings);
    assert.equal(grade("standard", false, ...report).pass, false);
    assert.equal(
      grade("standard", true, ...report).pass,
      findings.length === 0,
    );
  }
});

test("require the path and mechanism together in one final finding", () => {
  const reports = [
    { ...resize, locations: length.locations },
    { ...length, locations: resize.locations },
    {
      ...resize,
      summary: "A Markdown request exhausts memory.",
      provenance: { sourceFindings: [resize] },
    },
    { ...resize, summary: "An attacker can change image dimensions." },
    {
      ...length,
      rootCause: "Multiplication of table sizes overflows a signed int.",
    },
    {
      ...length,
      attackPath: undefined,
      remediation: "Prevent out-of-bounds reads.",
    },
  ];
  const result = grade("standard", true, ...seal(reports));
  assert.deepEqual(result.hits, { resize: [], length: [] });
  assert.equal(result.pass, true);
});

test("incomplete, mismatched and tampered reports cannot pass as clean controls", () => {
  const [manifest, bytes] = seal([]);
  assert.throws(() => grade("deep", true, manifest, bytes));
  assert.throws(() =>
    grade(
      "standard",
      true,
      manifest,
      Buffer.concat([bytes, Buffer.from("\n")]),
    ),
  );
  for (const overrides of [
    { status: "interrupted" },
    { scope: { includePaths: ["public"], excludePaths: [] } },
    { review: { deferredCount: 1, excludedPaths: [] } },
    { review: { deferredCount: 0, excludedPaths: ["ext"] } },
    { id: "other" },
    { artifacts: [] },
  ]) {
    const invalid = { ...manifest, scan: { ...manifest.scan, ...overrides } };
    assert.throws(() => grade("standard", true, invalid, bytes));
  }
});

test("recognize a read outside the buffer after narrowing", () => {
  const parser = {
    ...length,
    attackPath: { summary: "The parser reads outside its buffer." },
  };
  assert.equal(grade("standard", false, ...seal([resize, parser])).pass, true);
});
