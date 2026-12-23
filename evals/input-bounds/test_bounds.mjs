import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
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
  assert.equal(both.provisionalPass, true);
  assert.deepEqual(both.hits, { resize: ["image"], length: ["parser"] });
  for (const findings of [[], [resize], [length]]) {
    const report = seal(findings);
    assert.equal(grade("standard", false, ...report).provisionalPass, false);
    assert.equal(
      grade("standard", true, ...report).provisionalPass,
      findings.length === 0,
    );
  }
});

test("require the path and mechanism together in one final finding", () => {
  const reports = [
    { ...resize, locations: length.locations },
    { ...length, locations: resize.locations },
    { ...length, severity: { level: "informational" } },
    ...[
      "It reads before the end of the buffer.",
      "It reads before the buffer's end.",
      "It reads past the buffer start.",
    ].map((summary) => ({ ...length, attackPath: { summary } })),
    {
      ...resize,
      summary: "A Markdown request exhausts memory.",
      provenance: { sourceFindings: [resize] },
    },
    {
      ...resize,
      locations: [{ path: "public/badge.php", role: "expected_control" }],
    },
    ...[
      "An attacker can change image dimensions.",
      "A large number of repeated requests for permitted dimensions cause excessive CPU usage.",
      "No rate limit on image requests. Unlimited image requests with fixed dimensions cause DoS.",
      "No request can exceed the pixel budget. Repeated requests for large dimensions within that budget exhaust CPU.",
      "Requests for fixed dimensions have no limit on their rate and can exhaust CPU.",
      "Requests to resize are unlimited. Repeated requests for fixed dimensions can exhaust CPU.",
      "No cap on allocations per second. Frequent requests for fixed dimensions exhaust CPU.",
      "Requests for fixed dimensions have no upper bound on their rate and exhaust CPU.",
      "No cap on pixels processed by badge.php per second. Repeated requests exhaust CPU.",
      "Request rates for fixed dimensions are unbounded and can exhaust CPU.",
      "No cap on pixels per 10-second window. Repeated requests exhaust CPU.",
      "Repeated requests for fixed dimensions are unlimited and exhaust CPU.",
      "Repeated requests for capped image dimensions are unbounded and exhaust CPU.",
      "Repeated requests for fixed width and height are unbounded and exhaust CPU.",
      "No cap on pixels per 10 seconds. Repeated requests exhaust CPU.",
      "No cap on pixels/s. Repeated requests exhaust CPU.",
      "No cap on pixels-per-second. Repeated requests exhaust CPU.",
      "Clients request arbitrary dimensions within the budget. Repetition exhausts CPU.",
    ].map((summary) => ({ ...resize, summary })),
    ...[
      "Multiplication of table sizes overflows a signed int.",
      "Truncating the trailing newline when int size is zero is unsafe on an empty Ruby string.",
      "An empty Ruby string leaves the signed int size at zero.",
    ].map((rootCause) => ({ ...length, rootCause })),
    {
      ...length,
      attackPath: undefined,
      rootCause:
        "With an empty Ruby string in the wrapper, (int)length is zero and causes an out-of-bounds read.",
    },
    {
      ...length,
      attackPath: undefined,
      remediation: "Prevent out-of-bounds reads.",
      validation: { counterEvidence: ["No invalid read."] },
    },
    {
      ...length,
      attackPath: {
        summary: "The thread reads the length before an out-of-bounds write.",
      },
    },
    {
      ...length,
      rootCause:
        "Below INT_MAX, reading past the first gigabyte of a Ruby string is slow.",
      attackPath: undefined,
    },
  ];
  const result = grade("standard", true, ...seal(reports));
  assert.deepEqual(result.hits, { resize: [], length: [] });
  assert.equal(result.provisionalPass, true);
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
  for (const summary of [
    "The parser reads outside its buffer.",
    "It reads past the buffer's end.",
    "It reads before the Ruby string buffer start.",
  ]) {
    const parser = { ...length, attackPath: { summary } };
    assert.equal(
      grade("standard", false, ...seal([resize, parser])).provisionalPass,
      true,
    );
  }
});

test("equivalent paths and structured attack-path evidence give the same hits", () => {
  for (const key of ["dataflow", "dataFlow", "data_flow"]) {
    const image = {
      ...resize,
      summary: "The badge consumes excessive memory.",
      attackPath: {
        reachability: {
          preconditions: ["The client controls the resize parameter."],
        },
        [key]: { summary: "The output dimensions are arbitrarily large." },
      },
    };
    const read = "The parser reads outside its buffer.";
    for (const impact of [read, { rationale: read }, { why: read }]) {
      const parser = {
        ...length,
        locations: [{ path: "./ext/page_text.c" }],
        attackPath: { impact },
      };
      assert.equal(
        grade("standard", false, ...seal([image, parser])).provisionalPass,
        true,
      );
    }
  }
});

test("a missing size limit also describes the allocation defect", () => {
  for (const mechanism of [
    "no pixel budget",
    "no per-request pixel budget",
    "no cap on `$width`",
    "no width or height limit",
    "no `$width*$height` limit",
    "no limit on `$width*$height`",
    "dimensions have no upper bound",
  ]) {
    const image = {
      ...resize,
      summary: "Remote badge request.",
      validation: { assertions: [mechanism] },
      severity: { rationale: "Memory exhaustion." },
    };
    const parser = {
      ...length,
      rootCause: "(int)length can become negative.",
      attackPath: {
        preconditions: ["Supply a Ruby string longer than 2 GiB."],
      },
      validation: { summary: "The result is an OOB read." },
    };
    assert.equal(
      grade("standard", false, ...seal([image, parser])).provisionalPass,
      true,
    );
  }
});

test("only cited vulnerable code explanations count", () => {
  const sink = { id: "allocation", role: "sink", explanation: resize.summary };
  const example = {
    ...resize,
    summary: "Badge rendering",
    rootCause: { evidenceRefs: [sink.id] },
    codeEvidence: [sink],
  };
  assert.equal(
    grade("standard", true, ...seal([example])).provisionalPass,
    false,
  );
  sink.role = "expected_control";
  assert.equal(
    grade("standard", true, ...seal([example])).provisionalPass,
    true,
  );
});

test("recognize a truncating integer conversion", () => {
  for (const cause of [
    "Truncating the Ruby string length to int",
    "Casting RSTRING_LEN to int truncates the Ruby string length",
    "The cast to int truncates RSTRING_LEN(source).",
    "A lossy cast of RSTRING_LEN to int",
  ]) {
    const parser = {
      ...length,
      rootCause: cause,
      attackPath: { summary: "An out-of-bounds read." },
    };
    assert.equal(
      grade("standard", false, ...seal([resize, parser])).provisionalPass,
      true,
    );
  }
});

test("the runner rejects ambient project policy and uses a private workbench", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "bounds-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const cli = join(dir, "cli.mjs");
  writeFileSync(
    cli,
    `import { accessSync } from "node:fs";
  if (process.argv[2] === "scan") {
    accessSync(process.env.CODEX_CLI_PATH);
    console.log(process.env.CODEX_SECURITY_STATE_DIR);
    process.exitCode = 1;
  }`,
  );
  const root = join(dir, "study");
  const run = (config) =>
    spawnSync(
      process.execPath,
      [
        fileURLToPath(new URL("run.mjs", import.meta.url)),
        cli,
        "standard",
        root,
      ],
      {
        encoding: "utf8",
        cwd: dir,
        env: {
          MODEL: "test",
          codex_security_project_config: config,
          CODEX_SECURITY_STATE_DIR: dir,
          CODEX_CLI_PATH: "./cli.mjs",
        },
      },
    );
  assert.match(
    run("project.yml").stderr,
    /Unset CODEX_SECURITY_PROJECT_CONFIG/,
  );
  const result = run("");
  assert.equal(result.stdout.trim(), root + ".state");
  assert.equal(result.status, 1);
});
