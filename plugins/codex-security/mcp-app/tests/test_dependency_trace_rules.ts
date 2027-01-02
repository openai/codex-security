import { available } from "./support/native-trace-rules.ts";
import assert from "node:assert/strict";
import { writeFile, readFile } from "node:fs/promises";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import type { TraceResult } from "../src/dependency-trace/types.ts";
import { traceInputSchema } from "../src/dependency-trace/schema.ts";
import { createDependencyTracer } from "../src/dependency-trace/trace.ts";
import { localProvider } from "../src/dependency-trace/provider.ts";
import { EvidenceGraph } from "../src/dependency-trace/graph.ts";
import {
  boundTraceResponse,
  traceResponse,
} from "../src/dependency-trace/response.ts";
import { replaceEnvironment } from "./support/environment.ts";
import { trace, writeSources } from "./support/dependency-trace.ts";
import { testDirectories } from "./support/temporary-directories.ts";

const basic = (pattern: string, id = "model.arbitrary.operation") => ({
  id,
  languages: ["python"],
  message: "Candidate",
  severity: "INFO",
  pattern,
});
const input = (files: string[], rules?: Record<string, unknown>[]) =>
  traceInputSchema.parse({
    package: "sample",
    symbol: "decode",
    files,
    ...(rules === undefined ? {} : { rules }),
    source_only: true,
    max_hops: 0,
    time_budget_ms: 60000,
  });
const native = { skip: !(await available("opengrep")) && "opengrep required" };
async function setup(t: TestContext, files: Record<string, string>) {
  const dirs = testDirectories(t);
  const root = await dirs.create("trace-custom-rules-");
  await writeSources(root, files);
  const provider = localProvider(root);
  const tracer = createDependencyTracer(root, provider, 2);
  t.after(() => tracer.close());
  return { provider, tracer };
}
const evidence = (result: TraceResult) =>
  result.scopes.flatMap(({ evidence }) => evidence);

test(
  "native match spans survive grouped replies and stored same-line graph facts",
  native,
  async (t) => {
    const prefix = "# café\n";
    const calls = [
      'decoder.decode(data, mode="safe")',
      'decoder.decode(data, mode="other")',
    ];
    const source = prefix + calls.join("; ") + "\n";
    const s = await setup(t, { "calls.py": source });
    const rules = [
      {
        id: "focused-receiver",
        languages: ["python"],
        message: "Receiver-only range",
        severity: "INFO",
        patterns: [
          { pattern: "$RECEIVER.decode(...)" },
          { "focus-metavariable": "$RECEIVER" },
        ],
      },
      basic("$RECEIVER.decode(...)", "whole-call"),
      basic("$RECEIVER.decode(...)", "duplicate"),
    ];
    const request = input(["calls.py"], rules);
    const result = await s.tracer.trace(request);
    assert.equal(result.complete, true, result.limits.join(", "));
    const matches = evidence(result).map(({ match }) => match!);

    const points = matches
      .map(({ nativeRuleId, start, end, ruleExecutionId }) => {
        assert.equal(start.line, 2);
        assert.equal(end.line, 2);
        assert(ruleExecutionId);
        return [
          nativeRuleId!.split(".").at(-1),
          start.offset,
          end.offset,
          start.col,
          end.col,
        ];
      })
      .sort();
    assert.deepEqual(
      points,
      [
        ["focused-receiver", 8, 15, 1, 8],
        ["whole-call", 8, 41, 1, 34],
        ["duplicate", 8, 41, 1, 34],
        ["focused-receiver", 43, 50, 36, 43],
        ["whole-call", 43, 77, 36, 70],
        ["duplicate", 43, 77, 36, 70],
      ].sort(),
    );
    const repeated = {
      ...result,
      scopes: [...result.scopes, ...result.scopes],
    };
    const reply = boundTraceResponse(traceResponse(repeated));
    assert.equal(reply.trace.length, 1, "semantic call rows remain grouped");
    assert.deepEqual(reply.trace[0].evidence[0].lines, [2]);
    assert.deepEqual(reply.trace[0].evidence[0].matches, matches);
    assert.equal(reply.trace[0].relation, "candidate_call");

    const graph = new EvidenceGraph();
    graph.addTrace(repeated, false);
    const stored = graph.query("calls.py");
    assert.ok("paths" in stored);
    assert.deepEqual(
      stored.paths.map(({ match }) => match),
      matches,
    );
    assert.deepEqual(
      evidence(await s.tracer.trace(request)).map(({ match }) => match),
      matches,
      "cached scopes retain the original native ranges",
    );
  },
);

test(
  "editing a rule with the same ID changes both direct fingerprints and cached batch results",
  native,
  async (t) => {
    const s = await setup(t, {
      "calls.py": "decode(data, mode='safe')\ndecode(data, mode='unsafe')\n",
    });
    const rules = [basic("decode($X, mode='unsafe')")];
    const scope = {
      kind: "file" as const,
      package: "sample",
      symbol: "decode",
      path: "calls.py",
      rules,
    };
    const run = () => s.tracer.trace(input(["calls.py"], rules));
    const fingerprint = () =>
      s.provider.fingerprint!(scope, new AbortController().signal);
    const before = await fingerprint();
    const first = await run();
    assert.deepEqual(
      evidence(first).map((e) => e.line),
      [2],
    );
    assert.match(
      evidence(first)[0].step.nativeRuleId!,
      /model\.arbitrary\.operation$/,
    );
    const reply = traceResponse(first);
    const proof = reply.ruleExecutions![0];
    const projected = JSON.stringify(boundTraceResponse(reply));
    assert(projected.includes(proof.configSha256));
    assert(!projected.includes('"pattern"'));
    rules[0].pattern = "decode($X, mode='safe')";
    assert.notEqual(await fingerprint(), before);
    const edited = await run();
    assert.deepEqual(
      evidence(edited).map((e) => e.line),
      [1],
    );
    assert.notEqual(
      traceResponse(edited).ruleExecutions![0].configSha256,
      proof.configSha256,
    );
    assert.equal(proof.config.rules[0].pattern, "decode($X, mode='unsafe')");
  },
);
test(
  "native malformed patterns and unsupported languages remain incomplete",
  native,
  async (t) => {
    const s = await setup(t, { "calls.py": "decode(data)\n" });
    for (const rule of [
      basic("decode("),
      { ...basic("decode(...)"), languages: ["not-a-native-language"] },
      {
        id: "mutually-exclusive",
        languages: ["python"],
        message: "Candidate",
        severity: "INFO",
        "pattern-either": [{ pattern: "decode(...)" }],
        patterns: [{ pattern: "decode(...)" }],
      },
    ]) {
      const result = await s.tracer.trace(input(["calls.py"], [rule]));
      assert.equal(result.complete, false);
      assert.equal(evidence(result).length, 0);
      assert.ok(result.scopes.some(({ reason }) => reason));
      if (rule.id === "mutually-exclusive") {
        const reason = result.scopes.map(({ reason }) => reason).join("\n");
        assert.match(reason, /pattern-either/);
        assert.match(reason, /patterns/);
        assert.match(reason, /mutually exclusive|only one|one of/i);
      }
      const response = traceResponse(result);
      assert.equal(response.ruleExecutions!.length, 1);
      assert.ok(response.coverage.partial.length > 0);
      for (const scope of response.coverage.partial) {
        assert.ok(!("rules" in scope));
        assert.ok("ruleConfigSha256" in scope);
      }
      assert.doesNotMatch(
        JSON.stringify(boundTraceResponse(response)),
        /"pattern"/,
      );
    }
  },
);

test(
  "native supplied rules keep mixed languages separate and support explicit Rust files",
  native,
  async (t) => {
    const s = await setup(t, {
      "calls.py": "decode(data)\n",
      "calls.js": "decode(data);\n",
      "calls.rs": "fn main() { decode(data); }\n",
    });
    const rules = [
      basic("decode(...)"),
      { ...basic("decode(...)", "js-custom"), languages: ["javascript"] },
      { ...basic("decode(...)", "rust-custom"), languages: ["rust"] },
    ];
    const result = await s.tracer.trace(
      input(["calls.py", "calls.js", "calls.rs"], rules),
    );
    assert.equal(result.complete, true);
    assert.deepEqual(
      new Set(evidence(result).map(({ source }) => source)),
      new Set(["calls.py", "calls.js", "calls.rs"]),
    );
    assert.equal(result.scopes.length, 3);
  },
);

test(
  "native explicit unresolved rules retain text leads in the graph without execution edges",
  native,
  async (t) => {
    const s = await setup(t, {
      "embedded.py": "script = \"frame.save(buffer, format='PNG')\"\n",
    });
    const rules = [
      {
        id: "embedded-candidate",
        languages: ["generic"],
        message: "Follow embedded source",
        severity: "INFO",
        "pattern-regex": "frame\\.save\\([^\\n]+",
        metadata: { evidence_kind: "unresolved_lead" },
      },
    ];
    const result = await s.tracer.trace(input(["embedded.py"], rules));
    assert.equal(result.complete, true);
    assert.deepEqual(evidence(result), []);
    const response = traceResponse(result);
    assert.equal(response.textMatches.length, 1);
    assert.match(response.textMatches[0].text, /frame.save/);
    assert.equal(response.textMatches[0].lines[0], 1);
    const graph = new EvidenceGraph();
    graph.addTrace(result, false);
    assert.equal(
      (graph.query() as { code_paths_found: number }).code_paths_found,
      0,
    );
    const detail = graph.query("embedded.py") as {
      evidence: { relation: string; sourceText: string }[];
    };
    assert.ok(
      detail.evidence.some(
        ({ relation, sourceText }) =>
          relation === "unresolved_lead" && sourceText.includes("frame.save"),
      ),
    );
  },
);

test(
  "native taint rules enable intrafile mode without source_symbol",
  native,
  async (t) => {
    const s = await setup(t, { "flow.py": "value = source()\nsink(value)\n" });
    const rule = {
      id: "custom-taint",
      languages: ["python"],
      message: "Candidate flow",
      severity: "INFO",
      mode: "taint",
      "pattern-sources": [{ pattern: "source()" }],
      "pattern-sinks": [{ pattern: "sink(...)" }],
    };
    const result = await s.tracer.trace(input(["flow.py"], [rule]));
    assert.equal(result.complete, true);
    assert.equal(evidence(result).length, 1);
    assert.equal(traceResponse(result).ruleExecutions![0].taintIntrafile, true);
  },
);

test(
  "native focus-metavariable supplies the actual candidate range and caller",
  native,
  async (t) => {
    const s = await setup(t, {
      "wrapper.py":
        "def wrapper(data):\n    decode(data)\ndef outer(data):\n    wrapper(data)\n",
    });
    const rule = {
      id: "focused-custom",
      languages: ["python"],
      message: "Candidate",
      severity: "INFO",
      patterns: [
        { pattern: "$CALL" },
        { "pattern-inside": "def $CALLER(...):\n  ..." },
        {
          "metavariable-pattern": {
            metavariable: "$CALL",
            pattern: "decode(...)",
          },
        },
        { "focus-metavariable": "$CALL" },
      ],
    };
    const rangeRule = {
      ...rule,
      id: "focused-range",
      metadata: { evidence_kind: "unresolved_lead" },
    };
    const result = await s.tracer.trace(
      input(["wrapper.py"], [rule, rangeRule]),
    );
    assert.equal(
      traceResponse(result).textMatches[0].text,
      "decode(data)",
      "native primary focus covers the complete invocation",
    );
    const call = evidence(result)[0];
    assert.equal(call.line, 2);
    assert.equal(call.step.from.name, "wrapper");
    assert.equal(result.complete, false);
    assert.deepEqual(result.limits, []);
    assert.equal(result.scopes.length, 1);
    assert.match(result.scopes[0].reason ?? "", /model-authored rules/);
    const upstream = await s.tracer.trace({
      ...input(
        ["wrapper.py"],
        [
          {
            ...rule,
            patterns: [
              { pattern: "wrapper(...)" },
              { "pattern-inside": "def $CALLER(...):\n  ..." },
            ],
          },
        ],
      ),
      symbol: "wrapper",
    });
    assert.deepEqual(
      evidence(upstream).map((e) => [e.step.from.name, e.step.calleeText]),
      [["outer", "wrapper"]],
    );
  },
);

test("only supplied rules invoke OpenGrep and failed attempts retain their diagnostics", async (t) => {
  if (process.platform === "win32") return t.skip("POSIX executable fixture");
  const tools = await testDirectories(t).create("trusted-rule-tool-");
  const marker = join(tools, "invocations.jsonl");
  const executable = join(tools, "opengrep");
  await writeFile(
    executable,
    `#!${process.execPath}
const fs = require("node:fs");
fs.appendFileSync(${JSON.stringify(marker)}, "ran");
if(process.argv.includes("--version")) {
  console.log("1.33.1");
} else {
  const {id} = JSON.parse(fs.readFileSync("rules.json")).rules[0];
  if(id==="output-limit"){
    console.log("x".repeat(3*1024*1024));
  } else {
    const partial=id==="partial-analysis";
    const type=partial?"PartialParsing":"SyntheticSchemaError";
    const message=partial?"deciding-exit-zero-context":"deciding-stdout-only-context";
    console.error(partial?"deciding-exit-zero-stderr":"native-syntax-error:"+"x".repeat(2200));
    const errors=[{type,message,nested:{detail:"all-error-fields-retained"}}];
    console.log(JSON.stringify({results:[],errors,paths:{scanned:["input-0.py"]}}));
    process.exitCode=partial?0:2;
  }
}
`,
    { mode: 0o700 },
  );
  t.after(replaceEnvironment({ PATH: tools }));
  const { provider, tracer } = await setup(t, {
    "calls.py": "decode(data)\n",
    "package.json": '{"dependencies":{"sample":"1.0.0"}}',
  });
  const signal = new AbortController().signal;
  const file = {
    kind: "file" as const,
    package: "sample",
    symbol: "decode",
    path: "calls.py",
  };
  const batch = { ...file, kind: "source_batch" as const, files: ["calls.py"] };
  for (const scope of [file, { ...batch, rules: [] }]) {
    assert.equal(await provider.fingerprint!(scope, signal), undefined);
    const result = await provider.run(scope, signal);
    assert.equal(result.complete, false);
    assert.match(result.reason ?? "", /model-authored rules/);
  }
  const result = await tracer.trace(input(["calls.py"]));
  assert.equal(result.complete, false);
  assert.match(result.scopes[0].reason ?? "", /model-authored rules/);
  const manifest = await provider.run(
    { ...file, symbol: undefined, path: "package.json" },
    signal,
  );
  assert.equal(manifest.complete, true);
  assert.ok(
    manifest.evidence.some(({ step }) => step.relation === "depends_on"),
  );
  await assert.rejects(readFile(marker), { code: "ENOENT" });
  const failed = await tracer.trace(
    input(["calls.py"], [basic("decode(...)")]),
  );
  const { coverage, ruleExecutions } = traceResponse(failed);
  assert.equal(coverage.complete, false);
  assert.equal(ruleExecutions?.length, 1);
  assert.equal(coverage.partial.length, 1);
  const [rejected] = coverage.partial;
  assert.deepEqual(rejected.files ?? [rejected.path], ["calls.py"]);
  assert.equal(rejected.ruleConfigSha256, ruleExecutions![0].configSha256);
  assert.ok(!("rules" in rejected));
  assert.ok(
    rejected.reason.includes("native-syntax-error:" + "x".repeat(2200)),
    "native syntax diagnostics remain complete",
  );
  assert.match(rejected.reason, /deciding-stdout-only-context/);
  assert.match(rejected.reason, /all-error-fields-retained/);
  const partial = await provider.run(
    { ...file, rules: [basic("decode(...)", "partial-analysis")] },
    signal,
  );
  assert.equal(partial.complete, false);
  assert.match(partial.reason ?? "", /deciding-exit-zero-context/);
  assert.match(partial.reason ?? "", /deciding-exit-zero-stderr/);
  assert.match(partial.reason ?? "", /all-error-fields-retained/);

  const overflowing = await provider.run(
    { ...file, rules: [basic("decode(...)", "output-limit")] },
    signal,
  );
  assert.equal(overflowing.complete, false);
  assert.match(overflowing.reason ?? "", /output|byte/i);
  assert.equal(
    overflowing.ruleExecution!.config.rules[0].id,
    "output-limit",
    "a completed native attempt retains configuration even when output is too large",
  );
});

test("a grouped call identifies only rule metadata common to every match", () => {
  const execution = {
    id: "run",
    configSha256: "0".repeat(64),
    config: { rules: [{ id: "A" }, { id: "B" }] },
    engine: "opengrep",
    taintIntrafile: false,
  };
  function call(nativeRuleId: string, offset: number, ruleExecutionId = "run") {
    const provenance = { nativeRuleId, ruleExecutionId };
    return {
      source: "consumer.py",
      step: {
        ...provenance,
        from: { kind: "file", name: "consumer.py" },
        relation: "candidate_call",
        calleeText: "decode",
      },
      match: {
        ...provenance,
        start: { line: 1, col: offset + 1, offset },
        end: { line: 1, col: offset + 7, offset: offset + 6 },
      },
    };
  }
  const a = call("A", 0);
  const b = call("B", 8);
  for (const evidence of [
    [a, b],
    [b, a],
  ]) {
    const result = trace(...evidence);
    result.scopes[0]!.ruleExecution = execution;
    const full = traceResponse(result);
    const view = boundTraceResponse(full);
    assert.equal(view.trace.length, 1);
    const [row] = view.trace;
    assert.equal(row.ruleExecutionId, "run");
    assert.equal(row.nativeRuleId, undefined);
    assert.deepEqual(
      row.evidence[0].matches,
      evidence.map((item) => item.match),
    );
    assert.deepEqual(view.ruleExecutions?.[0].ruleIds, ["A", "B"]);
    // @ts-expect-error Only the full response has a configuration.
    assert.equal(view.ruleExecutions?.[0].config, undefined);
    assert.deepEqual(full.ruleExecutions?.[0].config, execution.config);
    assert.equal(a.step.nativeRuleId, "A");
    assert.equal(b.step.nativeRuleId, "B");
  }
  const [row] = traceResponse(trace(a, call("A", 8, "other"))).trace;
  assert.equal(row.nativeRuleId, "A");
  assert.equal(row.ruleExecutionId, undefined);
});
