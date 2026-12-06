import { afterEach, expect, test } from "bun:test";
import { execFileSync, spawnSync } from "node:child_process";
import { hash } from "node:crypto";
import {
  cpSync,
  existsSync,
  linkSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { fixture as browserFixture } from "../../../plugins/codex-security/tests/threat-model-visualize/browser/fixture.mjs";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";
import { windowsHelperFixture } from "./windows-helper-command.js";

const helperSource = new URL(
  "../../../plugins/codex-security/mcp-app/src/helpers/explorer-model.ts",
  import.meta.url,
);
const { prepareExplorer } = await import(helperSource.href);
const quote = "policy denies this caller";
const raw = (JSON as typeof JSON & { rawJSON(token: string): unknown }).rawJSON;
const assetPath = join("skills", "threat-model-visualize", "assets");
const node = Bun.which("node")!;
const roots = createTemporaryDirectoriesSync();
afterEach(roots.cleanup);

function prepare(json: string, assessment = quote) {
  return prepareExplorer(Buffer.from(json), Buffer.from(assessment));
}

function step(edge: string) {
  return { edge, from: edge[0], to: edge[1] };
}

function route(id: string, ...edges: string[]) {
  return { id, label: id, edges, evidence: ["ev"] };
}

function source(id: string) {
  return {
    id,
    label: id,
    node: "a",
    kind: "adversary",
    basis: "scenario-assumption",
    authority: "Valid session",
    description: "Attempted request",
    evidence: ["ev"],
  };
}

function fixture(...extraEdges: string[]) {
  const box = { y: 100, w: 100, h: 60 };
  const nodes = ["a", "b", "c", "d"].map((id, i) => ({
    id,
    title: id,
    x: i * 200,
    ...box,
  }));
  const edges = ["ab", "bc", ...extraEdges].map((id) => {
    const { from, to } = step(id);
    const x = nodes.find((n) => n.id === from)!.x + 100;
    const points = [
      [x, 130],
      [x + 100, 130],
    ];
    return { id, from, to, points, labelX: x + 50, labelY: 120 };
  });
  const evidence = { id: "ev", quote };
  const marker = { at: 0.5, x: 80, y: 220, w: 240 };
  const effect = {
    outcome: "blocks",
    basis: "declared",
    edge: "ab",
    step: 1,
    marker,
    label: "Caller denied",
    reason: "Policy denies caller",
    conditions: "If enforced",
    residual: "Other callers permitted",
  };
  const control = { id: "policy", kind: "existing", evidence: ["ev"], effect };
  const scenario = {
    id: "H1",
    steps: [step("ab"), step("bc")],
    controls: [control],
  };
  const model = {
    canvas: { width: 800, height: 500 },
    nodes,
    edges,
    scenarios: [scenario],
    evidence: [evidence],
  };
  function check(error?: string, assessment?: string) {
    const validate = () => prepare(JSON.stringify(model), assessment);
    if (error) expect(validate).toThrow(error);
    else validate();
  }
  return { model, scenario, control, effect, marker, evidence, check };
}

function routed(...extraEdges: string[]) {
  const view = fixture(...extraEdges);
  const path = route("r", "ab", "bc");
  const scenario = Object.assign(view.scenario, {
    focusNodes: ["c"],
    routes: [path],
  });
  return { ...view, scenario, path };
}

test.each(["nodes", "edges", "scenarios", "evidence"] as const)(
  "%s requires unique IDs",
  (field) => {
    const { model, check } = fixture();
    const list = model[field];
    Object.assign(model, { [field]: [...list, list[0]] });
    check("duplicate IDs");
    Object.assign(model, { [field]: list });
    Object.assign(model, { edges: [], scenarios: [], evidence: [] });
    check();
    Reflect.deleteProperty(model, field);
    check(field + " must be a list");
  },
);

function records() {
  const view = routed("da", "cd");
  const { model, scenario } = view;
  const sender = source("sender");
  Object.assign(scenario, { sources: [sender] });
  return {
    ...view,
    sender,
    canvas: model.canvas,
    node: model.nodes[0]!,
    edge: model.edges[0]!,
    step: scenario.steps[0]!,
  };
}

// Apply each change to a fresh, valid model so a failure identifies one rule.
function fieldCases(
  record: Exclude<keyof ReturnType<typeof records>, "check">,
  cases: [fields: object, error?: string][],
) {
  for (const [fields, error] of cases) {
    const action = error ? "rejects" : "accepts";
    test(`${action} ${record} ${Bun.inspect(fields, { compact: true })}`, () => {
      const view = records();
      Object.assign(view[record], fields);
      view.check(error);
    });
  }
}

const metadata = [
  { label: "Fidelity", value: "simple" },
  { label: "Scope", value: "selected path" },
];
const region = { id: "boundary", x: 0, y: 0, w: 10, h: 10 };
fieldCases("model", [
  [{ metadata: [] }],
  [{ metadata }],
  [{ metadata: null }, "metadata must be an array"],
  [{ metadata: "simple" }, "metadata must be an array"],
  [{ metadata: [null] }, "string label and value"],
  [{ metadata: [{ label: "Scope" }] }, "string label and value"],
  [{ metadata: [{ label: "Scope", value: 1 }] }, "string label and value"],
  [{ regions: [region] }, "boundary.title must be a string"],
  [{ overviewEdges: [] }],
  [{ overviewEdges: ["ab"] }],
  [{ overviewEdges: ["ab", "ab"] }, "overviewEdges"],
  [{ overviewEdges: ["missing"] }, "overviewEdges"],
  [{ overviewEdges: "ab" }, "overviewEdges"],
  [{ overviewEdges: [null] }, "overviewEdges"],
]);
fieldCases("canvas", [
  [{ width: true }, "canvas.width: finite number"],
  [{ width: raw("1e400") }, "canvas.width: finite number"],
]);
const invalidRefs = [
  { evidence: { ev: true } },
  "evidence must be an array of string IDs",
] satisfies [object, string];
fieldCases("node", [
  [{ title: undefined }, "a.title must be a string"],
  [{ subtitle: {} }, "a.subtitle must be a string"],
  invalidRefs,
]);
fieldCases("edge", [[{ label: {} }, "ab.label must be a string"]]);
fieldCases("scenario", [
  invalidRefs,
  [{ affectedNodes: "ab" }, "affectedNodes must be an array of string IDs"],
  [
    { affectedEdges: { ab: true } },
    "affectedEdges must be an array of string IDs",
  ],
  [{ focusNodes: undefined }, "explicit focusNodes"],
  [{ focusNodes: [] }],
]);
fieldCases("step", [[{ to: "c" }, "step edge does not connect"]]);
fieldCases("control", [
  invalidRefs,
  [{ nodes: "ab" }, "nodes must be an array of string IDs"],
  [{ edges: ["ab", null] }, "edges must be an array of string IDs"],
  [{ evidence: [] }, "require assessment evidence"],
]);
fieldCases("effect", [
  [{ step: 2 }, "must match"],
  [{ step: raw("1.0") }, "effect.step must be a one-based"],
  [{ edge: "missing" }, "unresolved effect edge"],
  [{ marker: null }, "blocking needs a step and marker"],
  [{ marker: [] }, "marker must be an object"],
  [{ arrival: true }],
  [{ arrival: "yes" }, "arrival must be a boolean"],
  [{ arrival: true, traffic: "continues" }, "arrival must be a boolean"],
  [{ traffic: "maybe" }, "traffic must be stops or continues"],
  [
    { traffic: "continues", outcome: "limits" },
    "traffic must be stops or continues",
  ],
  [{ basis: "unverified" }, "unverified effect cannot block"],
]);
fieldCases("marker", [
  [{ x: 0, y: 0 }],
  [{ x: 560, y: 428 }],
  [{ x: -1, y: 0 }, "marker label must fit"],
  [{ x: 561, y: 0 }, "marker label must fit"],
  [{ x: 0, y: -1 }, "marker label must fit"],
  [{ x: 0, y: 429 }, "marker label must fit"],
]);
const pathsError = "paths must be an array of strings";
const rangeError = "invalid assessment line range";
fieldCases("evidence", [
  [{ quote: "policy allows this caller" }, "quotation is not exact"],
  [{ quote: "\ud800" }, "quotation is not exact"],
  [{ paths: [] }],
  [{ paths: ["policy"] }],
  [{ paths: ["policy", "caller"] }],
  [{ paths: "policy" }, pathsError],
  [{ paths: { policy: true } }, pathsError],
  [{ paths: null }, pathsError],
  [{ paths: [1] }, pathsError],
  [{ paths: ["policy", null] }, pathsError],
  [{ paths: ["policy", "other"] }, "cited path not present"],
  [{ startLine: 1, endLine: 1 }],
  [{ startLine: 1, endLine: raw("1.0") }, rangeError],
  [{ startLine: true, endLine: true }, rangeError],
  [{ startLine: 1, endLine: true }, rangeError],
  [{ startLine: true, endLine: 1 }, rangeError],
  [{ startLine: false, endLine: 1 }, rangeError],
  [{ startLine: 0, endLine: 0 }, rangeError],
]);
fieldCases("path", [
  [{ edges: ["bc", "ab"] }, "disconnected route"],
  [{ edges: ["bc"] }, "steps in order"],
  [{ evidence: [] }, "route requires assessment evidence"],
  [{ branches: [{ edges: ["da"], evidence: ["ev"] }] }, "unattached"],
  [
    { branches: [{ edges: ["cd"], evidence: ["ev"], beforeStep: 1 }] },
    "at or before its decision",
  ],
]);
fieldCases("sender", [
  [{ node: null }],
  [{ routeIds: ["r"] }],
  [{ node: "missing" }, "source node"],
  [{ evidence: [] }, "requires assessment evidence"],
  [{ authority: "" }, "requires authority"],
  [{ basis: "inferred-safe" }, "explicit basis"],
  [{ kind: "authenticated" }, "invalid source role"],
  [{ routeIds: ["other"] }, "source routeIds"],
]);

test("legacy captions and control effects are optional", () => {
  const { model, control, check } = fixture();
  check();
  Object.assign(model.nodes[0]!, { subtitle: null });
  Object.assign(model.edges[0]!, { label: null });
  check();
  Reflect.deleteProperty(control, "effect");
  check();
});

test("a proposed effect must be hypothetical", () => {
  const { control, effect, check } = fixture();
  control.kind = "proposed";
  effect.basis = "verified";
  check("hypothetical");
});

test.each([
  { outcome: "unknown", basis: "unverified" },
  { outcome: "detects", marker: null },
  { outcome: "blocks", traffic: "continues" },
])("nonstopping effect %j accepts an empty sequence", (change) => {
  const { scenario, effect, check } = fixture();
  Object.assign(effect, change);
  check();
  scenario.steps = [];
  const unsequenced = { step: undefined, edge: undefined, marker: undefined };
  Object.assign(effect, unsequenced, change);
  check();
});

test("a route can bridge disconnected steps while each traversal needs a distinct edge", () => {
  const { scenario, effect, check } = fixture("ba", "ac");
  scenario.steps = ["ab", "ab"].map(step);
  check("continuous ordered path");
  scenario.steps = ["ab", "ba", "ab"].map(step);
  check("cannot reuse an edge");
  scenario.steps = ["ab", "ac"].map(step);
  check("continuous ordered path");
  Object.assign(scenario, {
    focusNodes: [],
    routes: [route("r", "ab", "ba", "ac")],
  });
  check();
  Object.assign(effect, { step: 2, edge: "ac" });
  check();
});

test.each(["beforeStep", "afterStep"])(
  "%s identifies one branch decision",
  (field) => {
    const { path, check } = routed("bd");
    const branch = { edges: ["bd"], evidence: ["ev"], [field]: 2 };
    Object.assign(path, { branches: [branch] });
    check();
    for (const value of [0, 3, true, "1"]) {
      Object.assign(branch, { [field]: value });
      check(field + " must be a one-based");
    }
    Object.assign(branch, { beforeStep: 1, afterStep: 2 });
    check("cannot have both");
  },
);

test.each([
  ["existing", "declared"],
  ["proposed", "hypothetical"],
])(
  "a destination prerequisite needs receipt at the stopping %s control, including revisits",
  (kind, basis) => {
    const { path, scenario, control, effect, check } = routed("cb", "bd");
    control.kind = kind;
    effect.basis = basis;
    const branch = { edges: ["bd"], evidence: ["ev"], beforeStep: 1 };
    Object.assign(path, { branches: [branch] });
    function checkArrival() {
      for (const arrival of [undefined, false]) {
        Object.assign(effect, { arrival });
        check("destination requires arrival:true");
      }
      Object.assign(effect, { arrival: true });
      check();
    }
    checkArrival();
    path.edges.push("cb");
    scenario.steps = ["bc", "cb"].map(step);
    branch.beforeStep = 2;
    Object.assign(effect, { edge: "bc", arrival: undefined });
    check();
    Object.assign(effect, { edge: "cb", step: 2 });
    checkArrival();
  },
);

function alternatives(scenario: object) {
  const first = { ...source("first"), routeIds: ["r"] };
  const second = { ...source("second"), routeIds: ["other"] };
  Object.assign(scenario, {
    sources: [first, second],
    sourceMode: "alternatives",
  });
  return first;
}

test("arrival checks apply only to reachable decisions", () => {
  const { scenario, control, check } = routed("bd");
  const other = {
    ...route("other", "ab", "bc"),
    branches: [{ edges: ["bd"], evidence: ["ev"], beforeStep: 1 }],
  };
  scenario.routes.push(other);
  alternatives(scenario);
  Object.assign(control, { sourceIds: ["first"] });
  check();
  Object.assign(control, { sourceIds: ["second"] });
  check("destination requires arrival:true");
  Object.assign(control, { routeIds: ["r"] });
  check();
});

test("the effect edge must occur on every route in the control's source and route scope", () => {
  const { scenario, control, effect, check } = routed();
  const other = route("other", "ab", "bc");
  scenario.routes.push(other);
  Object.assign(effect, { traffic: "continues" });
  check();
  scenario.steps = [];
  other.edges = ["bc"];
  Object.assign(effect, { step: undefined });
  const first = alternatives(scenario);
  for (const [sourceIds, routeIds, allowed] of [
    [undefined, undefined, false],
    [["first"], undefined, true],
    [["second"], undefined, false],
    [undefined, ["r"], true],
    [undefined, ["other"], false],
    [["first"], ["r", "other"], true],
    [["first", "second"], ["r", "other"], false],
    [["first", "second"], ["r"], true],
    [["first", "second"], ["other"], false],
  ]) {
    Object.assign(control, { sourceIds, routeIds });
    check(allowed ? undefined : "each applicable route");
  }
  Object.assign(first, { routeIds: undefined });
  Object.assign(control, { sourceIds: ["first"], routeIds: undefined });
  check("each applicable route");
  Object.assign(effect, { outcome: "detects", traffic: undefined });
  check("each applicable route");
  Object.assign(control, { routeIds: ["r"] });
  check();
});

test("control scopes require unique resolved IDs and source scopes require alternatives", () => {
  const { scenario, control, check } = routed();
  Object.assign(scenario, {
    sources: [source("first")],
    sourceMode: "alternatives",
  });
  for (const [field, id] of [
    ["sourceIds", "first"],
    ["routeIds", "r"],
  ] as const) {
    for (const ids of [[], ["missing"], [id, id], id]) {
      Object.assign(control, { [field]: ids });
      check(field + " must contain nonempty unique resolved");
    }
    Object.assign(control, { [field]: [id] });
  }
  check();
  Object.assign(scenario, { sourceMode: "combined" });
  check("combined semantics");
  Object.assign(control, { sourceIds: undefined });
  check();
});

test("authorized users need an actor node even when the source is unmapped", () => {
  const { scenario, model, check } = fixture();
  Object.assign(scenario, { sources: [{ ...source("outside"), node: null }] });
  const user = { ...source("operator"), kind: "authorized-user", node: "b" };
  Object.assign(model, { participants: [user] });
  check("authorized user needs an actor");
  Object.assign(model.nodes[1]!, { kind: "actor" });
  check();
});

test("multiple sources need an explicit mode and relationship overrides need unordered alternatives", () => {
  const { scenario, check } = fixture();
  const origin = source("first");
  Object.assign(scenario, { sources: [origin, source("second")] });
  check("explicit sourceMode");
  Object.assign(scenario, { sourceMode: "alternatives" });
  check();
  Object.assign(origin, { relatedNodes: [], relatedEdges: [] });
  check("unordered views");
  Object.assign(scenario, { steps: [], controls: [] });
  check();
  for (const [field, id] of [
    ["relatedNodes", "a"],
    ["relatedEdges", "ab"],
  ] as const) {
    for (const ids of [["missing"], [id, id]]) {
      Object.assign(origin, { [field]: ids });
      check("unique resolved");
    }
    Object.assign(origin, { [field]: [id] });
  }
  check();
  Object.assign(scenario, { sourceMode: "combined" });
  check("unordered views");
  Object.assign(scenario, {
    sourceMode: "alternatives",
    focusNodes: [],
    routes: [route("r", "ab")],
  });
  check("without routes");
});

const block = { edge: "ab", outcome: "blocks", traffic: "continues" };
const detect = { edge: "bc", outcome: "detects" };
test.each([
  [["ab"], ["bc"], ["second"], block, "outside source second"],
  [[], ["bc"], ["second"], detect, null],
  [["ab"], [], ["second"], block, "outside source second"],
  [["ab"], undefined, ["second"], block, null],
  [["ab"], ["bc"], undefined, block, "outside source second"],
  [["ab", "bc"], ["bc"], undefined, detect, null],
  [["ab"], undefined, undefined, block, null],
  [["ab"], [], undefined, block, "outside source second"],
  [["ab"], ["bc"], undefined, detect, "outside source first"],
  [["ab"], ["bc"], ["second"], detect, null],
] as const)(
  "checks shared %j, overridden %j, scoped %j against effect %j",
  (affectedEdges, relatedEdges, sourceIds, change, error) => {
    const { scenario, control, effect, check } = fixture();
    const sources = [
      source("first"),
      { ...source("second"), node: "b", relatedEdges },
    ];
    Object.assign(scenario, {
      steps: [],
      sources,
      sourceMode: "alternatives",
      affectedEdges,
    });
    Object.assign(control, { sourceIds });
    Object.assign(effect, { step: undefined }, change);
    check(error ?? undefined);
  },
);

test("citations cannot match half an astral character", () => {
  const { evidence, check } = fixture();
  evidence.quote = "\ud83d";
  check("quotation is not exact", "😀");
  Object.assign(evidence, { quote: "😀", paths: ["\ud83d"] });
  check("cited path not present", "😀");
});

test("embeds the final value for duplicate keys and exact large integers", () => {
  const json = JSON.stringify(fixture().model).replace(
    '"title":',
    '"title":"discarded","revision":9007199254740993,"title":',
  );
  const { modelJson } = prepare(json);
  expect(modelJson).not.toContain("discarded");
  expect(modelJson).toContain("9007199254740993");
});

test.each([
  ["1", "1.0", "duplicate control ID"],
  ["true", "1e0", "duplicate control ID"],
  ["false", "0", "duplicate control ID"],
  ["1", '"1"', undefined],
  ["1", "1.5", undefined],
  ["9007199254740993", "9007199254740992.0", undefined],
] as const)(
  "compares legacy control IDs %s and %s",
  (first, second, error?: string) => {
    const { scenario, control, check } = fixture();
    Object.assign(scenario, {
      controls: [
        { ...control, id: raw(first) },
        { ...control, id: raw(second) },
      ],
    });
    check(error);
  },
);

function inputs(model: unknown, assessment: string | Buffer = quote) {
  const root = roots.create("explorer test ");
  const modelPath = join(root, "model's graph.json");
  const assessmentPath = join(root, "assessment file.md");
  const output = join(root, "explorer.html");
  const json = "\ufeff" + JSON.stringify(model);
  writeFileSync(modelPath, json);
  writeFileSync(assessmentPath, assessment);
  function run(destination: string) {
    const args = [
      "build-explorer",
      modelPath,
      "--assessment",
      assessmentPath,
      "--output",
      destination,
    ];
    const result = spawnSync(
      node,
      [join(PLUGIN_ROOT, "mcp", "helpers.mjs"), ...args],
      { cwd: root, encoding: "utf8" },
    );
    expect(readFileSync(modelPath, "utf8")).toBe(json);
    expect(readFileSync(assessmentPath)).toEqual(Buffer.from(assessment));
    return result;
  }
  function build(warnings: string[] = []) {
    const result = run(output);
    expect(result.stderr).toBe("");
    expect(result.status).toBe(0);
    expect(result.stdout.trimEnd().split(/\r?\n/)).toEqual([
      `Built ${output} (4 nodes, 1 scenarios)`,
      ...warnings.map((warning) => "Connector warning: " + warning),
    ]);
    return readFileSync(output, "utf8");
  }
  function fail(message: string, destination = output) {
    const contents = () =>
      existsSync(destination) ? readFileSync(destination) : undefined;
    const previous = contents();
    const result = run(destination);
    expect(result.status).toBe(2);
    expect(result.stdout).toBe("");
    expect(result.stderr).toStartWith("Build error: ");
    expect(result.stderr).toContain(message);
    expect(contents()).toEqual(previous);
  }
  return { root, modelPath, assessmentPath, output, build, fail, run };
}

test.skipIf(process.platform === "win32")(
  "can write to a nonseekable destination",
  () => {
    const result = inputs(fixture().model).run("/dev/null");
    expect(result.stderr).toBe("");
    expect(result.status).toBe(0);
  },
);

test("failed validation preserves an earlier explorer", () => {
  const { model } = fixture();
  for (const [fields, error] of [
    [{ metadata: { fidelity: "simple" } }, "metadata must be an array"],
    [{ scenarios: undefined }, "scenarios must be a list"],
  ] as const) {
    const { output, fail } = inputs({ ...model, ...fields });
    writeFileSync(output, "previous");
    fail(error);
  }
  Object.assign(model.nodes[0]!, { title: null });
  inputs(model).fail("a.title must be a string");
});

test("invalid UTF-8 diagnostics include the byte offset before checking quotations", () => {
  const bytes = Buffer.concat([
    Buffer.from("\ufeff雪�"),
    Buffer.alloc(8192, "x"),
    Buffer.from([0xe2, 0x82, 0xff]),
  ]);
  inputs(fixture().model, bytes).fail(
    "bytes in position 8201-8202: invalid continuation byte",
  );
});

for (const field of ["modelPath", "assessmentPath"] as const) {
  test.each(["direct", "hardlink", "symlink"])(
    "rejects %s output alias of " + field,
    (alias) => {
      const files = inputs(fixture().model);
      const target = files[field];
      if (alias === "symlink") {
        try {
          symlinkSync(target, files.output);
        } catch (error) {
          if (
            process.platform === "win32" &&
            (error as NodeJS.ErrnoException).code === "EPERM"
          )
            return;
          throw error;
        }
      }
      if (alias === "hardlink") linkSync(target, files.output);
      files.fail(
        "output must not overwrite",
        alias === "direct" ? target : files.output,
      );
    },
  );
}

test("connector warnings distinguish bent legs and node interiors", () => {
  const { model } = fixture();
  const ab = model.edges[0]!,
    bc = model.edges[1]!;
  ab.points = [
    [100, 130],
    [100, 130],
    [150, 127],
    [150, 150],
    [200, 152],
  ];
  bc.points = [
    [300, 130],
    [380, 130],
    [420, 130],
    [420, 160],
  ];
  inputs(model).build([
    "ab: diagonal source leg meets an axis-aligned segment. Check the adjacent bend.",
    "ab: diagonal destination leg meets an axis-aligned segment. Check the adjacent bend.",
    "bc: enters node c. Route outside its box.",
  ]);
  ab.points = [
    [100, 100],
    [200, 160],
  ];
  Object.assign(model.nodes[2]!, { x: 0, y: 200 });
  bc.points = [
    [200, 100],
    [100, 200],
  ];
  inputs(model).build();
});

function contents(html: string, selector: string) {
  const values: string[] = [];
  new HTMLRewriter()
    .on(selector, {
      element(node) {
        expect(node.hasAttribute("src")).toBe(false);
        values.push("");
      },
      text(node) {
        values[values.length - 1] += node.text;
      },
    })
    .transform(html);
  return values.map((value) => value.trim());
}

function data(html: string, id: string) {
  const values = contents(html, 'script[type="application/json"]#' + id);
  expect(values).toHaveLength(1);
  return JSON.parse(values[0]!);
}

test("standalone HTML embeds assets in order and substitutes inputs exactly once", () => {
  const { model, effect, evidence } = fixture();
  const tokens =
    "__MODEL_JSON__ __ASSESSMENT_JSON__ __EXPLORER_JS__ __EXPLORER_CSS__";
  const assessment =
    "\ufeff" +
    tokens +
    "\r\n</script><script>unsafe()</script> & café\r日本語\n";
  Object.assign(model, {
    title: tokens,
    metadata: [{ label: "Scope", value: "Quoted tokens" }],
    overviewEdges: ["ab"],
    assessmentSha256: hash("sha256", assessment),
  });
  Object.assign(effect, { traffic: "continues" });
  evidence.quote = assessment;
  const html = inputs(model, assessment).build();
  expect(html).not.toContain("</script><script>unsafe()</script>");
  expect(html).toContain("\\u003c/script\\u003e");
  expect(html).toContain("\\u0026 café");
  const asset = (file: string) =>
    readFileSync(join(PLUGIN_ROOT, assetPath, file), "utf8").trim();
  const scripts = [
    "control-effects.js",
    "route-paths.js",
    "source-roles.js",
    "svg-layout.js",
    "explorer.js",
  ].map(asset);
  for (const space of ["", " \t\n"]) {
    const document = html.replace(/<\/(script|style)>/g, "</$1" + space + ">");
    expect(contents(document, 'script:not([type="application/json"])')).toEqual(
      scripts,
    );
    expect(contents(document, "style")).toEqual([asset("explorer.css")]);
    expect(data(document, "model-data")).toEqual(model);
    expect(data(document, "assessment-data")).toBe(assessment);
  }
});

test("citations and hashes preserve exact UTF-8 lines including mixed and unterminated lines", () => {
  const { model, evidence, check } = fixture();
  const context = "Context: café\v\f\x1c\x1d\x1e\x85\u2028\u2029continued";
  for (const newline of ["\n", "\r\n", "\r"]) {
    const excerpt = quote + newline + "Details: 日本語";
    cite(context + newline + excerpt + newline, excerpt, 3);
  }
  const excerpt = quote + "\rDetails: 日本語\nEnd";
  cite(context + "\r\n" + excerpt, excerpt, 4);
  function cite(assessment: string, excerpt: string, endLine: number) {
    Object.assign(evidence, {
      quote: excerpt,
      startLine: 2,
      endLine,
      paths: ["policy", "日本語"],
    });
    Object.assign(model, { assessmentSha256: hash("sha256", assessment) });
    const html = inputs(model, assessment).build();
    expect(data(html, "assessment-data")).toBe(assessment);
    if (assessment.startsWith(context + "\r\n"))
      check("Assessment SHA256 mismatch", assessment.replace("\r\n", "\n"));
    Object.assign(evidence, { endLine: endLine - 1 });
    check("quotation outside stated range", assessment);
    Object.assign(evidence, { startLine: 10, endLine: endLine + 8 });
    check("invalid assessment line range", assessment);
  }
});

test("installed build-explorer skill command works with Python unavailable", async () => {
  const { model, assessment } = browserFixture();
  const { root, modelPath, assessmentPath } = inputs(model, assessment);
  const output = join(
    root,
    "new output directory",
    "explorer %PLUGIN% !EXPAND! ^ & ' map.html",
  );
  const paths = {
    "<model.json>": modelPath,
    "<threat-model.md>": assessmentPath,
    "<explorer.html>": output,
  };
  const env = {
    PYTHON: join(root, "unavailable-python"),
    CODEX_MCP_NODE_PATH: node,
  };
  const verify = () => {
    const html = readFileSync(output, "utf8");
    expect(data(html, "model-data")).toEqual(model);
    expect(data(html, "assessment-data")).toBe(assessment);
    rmSync(output);
  };
  if (process.platform === "win32") {
    const runtime = windowsHelperFixture(root, env);
    cpSync(join(PLUGIN_ROOT, assetPath), join(runtime.plugin, assetPath), {
      recursive: true,
    });
    for (const shell of runtime.powershells) {
      const result = await runtime.run(shell, "build-explorer", {
        "<plugin_dir>": runtime.plugin,
        ...paths,
      });
      expect(result.status, result.diagnostics).toBe(0);
      verify();
      const invalid = await runtime.run(shell, "build-explorer", {
        "<plugin_dir>": runtime.plugin,
        ...paths,
        "<explorer.html>": output + '" & echo unexpected > escaped.txt & rem "',
      });
      expect(invalid.status, invalid.diagnostics).not.toBe(0);
      expect(invalid.stderr).toContain("Explorer paths cannot contain");
      expect(existsSync(join(root, "escaped.txt"))).toBe(false);
      expect(existsSync(output)).toBe(false);
    }
  } else {
    const plugin = join(root, "plugin's files");
    for (const dir of ["mcp", "scripts", assetPath])
      cpSync(join(PLUGIN_ROOT, dir), join(plugin, dir), { recursive: true });
    const topic = execFileSync(
      node,
      [join(PLUGIN_ROOT, "scripts", "skill_runtime.mjs"), "build-explorer"],
      { encoding: "utf8" },
    );
    let command = /```sh\r?\n([\s\S]*?)\r?\n```/u.exec(topic)![1]!;
    for (const [placeholder, path] of Object.entries({
      "<plugin_dir>": plugin,
      ...paths,
    }))
      command = command.replaceAll(placeholder, () =>
        path.replaceAll("'", "'\\''"),
      );
    execFileSync("/bin/sh", ["-c", command], {
      cwd: root,
      env: { ...env, PATH: "", _CODEX_SECURITY_SDK_NODE_SEARCH_PATH: "" },
    });
    verify();
  }
});
