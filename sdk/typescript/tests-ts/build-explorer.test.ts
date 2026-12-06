import { expect, test } from "bun:test";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  existsSync,
  linkSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { windowsHelperFixture } from "./windows-helper-command.js";

const source = new URL(
  "../../../plugins/codex-security/mcp-app/src/helpers/build-explorer.ts",
  import.meta.url,
);
const { prepareExplorer } = await import(source.href);
const quote = "policy denies this caller";
const assetPath = join("skills", "threat-model-visualize", "assets");
const node = Bun.which("node")!;
const helper = join(PLUGIN_ROOT, "mcp", "helpers.mjs");
const digest = (value: string) =>
  createHash("sha256").update(value).digest("hex");

type Source = {
  id: string;
  node: string | null;
  kind: string;
  basis: string;
  label: string;
  description: string;
  authority: string;
  evidence: string[];
  relatedNodes?: string[];
  relatedEdges?: string[];
  routeIds?: string[];
};
type Branch = {
  edges: string[];
  evidence: string[];
  beforeStep?: unknown;
  afterStep?: unknown;
};
type Route = {
  id: string;
  label: string;
  edges: string[];
  evidence: string[];
  branches?: Branch[];
};
type Effect = {
  outcome: string;
  basis: string;
  step?: number;
  edge?: string;
  label: string;
  reason: string;
  conditions: string;
  residual: string;
  marker?: { at: number; x: number; y: number; w: number } | null;
  arrival?: unknown;
  traffic?: string;
};

function fixture() {
  const marker = { at: 0.5, x: 80, y: 220, w: 240 };
  const effect: Effect = {
    outcome: "blocks",
    basis: "declared",
    step: 1,
    edge: "ab",
    label: "Caller denied",
    reason: "Policy denies this caller.",
    conditions: "Policy is applied and enforced.",
    residual: "Other callers remain permitted.",
    marker,
  };
  const control = {
    id: "c1",
    kind: "existing",
    title: "Caller policy",
    description: "Deny the selected caller.",
    evidence: ["ev"],
    effect: effect as Effect | undefined,
    sourceIds: undefined as unknown,
    routeIds: undefined as unknown,
  };
  const scenario = {
    id: "H1",
    title: "Denied caller",
    status: "Hypothesis",
    summary: "The supplied policy denies this caller.",
    steps: [
      { from: "a", to: "b", edge: "ab" },
      { from: "b", to: "c", edge: "bc" },
    ],
    controls: [control],
    routes: undefined as Route[] | undefined,
    sources: undefined as Source[] | undefined,
    sourceMode: undefined as string | undefined,
    focusNodes: undefined as string[] | undefined,
    affectedEdges: undefined as string[] | undefined,
  };
  const evidence = {
    id: "ev",
    label: "Policy",
    quote,
    paths: undefined as unknown,
    startLine: undefined as number | undefined,
    endLine: undefined as number | undefined,
  };
  const model = {
    title: "Policy boundary",
    canvas: { width: 800, height: 500 },
    nodes: ["a", "b", "c"].map((id, i) => ({
      id,
      title: id,
      x: i * 200,
      y: 100,
      w: 100,
      h: 60,
    })),
    edges: ["ab", "bc"].map((id, i) => ({
      id,
      from: id[0]!,
      to: id[1]!,
      label: id,
      points: [
        [100 + i * 200, 130],
        [200 + i * 200, 130],
      ],
      labelX: 150 + i * 200,
      labelY: 120,
    })),
    scenarios: [scenario],
    evidence: [evidence],
    metadata: undefined as unknown,
    overviewEdges: undefined as unknown,
    assessmentSha256: undefined as string | undefined,
  };
  function origin() {
    const source: Source = {
      id: "origin",
      node: "a",
      kind: "adversary",
      basis: "scenario-assumption",
      label: "Viewer",
      description: "Viewer attempts the scenario.",
      authority: "Valid session",
      evidence: ["ev"],
    };
    scenario.sources = [source];
    return source;
  }
  function routed() {
    scenario.focusNodes = ["c"];
    const route: Route = {
      id: "r",
      label: "Public request",
      edges: ["ab", "bc"],
      evidence: ["ev"],
    };
    scenario.routes = [route];
    return route;
  }
  function addNode(id: string) {
    model.nodes.push({ id, title: id, x: 0, y: 0, w: 20, h: 20 });
  }
  function addEdge(id: string) {
    const edge = {
      id,
      from: id[0]!,
      to: id[1]!,
      label: id,
      points: [
        [0, 0],
        [20, 0],
      ],
      labelX: 0,
      labelY: 0,
    };
    model.edges.push(edge);
    return edge;
  }
  function valid(assessment = quote) {
    prepareExplorer(
      Buffer.from(JSON.stringify(model)),
      Buffer.from(assessment),
    );
  }
  function invalid(error: string, assessment = quote) {
    expect(() => valid(assessment)).toThrow(error);
  }
  return {
    model,
    scenario,
    control,
    effect,
    marker,
    evidence,
    origin,
    routed,
    addEdge,
    addNode,
    valid,
    invalid,
  };
}

function files(folder: string, model: string, assessment: string | Buffer) {
  const modelPath = join(folder, "model's graph.json");
  const assessmentPath = join(folder, "assessment file.md");
  const output = join(folder, "standalone explorer.html");
  writeFileSync(modelPath, model);
  writeFileSync(assessmentPath, assessment);
  return { modelPath, assessmentPath, output };
}

type Options = {
  error?: string;
  existing?: string;
  bom?: boolean;
  warnings?: string[];
  alias?: {
    target: "model" | "assessment";
    kind: "direct" | "hardlink" | "symlink";
  };
};
function build(
  model: unknown,
  assessment: string | Buffer = quote,
  options: Options = {},
) {
  const root = mkdtempSync(join(tmpdir(), "explorer test "));
  try {
    const source = (options.bom ? "\ufeff" : "") + JSON.stringify(model);
    let { modelPath, assessmentPath, output } = files(root, source, assessment);
    if (options.existing !== undefined) writeFileSync(output, options.existing);
    if (options.alias) {
      const target =
        options.alias.target === "model" ? modelPath : assessmentPath;
      if (options.alias.kind === "direct") output = target;
      if (options.alias.kind === "hardlink") linkSync(target, output);
      if (options.alias.kind === "symlink") symlinkSync(target, output);
    }
    const previous = existsSync(output) ? readFileSync(output) : undefined;
    const result = spawnSync(
      node,
      [
        helper,
        "build-explorer",
        modelPath,
        "--assessment",
        assessmentPath,
        "--output",
        output,
      ],
      { cwd: root, encoding: "utf8" },
    );
    expect(readFileSync(modelPath, "utf8")).toBe(source);
    expect(readFileSync(assessmentPath)).toEqual(Buffer.from(assessment));
    if (options.error) {
      expect(result.status).toBe(2);
      expect(result.stderr).toStartWith("Build error: ");
      expect(result.stderr).toContain(options.error);
      expect(result.stdout).toBe("");
      expect(existsSync(output) ? readFileSync(output) : undefined).toEqual(
        previous,
      );
      return "";
    }
    expect(result.stderr).toBe("");
    expect(result.status).toBe(0);
    const warnings = (options.warnings ?? []).map(
      (s) => "Connector warning: " + s,
    );
    expect(result.stdout.trimEnd().split(/\r?\n/)).toEqual([
      "Built " + output + " (3 nodes, 1 scenarios)",
      ...warnings,
    ]);
    return readFileSync(output, "utf8");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

function embedded(html: string) {
  const scripts: string[] = [],
    styles: string[] = [];
  const data: Record<string, string[]> = {};
  let current: string[];
  new HTMLRewriter()
    .on("script,style", {
      element(el) {
        if (el.tagName === "style") current = styles;
        else {
          expect(el.hasAttribute("src")).toBe(false);
          if (el.getAttribute("type")?.toLowerCase() === "application/json")
            current = data[el.getAttribute("id")!] ??= [];
          else current = scripts;
        }
        current.push("");
      },
      text(t) {
        current[current.length - 1] += t.text;
      },
    })
    .transform(html);
  function read(key: string): unknown {
    expect(data[key]).toHaveLength(1);
    return JSON.parse(data[key]![0]!);
  }
  return {
    model: read("model-data"),
    assessment: read("assessment-data"),
    scripts,
    styles,
  };
}

test("current and legacy models allow optional captions and descriptive controls", () => {
  const { model, control, valid } = fixture();
  valid();
  Object.assign(model.nodes[0]!, { subtitle: null });
  Object.assign(model.edges[0]!, { label: null });
  valid();
  control.effect = undefined;
  valid();
});

test("required collections distinguish missing from empty and preserve previous output", () => {
  const { model, valid } = fixture();
  model.edges = [];
  model.scenarios = [];
  model.evidence = [];
  valid();
  for (const key of ["nodes", "edges", "scenarios", "evidence"])
    build({ ...model, [key]: undefined }, quote, {
      error: key + " must be a list",
      existing: "<html>Previous explorer</html>",
    });
});

test("metadata contains label and value strings", () => {
  const { model, valid, invalid } = fixture();
  for (const value of [
    { fidelity: "simple" },
    null,
    "simple",
    [null],
    [{ label: "Scope" }],
    [{ label: "Scope", value: 1 }],
  ]) {
    model.metadata = value;
    invalid("metadata");
  }
  for (const value of [
    [],
    [
      { label: "Fidelity", value: "simple" },
      { label: "Scope", value: "Selected path" },
    ],
  ]) {
    model.metadata = value;
    valid();
  }
});

type Mutation = [
  (f: ReturnType<typeof fixture>) => object,
  string,
  unknown,
  string,
];
function rejectFields(cases: Mutation[]) {
  for (const [select, key, value, message] of cases) {
    const f = fixture();
    Object.assign(select(f), { [key]: value });
    f.invalid(message);
  }
}

test("rejects unrenderable fields before writing HTML", () => {
  const firstNode = (f: ReturnType<typeof fixture>) => f.model.nodes[0]!;
  rejectFields([
    [
      (f) => f.model,
      "metadata",
      { fidelity: "simple" },
      "metadata must be an array",
    ],
    [firstNode, "title", undefined, "a.title must be a string"],
    [
      (f) => f.model,
      "regions",
      [{ id: "boundary", x: 0, y: 0, w: 600, h: 200 }],
      "boundary.title must be a string",
    ],
    [firstNode, "subtitle", { text: "Caller" }, "a.subtitle must be a string"],
    [
      (f) => f.model.edges[0]!,
      "label",
      { text: "Request" },
      "ab.label must be a string",
    ],
    [
      firstNode,
      "evidence",
      { ev: true },
      "evidence must be an array of string IDs",
    ],
    [
      (f) => f.scenario,
      "evidence",
      { ev: true },
      "evidence must be an array of string IDs",
    ],
    [
      (f) => f.control,
      "evidence",
      { ev: true },
      "evidence must be an array of string IDs",
    ],
    [
      (f) => f.scenario,
      "affectedNodes",
      "ab",
      "affectedNodes must be an array of string IDs",
    ],
    [
      (f) => f.scenario,
      "affectedEdges",
      { ab: true },
      "affectedEdges must be an array of string IDs",
    ],
    [(f) => f.control, "nodes", "ab", "nodes must be an array of string IDs"],
    [
      (f) => f.control,
      "edges",
      ["ab", null],
      "edges must be an array of string IDs",
    ],
  ]);
  const { model } = fixture();
  Object.assign(model.nodes[0]!, { title: null });
  build(model, quote, { error: "a.title must be a string" });
});

for (const target of ["model", "assessment"] as const) {
  for (const kind of ["direct", "symlink", "hardlink"] as const) {
    test("refuses " + kind + " output alias of " + target, () => {
      try {
        build(fixture().model, quote, {
          alias: { target, kind },
          error: "output must not overwrite",
        });
      } catch (error) {
        const fs = error as NodeJS.ErrnoException;
        if (
          process.platform === "win32" &&
          fs.syscall === "symlink" &&
          fs.code === "EPERM"
        )
          return;
        throw error;
      }
    });
  }
}

test("overview edges require unique resolved IDs", () => {
  const { model, valid, invalid } = fixture();
  for (const value of [["ab"], []]) {
    model.overviewEdges = value;
    valid();
  }
  for (const value of [["ab", "ab"], ["missing"], "ab", [null]]) {
    model.overviewEdges = value;
    invalid("overviewEdges");
  }
});

test("checks evidence, topology and marker boundaries", () => {
  rejectFields([
    [
      (f) => f.evidence,
      "quote",
      "policy allows this caller",
      "quotation is not exact",
    ],
    [(f) => f.evidence, "quote", "\ud800", "quotation is not exact"],
    [(f) => f.scenario.steps[0]!, "to", "c", "step edge does not connect"],
    [(f) => f.effect, "step", 2, "must match"],
    [(f) => f.effect, "edge", "missing", "unresolved effect edge"],
    [(f) => f.effect, "marker", null, "blocking needs a step and marker"],
    [(f) => f.effect, "marker", [], "marker must be an object"],
    [(f) => f.marker, "x", -1, "marker label must fit"],
    [(f) => f.marker, "x", 561, "marker label must fit"],
    [(f) => f.marker, "y", -1, "marker label must fit"],
    [(f) => f.marker, "y", 429, "marker label must fit"],
  ]);
  for (const key of ["nodes", "edges", "scenarios", "evidence"] as const) {
    const { model, invalid } = fixture();
    Object.assign(model, { [key]: [...model[key], model[key][0]] });
    invalid("duplicate IDs");
  }
  const { marker, effect, valid } = fixture();
  Object.assign(marker, { x: 0, y: 0 });
  valid();
  Object.assign(marker, { x: 560, y: 428 });
  valid();
  effect.outcome = "detects";
  effect.marker = null;
  valid();
});

test("unverified effects cannot block", () => {
  const { effect, valid, invalid } = fixture();
  effect.basis = "unverified";
  invalid("unverified effect cannot block");
  effect.outcome = "unknown";
  valid();
});
test("proposals require hypothetical basis", () => {
  const { effect, control, invalid } = fixture();
  control.kind = "proposed";
  effect.basis = "verified";
  invalid("hypothetical");
});
test("effects require evidence", () => {
  const { control, invalid } = fixture();
  control.evidence = [];
  invalid("require assessment evidence");
});
test("evidence paths must be strings present in the quotation", () => {
  const { evidence, valid, invalid } = fixture();
  for (const value of [
    "policy",
    { policy: true },
    null,
    [1],
    ["policy", null],
  ]) {
    evidence.paths = value;
    invalid("paths must be an array of strings");
  }
  for (const value of [[], ["policy"], ["policy", "caller"], undefined]) {
    evidence.paths = value;
    valid();
  }
  evidence.paths = ["not quoted"];
  invalid("cited path not present");
});
test("disconnected steps cannot hide an independent branch", () => {
  const { scenario, invalid } = fixture();
  scenario.steps[1] = scenario.steps[0]!;
  invalid("continuous ordered path");
});
test("a repeated edge cannot hide an earlier traversal", () => {
  const { scenario, addEdge, invalid } = fixture();
  addEdge("ba");
  scenario.steps = [
    scenario.steps[0]!,
    { from: "b", to: "a", edge: "ba" },
    scenario.steps[0]!,
  ];
  invalid("cannot reuse an edge");
});
test("routes preserve all intermediaries", () => {
  const { routed, valid, invalid } = fixture();
  const route = routed();
  valid();
  route.edges = ["bc", "ab"];
  invalid("disconnected route");
});
test("routes must contain the controlled transition", () => {
  const { routed, invalid } = fixture();
  routed().edges = ["bc"];
  invalid("steps in order");
});
test("routes require evidence and explicit focus", () => {
  const { scenario, routed, invalid } = fixture();
  const route = routed();
  scenario.focusNodes = undefined;
  invalid("explicit focusNodes");
  scenario.focusNodes = [];
  route.evidence = [];
  invalid("route requires assessment evidence");
});
test("rejects an unattached dependency", () => {
  const { routed, addNode, addEdge, invalid } = fixture();
  addNode("x");
  addNode("y");
  addEdge("xy");
  routed().branches = [{ edges: ["xy"], evidence: ["ev"] }];
  invalid("unattached");
});

test("a prerequisite branch identifies its decision", () => {
  const { effect, routed, addNode, addEdge, valid, invalid } = fixture();
  addNode("d");
  const edge = addEdge("bd");
  effect.arrival = true;
  const branch: Branch = { edges: ["bd"], evidence: ["ev"], beforeStep: 1 };
  routed().branches = [branch];
  valid();
  for (const value of [0, 3, true, "1"]) {
    branch.beforeStep = value;
    invalid("one-based scenario step");
  }
  branch.beforeStep = 2;
  valid();
  edge.from = "c";
  branch.beforeStep = 1;
  invalid("at or before its decision");
});

test("prerequisites at the destination require arrival", () => {
  const { scenario, routed, control, effect, valid, invalid } = fixture();
  scenario.steps.pop();
  const route = routed();
  route.edges = ["ab"];
  route.branches = [{ edges: ["bc"], evidence: ["ev"], beforeStep: 1 }];
  for (const kind of ["existing", "proposed"]) {
    control.kind = kind;
    effect.basis = kind === "existing" ? "declared" : "hypothetical";
    for (const arrival of [undefined, false, true]) {
      effect.arrival = arrival;
      if (arrival) valid();
      else invalid("destination requires arrival:true");
    }
  }
});

test("prerequisite arrival checks honor control scope", () => {
  const { routed, scenario, origin, control, valid, invalid } = fixture();
  scenario.steps.pop();
  const route = routed();
  route.edges = ["ab"];
  scenario.routes!.push({
    ...route,
    id: "other",
    branches: [{ edges: ["bc"], evidence: ["ev"], beforeStep: 1 }],
  });
  const source = origin();
  source.routeIds = ["r"];
  scenario.sources!.push({ ...source, id: "second", routeIds: ["other"] });
  scenario.sourceMode = "alternatives";
  control.sourceIds = ["origin"];
  valid();
  control.sourceIds = ["second"];
  invalid("destination requires arrival:true");
  control.routeIds = ["r"];
  valid();
});

test("a later branch requires one unambiguous step", () => {
  const { routed, addNode, addEdge, valid, invalid } = fixture();
  addNode("d");
  addEdge("bd");
  const branch: Branch = { edges: ["bd"], evidence: ["ev"], afterStep: 2 };
  routed().branches = [branch];
  valid();
  for (const value of [0, 3, true, "1"]) {
    branch.afterStep = value;
    invalid("afterStep must be a one-based");
  }
  branch.afterStep = 1;
  branch.beforeStep = 1;
  invalid("cannot have both");
});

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
  build(model, quote, {
    warnings: [
      "ab: diagonal source leg meets an axis-aligned segment. Check the adjacent bend.",
      "ab: diagonal destination leg meets an axis-aligned segment. Check the adjacent bend.",
      "bc: enters node c. Route outside its box.",
    ],
  });
  ab.points = [
    [100, 100],
    [200, 160],
  ];
  Object.assign(model.nodes[2]!, { x: 0, y: 200 });
  bc.points = [
    [200, 100],
    [100, 200],
  ];
  build(model);
});
test("block traffic and arrival are compatible", () => {
  const { scenario, effect, valid, invalid } = fixture();
  effect.arrival = true;
  valid();
  effect.arrival = "yes";
  invalid("arrival must be a boolean");
  effect.arrival = true;
  effect.traffic = "continues";
  invalid("arrival must be a boolean");
  delete effect.arrival;
  delete effect.step;
  delete effect.edge;
  delete effect.marker;
  scenario.steps = [];
  valid();
  effect.traffic = "maybe";
  invalid("traffic must be stops or continues");
  effect.traffic = "continues";
  effect.outcome = "limits";
  invalid("traffic must be stops or continues");
});

test("HTML embeds the model, assessment and all standalone assets", () => {
  const { effect, model } = fixture();
  effect.traffic = "continues";
  const html = build(model);
  const asset = (file: string) =>
    readFileSync(join(PLUGIN_ROOT, assetPath, file), "utf8").trim();
  const expected = [
    "control-effects.js",
    "route-paths.js",
    "source-roles.js",
    "svg-layout.js",
    "explorer.js",
  ].map(asset);
  for (const space of ["", " \t\n"]) {
    const data = embedded(
      html.replace(/<\/(script|style)>/g, "</$1" + space + ">"),
    );
    expect(data.scripts.map((code) => code.trim())).toEqual(expected);
    expect(data.styles.map((code) => code.trim())).toEqual([
      asset("explorer.css"),
    ]);
    expect(data.model).toEqual(JSON.parse(JSON.stringify(model)));
    expect(data.assessment).toBe(quote);
  }
});

test("escapes HTML delimiters and substitutes template tokens only once", () => {
  const { model, evidence } = fixture();
  const tokens =
    "__MODEL_JSON__ __ASSESSMENT_JSON__ __EXPLORER_JS__ __EXPLORER_CSS__";
  const assessment =
    "\ufeff" +
    quote +
    "\n" +
    tokens +
    "\n</script><script>unsafe()</script> & café";
  model.title = tokens;
  model.overviewEdges = ["ab"];
  model.metadata = [{ label: "Scope", value: "Quoted tokens" }];
  model.assessmentSha256 = digest(assessment);
  evidence.quote = assessment;
  const html = build(model, assessment, { bom: true });
  const data = embedded(html);
  expect(data.model).toEqual(JSON.parse(JSON.stringify(model)));
  expect(data.assessment).toBe(assessment);
  expect(html).not.toContain("</script><script>unsafe()</script>");
  expect(html).toContain("\\u003c/script\\u003e");
  expect(html).toContain("\\u0026 café");
});

test("hashes and ranged quotes preserve exact assessment line endings", () => {
  const { model, evidence, invalid } = fixture();
  for (const newline of ["\n", "\r\n", "\r"]) {
    evidence.quote = quote + newline + "Details: 日本語";
    const assessment =
      "Context: café\v\f\x1c\x1d\x1e\x85\u2028\u2029continued" +
      newline +
      evidence.quote +
      newline;
    evidence.startLine = 2;
    evidence.endLine = 3;
    model.assessmentSha256 = digest(assessment);
    expect(embedded(build(model, assessment)).assessment).toBe(assessment);
    evidence.endLine = 2;
    invalid("quotation outside stated range", assessment);
    evidence.startLine = 10;
    evidence.endLine = 11;
    invalid("invalid assessment line range", assessment);
  }
});

test("reports invalid UTF-8 before checking quotes", () => {
  build(
    fixture().model,
    Buffer.concat([Buffer.from("x".repeat(8192)), Buffer.from([255])]),
    { error: "byte 0xff in position 8192" },
  );
});

test("hash check rejects newline normalization", () => {
  const { model, invalid } = fixture();
  model.assessmentSha256 = digest(quote + "\n");
  invalid("Assessment SHA256 mismatch", quote + "\r\n");
});

test("effect edge must occur in the intersection of source and route scopes", () => {
  const { scenario, control, effect, routed, origin, valid, invalid } =
    fixture();
  const other = { ...routed(), id: "other" };
  scenario.routes!.push(other);
  effect.traffic = "continues";
  valid();
  scenario.steps = [];
  other.edges = ["bc"];
  const source = origin();
  source.routeIds = ["r"];
  scenario.sources!.push({ ...source, id: "second", routeIds: ["other"] });
  scenario.sourceMode = "alternatives";
  delete effect.step;
  for (const [sourceIds, routeIds, allowed] of [
    [undefined, undefined, false],
    [["origin"], undefined, true],
    [["second"], undefined, false],
    [undefined, ["r"], true],
    [undefined, ["other"], false],
    [["origin"], ["r", "other"], true],
    [["origin", "second"], ["r"], true],
    [["origin", "second"], ["other"], false],
  ] as const) {
    Object.assign(control, { sourceIds, routeIds });
    if (allowed) valid();
    else invalid("each applicable route");
  }
  control.routeIds = undefined;
  control.sourceIds = ["origin"];
  delete source.routeIds;
  invalid("each applicable route");
  delete effect.traffic;
  effect.outcome = "detects";
  invalid("each applicable route");
  control.routeIds = ["r"];
  valid();
});

test.each([
  ["existing", "declared"],
  ["proposed", "hypothetical"],
])(
  "a revisited destination requires arrival for its %s control",
  (kind, basis) => {
    const {
      scenario,
      routed,
      control,
      effect,
      addNode,
      addEdge,
      valid,
      invalid,
    } = fixture();
    control.kind = kind;
    effect.basis = basis;
    addNode("d");
    addEdge("cb");
    addEdge("bd");
    scenario.steps = [scenario.steps[1]!, { from: "c", to: "b", edge: "cb" }];
    const route = routed();
    route.edges = ["ab", "bc", "cb"];
    route.branches = [{ edges: ["bd"], evidence: ["ev"], beforeStep: 2 }];
    effect.edge = "bc";
    valid();
    effect.step = 2;
    effect.edge = "cb";
    effect.arrival = false;
    invalid("destination requires arrival:true");
    effect.arrival = true;
    valid();
  },
);

test("a route may bridge conceptual steps", () => {
  const { scenario, effect, routed, addEdge, valid } = fixture();
  addEdge("ba");
  addEdge("ac");
  scenario.steps[1] = { from: "a", to: "c", edge: "ac" };
  routed().edges = ["ab", "ba", "ac"];
  effect.step = 2;
  effect.edge = "ac";
  valid();
});

test("an unmapped source node is explicit", () => {
  const { origin, valid, invalid } = fixture();
  const source = origin();
  source.node = null;
  valid();
  source.node = "listener-that-is-not-present";
  invalid("source node");
});

test("a source requires evidence and starting authority", () => {
  const { origin, invalid } = fixture();
  const source = origin();
  source.evidence = [];
  invalid("source role requires assessment evidence");
  source.evidence = ["ev"];
  source.authority = "";
  invalid("requires authority");
});

test("source basis and role are explicit", () => {
  const { origin, invalid } = fixture();
  const source = origin();
  source.basis = "inferred-safe";
  invalid("explicit basis");
  source.basis = "unknown";
  source.kind = "authenticated-therefore-benign";
  invalid("invalid source role");
});

test("sources cannot leak to unrelated routes", () => {
  const { routed, origin, valid, invalid } = fixture();
  routed();
  const source = origin();
  source.routeIds = ["r"];
  valid();
  source.routeIds = ["other-scenario-route"];
  invalid("source routeIds");
});

test("authorized users need an actor node", () => {
  const { model, valid, invalid } = fixture();
  Object.assign(model, {
    participants: [
      {
        id: "user",
        node: "b",
        kind: "authorized-user",
        label: "Operator",
        description: "Normal use.",
        evidence: ["ev"],
      },
    ],
  });
  invalid("authorized user needs an actor");
  Object.assign(model.nodes[1]!, { kind: "actor" });
  valid();
});

test("multiple sources require an explicit mode", () => {
  const { origin, scenario, valid, invalid } = fixture();
  const source = origin();
  scenario.sources!.push({ ...source, id: "other" });
  invalid("explicit sourceMode");
  scenario.sourceMode = "alternatives";
  valid();
});

test("source relationship overrides require unordered alternatives", () => {
  const { origin, scenario, valid, invalid } = fixture();
  const source = origin();
  scenario.sourceMode = "alternatives";
  source.relatedNodes = [];
  source.relatedEdges = [];
  invalid("unordered views");
  scenario.steps = [];
  scenario.controls = [];
  valid();
  source.relatedNodes = ["missing"];
  invalid("unique resolved");
  source.relatedNodes = ["a", "a"];
  invalid("unique resolved");
  source.relatedNodes = ["a"];
  source.relatedEdges = ["missing"];
  invalid("unique resolved");
  source.relatedEdges = ["ab"];
  valid();
  scenario.sourceMode = "combined";
  invalid("unordered views");
  scenario.sourceMode = "alternatives";
  scenario.focusNodes = [];
  scenario.routes = [
    { id: "r", label: "Flow", edges: ["ab"], evidence: ["ev"] },
  ];
  invalid("without routes");
});

test("unordered effects honor each source relationship override", () => {
  const { scenario, origin, control, effect, valid, invalid } = fixture();
  const second = { ...origin(), id: "second", node: "b" };
  scenario.sources!.push(second);
  scenario.sourceMode = "alternatives";
  scenario.steps = [];
  delete effect.step;
  for (const [
    affectedEdges,
    relatedEdges,
    sourceIds,
    edge,
    outcome,
    allowed,
  ] of [
    [["ab"], ["bc"], ["second"], "ab", "blocks", false],
    [[], ["bc"], ["second"], "bc", "detects", true],
    [["ab"], [], ["second"], "ab", "blocks", false],
    [["ab"], undefined, ["second"], "ab", "blocks", true],
    [["ab"], ["bc"], undefined, "ab", "blocks", false],
    [["ab", "bc"], ["bc"], undefined, "bc", "detects", true],
  ] as const) {
    scenario.affectedEdges = [...affectedEdges];
    second.relatedEdges = relatedEdges && [...relatedEdges];
    control.sourceIds = sourceIds;
    Object.assign(effect, {
      edge,
      outcome,
      traffic: outcome === "blocks" ? "continues" : undefined,
    });
    if (allowed) valid();
    else invalid("effect edge");
  }
});

test("control scope requires resolved nonempty unique IDs", () => {
  const { scenario, origin, routed, control, valid, invalid } = fixture();
  origin();
  routed();
  scenario.sourceMode = "alternatives";
  control.sourceIds = ["origin"];
  control.routeIds = ["r"];
  valid();
  for (const [field, value] of [
    ["sourceIds", "origin"],
    ["routeIds", "r"],
  ] as const) {
    for (const invalidIds of [[], ["missing"], [value, value], "not-array"]) {
      control[field] = invalidIds;
      invalid("nonempty unique resolved");
    }
    control[field] = [value];
  }
  scenario.sourceMode = "combined";
  invalid("combined semantics");
  control.sourceIds = undefined;
  valid();
});

test("validates numeric JSON tokens before building the explorer", () => {
  const model = JSON.stringify(fixture().model);
  for (const [field, token, error] of [
    ['"step":1', '"step":1.0', "effect.step must be a one-based"],
    ['"width":800', '"width":1e400', "canvas.width: finite number"],
    ['"width":800', '"width":true', "canvas.width: finite number"],
  ] as const)
    expect(() =>
      prepareExplorer(
        Buffer.from(model.replace(field, token)),
        Buffer.from(quote),
      ),
    ).toThrow(error);
});

test("installed build-explorer skill command works with Python unavailable", async () => {
  const root = mkdtempSync(join(tmpdir(), "installed explorer "));
  try {
    const { model } = fixture();
    const { modelPath, assessmentPath } = files(
      root,
      JSON.stringify(model),
      quote,
    );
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
      const data = embedded(readFileSync(output, "utf8"));
      expect(data.model).toEqual(JSON.parse(JSON.stringify(model)));
      expect(data.assessment).toBe(quote);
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
          "<explorer.html>":
            output + '" & echo unexpected > escaped.txt & rem "',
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
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("only the validated values for duplicate keys are embedded, with large integers intact", () => {
  const model = JSON.stringify(fixture().model).replace(
    '"title":',
    '"title":"discarded draft","revision":9007199254740993,"title":',
  );
  const { modelJson } = prepareExplorer(Buffer.from(model), Buffer.from(quote));
  expect(modelJson).not.toContain("discarded draft");
  expect(modelJson).toContain("9007199254740993");
});

test("citations cannot match half of an astral character", () => {
  const { evidence, invalid } = fixture();
  evidence.quote = "\ud83d";
  invalid("quotation is not exact", "😀");
  evidence.quote = "😀";
  evidence.paths = ["\ud83d"];
  invalid("cited path not present", "😀");
});

test("mixed line endings and a final unterminated line count toward the citation", () => {
  const { model, evidence, valid, invalid } = fixture();
  evidence.quote = quote + "\rDetails: 日本語\nEnd";
  const assessment =
    "Context: café\v\f\x1c\x1d\x1e\x85\u2028\u2029continued\r\n" +
    evidence.quote;
  Object.assign(evidence, {
    startLine: 2,
    endLine: 4,
    paths: ["policy", "日本語"],
  });
  model.assessmentSha256 = digest(assessment);
  valid(assessment);
  invalid("Assessment SHA256 mismatch", assessment.replace("\r\n", "\n"));
  evidence.endLine = 3;
  invalid("quotation outside stated range", assessment);
  evidence.startLine = 10;
  evidence.endLine = 12;
  invalid("invalid assessment line range", assessment);
});

test("evidence requires integer tokens for both line bounds", () => {
  const { model, evidence, valid } = fixture();
  Object.assign(evidence, { startLine: 1, endLine: 1 });
  valid();
  for (const [start, end] of [
    ["true", "true"],
    ["true", "1"],
    ["1", "true"],
    ["false", "1"],
    ["0", "0"],
    ["1", "1.0"],
  ]) {
    const text = JSON.stringify(model)
      .replace('"startLine":1', '"startLine":' + start)
      .replace('"endLine":1', '"endLine":' + end);
    expect(() =>
      prepareExplorer(Buffer.from(text), Buffer.from(quote)),
    ).toThrow("invalid assessment line range");
  }
});

test("nonstopping effects can omit a sequence", () => {
  const { scenario, effect, valid } = fixture();
  scenario.steps = [];
  delete effect.step;
  delete effect.edge;
  delete effect.marker;
  effect.outcome = "unknown";
  effect.basis = "unverified";
  valid();
  effect.outcome = "detects";
  effect.basis = "declared";
  effect.marker = null;
  valid();
});

test("metadata validation preserves an earlier explorer", () => {
  const { model } = fixture();
  model.metadata = { fidelity: "simple" };
  build(model, quote, {
    error: "metadata must be an array",
    existing: "previous",
  });
});

test("legacy control IDs distinguish strings and compare numeric values across JSON token types", () => {
  const { model, scenario, control } = fixture();
  scenario.controls.push({ ...control, id: "c2" });
  const template = JSON.stringify(model);
  const check = (first: string, second: string) =>
    prepareExplorer(
      Buffer.from(
        template
          .replace('"id":"c1"', '"id":' + first)
          .replace('"id":"c2"', '"id":' + second),
      ),
      Buffer.from(quote),
    );
  for (const [a, b] of [
    ["1", "1.0"],
    ["true", "1e0"],
    ["false", "0"],
  ] as const)
    expect(() => check(a, b)).toThrow("duplicate control ID");
  check("1", '"1"');
  check("1", "1.5");
  check("9007199254740993", "9007199254740992.0");
});
