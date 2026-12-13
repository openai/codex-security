import { afterEach, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { hash } from "node:crypto";
import {
  cpSync,
  existsSync,
  linkSync,
  renameSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  addSecondStep,
  rendererFiles,
  scopeFixture,
  explorerInputs,
} from "../../../plugins/codex-security/tests/threat-model-visualize/build-explorer.mjs";
import { fixture as browserFixture } from "../../../plugins/codex-security/tests/threat-model-visualize/browser/fixture.mjs";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { useTestPython } from "./support/python.js";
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
const python = useTestPython();
const roots = createTemporaryDirectoriesSync();
afterEach(roots.cleanup);

function prepare(json: string, assessment = quote) {
  return prepareExplorer(Buffer.from(json), Buffer.from(assessment));
}

function step(edge: string) {
  return { edge, from: edge[0], to: edge[1] };
}

function fixture(assessment = quote, ...extraEdges: string[]) {
  const graph = scopeFixture(assessment);
  const { model, scenario, control, edge } = graph;
  const node = model.nodes[0]!;
  model.scenarios = [scenario];
  Object.assign(control, { sourceIds: undefined, routeIds: undefined });
  addSecondStep(model, scenario);
  model.nodes.push({ ...node, id: "d", title: "d", x: 600 });
  for (const id of extraEdges)
    model.edges.push({ ...edge, id, from: id[0]!, to: id[1]! });
  function edit(record: object, fields: object, error?: string) {
    Object.assign(record, fields);
    const validate = () => prepare(JSON.stringify(model), assessment);
    if (error) expect(validate).toThrow(error);
    else validate();
  }
  const { effect } = control;
  return {
    ...graph,
    node,
    canvas: model.canvas,
    effect,
    marker: effect.marker,
    edit,
  };
}

test.each(["nodes", "edges", "scenarios", "evidence"] as const)(
  "%s must be present even with no scenarios and must have unique IDs",
  (field) => {
    const { model, edit } = fixture();
    const list = model[field];
    edit(model, { [field]: [...list, list[0]] }, "duplicate IDs");
    edit(model, { [field]: list, edges: [], scenarios: [], evidence: [] });
    edit(model, { [field]: undefined }, field + " must be a list");
  },
);

// Apply each change to a fresh, valid model so a failure identifies one rule.
function fieldCases(
  record: Exclude<keyof ReturnType<typeof fixture>, "edit" | "assessment">,
  cases: [fields: object, error?: string][],
) {
  for (const [fields, error] of cases) {
    const action = error ? "rejects" : "accepts";
    test(`${action} ${record} ${Bun.inspect(fields, { compact: true })}`, () => {
      const view = fixture(quote, "da", "cd");
      view.edit(view[record], fields, error);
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
  [{ x: 520, y: 328 }],
  [{ x: -1, y: 0 }, "marker label must fit"],
  [{ x: 521, y: 0 }, "marker label must fit"],
  [{ x: 0, y: -1 }, "marker label must fit"],
  [{ x: 0, y: 329 }, "marker label must fit"],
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
  [{ routeIds: ["absent"] }, "source routeIds"],
]);

test("legacy captions and control effects are optional", () => {
  const { scenario, node, edge, control, edit } = fixture();
  edit(scenario, {
    routes: undefined,
    focusNodes: undefined,
    sources: undefined,
    sourceMode: undefined,
  });
  edit(node, { subtitle: null });
  edit(edge, { label: undefined });
  edit(edge, { label: null });
  edit(control, { effect: undefined });
});

test("a proposed effect must be hypothetical", () => {
  const { control, effect, edit } = fixture();
  control.kind = "proposed";
  edit(effect, { basis: "verified" }, "hypothetical");
});

test.each([
  { outcome: "unknown", basis: "unverified" },
  { outcome: "detects", marker: null },
  { outcome: "blocks", traffic: "continues" },
])("nonstopping effect %j accepts an empty sequence", (change) => {
  const { scenario, effect, edit } = fixture();
  scenario.routes = [];
  edit(effect, change);
  scenario.steps = [];
  edit(effect, {
    step: undefined,
    edge: undefined,
    marker: undefined,
    ...change,
  });
});

test("a route can bridge disconnected steps while each traversal needs a distinct edge", () => {
  const { scenario, path, effect, edit } = fixture(quote, "ba", "ac");
  scenario.routes = [];
  const steps = (...edges: string[]) => ({ steps: edges.map(step) });
  edit(scenario, steps("ab", "ab"), "continuous ordered path");
  edit(scenario, steps("ab", "ba", "ab"), "cannot reuse an edge");
  edit(scenario, steps("ab", "ac"), "continuous ordered path");
  path.edges = ["ab", "ba", "ac"];
  edit(scenario, { routes: [path] });
  edit(effect, { step: 2, edge: "ac" });
});

function branchAtDestination() {
  const view = fixture(quote, "bd", "cb");
  const branch = { edges: ["bd"], evidence: ["ev"] };
  Object.assign(view.other, { branches: [branch] });
  return { ...view, branch };
}

test.each(["beforeStep", "afterStep"])(
  "%s identifies one branch decision",
  (field) => {
    const { branch, edit } = branchAtDestination();
    edit(branch, { [field]: 2 });
    for (const value of [0, 3, true, "1"])
      edit(branch, { [field]: value }, field + " must be a one-based");
    edit(branch, { beforeStep: 1, afterStep: 2 }, "cannot have both");
  },
);

const requiresArrival = "destination requires arrival:true";
test.each([
  ["existing", "declared"],
  ["proposed", "hypothetical"],
])(
  "a stopping %s control needs receipt at the destination even on a revisit",
  (kind, basis) => {
    const { other, branch, scenario, control, effect, edit } =
      branchAtDestination();
    control.kind = kind;
    effect.basis = basis;
    Object.assign(branch, { beforeStep: 1 });
    function checkArrival() {
      edit(effect, { arrival: undefined }, requiresArrival);
      edit(effect, { arrival: false }, requiresArrival);
      edit(effect, { arrival: true });
    }
    checkArrival();
    scenario.routes = [other];
    other.edges.push("cb");
    Object.assign(scenario, { steps: ["bc", "cb"].map(step) });
    Object.assign(branch, { beforeStep: 2 });
    edit(effect, { edge: "bc", arrival: undefined });
    Object.assign(effect, { edge: "cb", step: 2 });
    checkArrival();
  },
);

const firstSource = ["one"],
  secondSource = ["two"],
  allSources = ["one", "two"];
const mainRoute = ["r"],
  otherRoute = ["other"],
  allRoutes = ["r", "other"];

test("arrival checks apply only to reachable decisions", () => {
  const { sender, second, branch, control, edit } = branchAtDestination();
  Object.assign(branch, { beforeStep: 1 });
  Object.assign(sender, { routeIds: mainRoute });
  Object.assign(second, { routeIds: otherRoute });
  edit(control, { sourceIds: firstSource });
  edit(control, { sourceIds: secondSource }, requiresArrival);
  const mismatch = "sourceIds and routeIds must share a route";
  edit(control, { routeIds: mainRoute }, mismatch);
  edit(control, { effect: undefined }, mismatch);
  edit(control, { sourceIds: allSources });
});

test("the effect edge must occur on every route in the control's source and route scope", () => {
  const { scenario, other, sender, second, control, effect, edit } = fixture();
  const error = "each applicable route";
  edit(effect, { traffic: "continues" });
  scenario.steps = [];
  other.edges = ["bc"];
  Object.assign(sender, { routeIds: mainRoute });
  Object.assign(second, { routeIds: otherRoute });
  edit(effect, { step: undefined }, error);
  for (const [sourceIds, routeIds, expected] of [
    [secondSource, undefined, error],
    [undefined, mainRoute],
    [undefined, otherRoute, error],
    [firstSource, allRoutes],
    [allSources, allRoutes, error],
    [allSources, mainRoute],
    [allSources, otherRoute, error],
    [firstSource, undefined],
  ] as const)
    edit(control, { sourceIds, routeIds }, expected);
  edit(sender, { routeIds: undefined }, error);
  edit(effect, { outcome: "detects", traffic: undefined }, error);
  edit(control, { routeIds: mainRoute });
});

test("control scopes require unique resolved IDs and source scopes require alternatives", () => {
  const { scenario, control, edit } = fixture();
  for (const [field, id] of Object.entries({
    sourceIds: "one",
    routeIds: "r",
  })) {
    for (const ids of [[], ["missing"], [id, id], id])
      edit(
        control,
        { [field]: ids },
        field + " must contain nonempty unique resolved",
      );
    edit(control, { [field]: [id] });
  }
  edit(scenario, { sourceMode: "combined" }, "combined semantics");
  edit(control, { sourceIds: undefined });
});

test("authorized users need an actor node even when the source is unmapped", () => {
  const { model, sender, edit } = fixture();
  edit(sender, { node: null });
  const user = {
    ...sender,
    id: "operator",
    kind: "authorized-user",
    node: "b",
  };
  edit(model, { participants: [user] }, "authorized user needs an actor");
  edit(model.nodes[1]!, { kind: "actor" });
});

test("relationship overrides need unordered alternative sources", () => {
  const { scenario, path, sender, edit } = fixture();
  scenario.routes = [];
  edit(scenario, { sourceMode: undefined }, "explicit sourceMode");
  edit(scenario, { sourceMode: "alternatives" });
  edit(sender, { relatedNodes: [], relatedEdges: [] }, "unordered views");
  edit(scenario, { steps: [], controls: [] });
  for (const [field, id] of Object.entries({
    relatedNodes: "a",
    relatedEdges: "ab",
  })) {
    edit(sender, { [field]: ["missing"] }, "unique resolved");
    edit(sender, { [field]: [id, id] }, "unique resolved");
    edit(sender, { [field]: [id] });
  }
  edit(scenario, { sourceMode: "combined" }, "unordered views");
  edit(
    scenario,
    { sourceMode: "alternatives", routes: [path] },
    "without routes",
  );
});

const block = { edge: "ab", outcome: "blocks", traffic: "continues" };
const detect = { edge: "bc", outcome: "detects" };
test.each([
  [["ab"], ["bc"], secondSource, block, "outside source two"],
  [[], ["bc"], secondSource, detect, null],
  [["ab"], [], secondSource, block, "outside source two"],
  [["ab"], undefined, secondSource, block, null],
  [["ab"], ["bc"], undefined, block, "outside source two"],
  [["ab", "bc"], ["bc"], undefined, detect, null],
  [["ab"], undefined, undefined, block, null],
  [["ab"], [], undefined, block, "outside source two"],
  [["ab"], ["bc"], undefined, detect, "outside source one"],
  [["ab"], ["bc"], secondSource, detect, null],
] as const)(
  "checks shared %j, overridden %j, scoped %j against effect %j",
  (affectedEdges, relatedEdges, sourceIds, change, error) => {
    const { scenario, second, control, effect, edit } = fixture();
    Object.assign(scenario, { steps: [], routes: [], affectedEdges });
    Object.assign(second, { relatedEdges });
    Object.assign(control, { sourceIds });
    edit(effect, { step: undefined, ...change }, error ?? undefined);
  },
);

test("citations cannot match half an astral character", () => {
  const { evidence, edit } = fixture("😀");
  edit(evidence, { quote: "\ud83d" }, "quotation is not exact");
  edit(evidence, { quote: "😀", paths: ["\ud83d"] }, "cited path not present");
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

test("control IDs must be unique nonempty strings", () => {
  const { scenario, control, edit } = fixture();
  edit(scenario, { controls: [null] }, "controls must be a list");
  for (const id of [undefined, null, "", 7, true, []])
    edit(scenario, { controls: [{ ...control, id }] }, "nonempty string IDs");
  edit(scenario, { controls: [control, { ...control }] }, "duplicate IDs");
});

function inputs(model: unknown, assessment: string | Buffer = quote) {
  return explorerInputs(roots.create("explorer test "), { model, assessment });
}

test.skipIf(process.platform === "win32")(
  "requires a regular file output",
  () => {
    inputs(fixture().model).fail("regular file", "/dev/null");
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
  const prefix = Buffer.alloc(8192, "x");
  const invalid = Buffer.concat([prefix, Buffer.from([0xff])]);
  inputs(fixture().model, invalid).fail("byte 0xff in position 8192");
  const bytes = Buffer.concat([
    Buffer.from("\ufeff雪�"),
    prefix,
    Buffer.from([0xe2, 0x82, 0xff]),
  ]);
  inputs(fixture().model, bytes).fail(
    "bytes in position 8201-8202: invalid continuation byte",
  );
});

function symlink(target: string, path: string, directory = false) {
  try {
    symlinkSync(target, path, directory ? "junction" : "file");
    return true;
  } catch (error) {
    if (
      process.platform === "win32" &&
      (error as NodeJS.ErrnoException).code === "EPERM"
    )
      return false;
    throw error;
  }
}

test.each(["modelPath", "assessmentPath"] as const)(
  "rejects output aliases and symbolic links to %s",
  (field) => {
    const files = inputs(fixture().model);
    const target = files[field];
    files.fail("output must not overwrite", target);
    linkSync(target, files.output);
    files.fail("hard links");
    rmSync(files.output);
    const original = target + ".original";
    renameSync(target, original);
    if (symlink(original, target)) files.fail("symbolic links");
  },
);

test("rebuilds a regular output with hard-linked inputs", () => {
  const files = inputs(fixture().model);
  linkSync(files.assessmentPath, files.assessmentPath + ".other");
  const output = join(files.root, "new", "explorer.html");
  files.build([], output);
  writeFileSync(output, "previous");
  files.build([], output);
  expect(readFileSync(output, "utf8")).toContain(quote);
});

test.each(["symlink", "hardlink", "dangling"])(
  "preserves a %s output",
  (kind) => {
    const files = inputs(fixture().model);
    const previous = join(files.root, "previous.html");
    if (kind !== "dangling") writeFileSync(previous, "previous");
    if (kind === "hardlink") linkSync(previous, files.output);
    else if (!symlink(previous, files.output)) return;
    files.fail("links");
  },
);

test("rejects linked output parents before creating subdirectories", () => {
  const files = inputs(fixture().model);
  const link = join(files.root, "link");
  if (!symlink(files.root, link, true)) return;
  files.fail("unlinked directory", join(link, "new", "output.html"));
  expect(existsSync(join(files.root, "new"))).toBe(false);
});

test("connector warnings distinguish bent legs and node interiors", () => {
  const { model } = fixture();
  for (const node of model.nodes) node.y = 100;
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
  inputs(model).build([]);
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
  return values.map((value) => value.trim().replaceAll("\r\n", "\n"));
}

function data(html: string, id: string) {
  const values = contents(html, 'script[type="application/json"]#' + id);
  expect(values).toHaveLength(1);
  return JSON.parse(values[0]!);
}

test("standalone HTML embeds assets in order and substitutes inputs exactly once", () => {
  const { model, effect, evidence } = fixture();
  const tokens =
    "/* embed model.json */ /* embed assessment.json */ /* embed explorer.js */ /* embed explorer.css */";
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
  const html = readFileSync(inputs(model, assessment).build([]), "utf8");
  expect(html).not.toContain("</script><script>unsafe()</script>");
  expect(html).toContain("\\u003c/script\\u003e");
  expect(html).toContain("\\u0026 café");
  const asset = (file: string) =>
    readFileSync(join(PLUGIN_ROOT, assetPath, file), "utf8")
      .trim()
      .replaceAll("\r\n", "\n");
  const scripts = rendererFiles.map(asset);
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

test("the bundled Python entrypoint and Node helper write identical explorer bytes", () => {
  const assessment =
    "\ufeff# Evidence\r\n</script> & 雪\r/* embed explorer.js */\n";
  const { model } = fixture(assessment);
  Object.assign(model, {
    assessmentSha256: hash("sha256", assessment),
    measurements: ["1.0", "-0.0", "1e-5", "1e16", "9007199254740993"].map(raw),
  });
  const files = inputs(model, assessment);
  const html = readFileSync(files.build([]));
  execFileSync(python()!, [
    "-I",
    "-B",
    "-X",
    "utf8",
    join(
      PLUGIN_ROOT,
      "skills/threat-model-visualize/scripts/build_explorer.py",
    ),
    files.modelPath,
    "--assessment",
    files.assessmentPath,
    "--output",
    files.output,
  ]);
  expect(readFileSync(files.output).equals(html)).toBe(true);
});

test("citations and hashes preserve exact UTF-8 lines including mixed and unterminated lines", () => {
  const context = "Context: café\v\f\x1c\x1d\x1e\x85\u2028\u2029continued";
  for (const newline of ["\n", "\r\n", "\r"]) {
    const excerpt = quote + newline + "Details: 日本語";
    cite(context + newline + excerpt + newline, excerpt, 3);
  }
  const excerpt = quote + "\rDetails: 日本語\nEnd";
  cite(context + "\r\n" + excerpt, excerpt, 4);
  function cite(assessment: string, excerpt: string, endLine: number) {
    const { model, evidence, edit } = fixture(assessment);
    Object.assign(evidence, {
      quote: excerpt,
      startLine: 2,
      endLine,
      paths: ["policy", "日本語"],
    });
    Object.assign(model, { assessmentSha256: hash("sha256", assessment) });
    const html = readFileSync(inputs(model, assessment).build([]), "utf8");
    expect(data(html, "assessment-data")).toBe(assessment);
    if (assessment.includes("\r\n")) {
      const normalized = assessment.replace("\r\n", "\n");
      expect(() => prepare(JSON.stringify(model), normalized)).toThrow(
        "Assessment SHA256 mismatch",
      );
    }
    edit(evidence, { endLine: endLine - 1 }, "quotation outside stated range");
    edit(evidence, { startLine: 10, endLine: endLine + 8 }, rangeError);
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
