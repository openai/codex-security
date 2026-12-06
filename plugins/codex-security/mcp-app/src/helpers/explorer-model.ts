import { isUtf8 } from "node:buffer";
import { createHash } from "node:crypto";
import { isRecord } from "../record";
import { parseJsonNumbers, stringifyJson } from "./json";

type Item = Record<string, unknown>;
type Named = Item & { id: string };
type Point = [number, number];
type Box = ReturnType<typeof box>;
type Edge = ReturnType<typeof readEdge>;
type Graph = ReturnType<typeof readGraph>;
type Scenario = ReturnType<typeof readScenario>;

function fail(message: string): never {
  throw new Error(message);
}

function invalid(id: unknown, reason: string): never {
  fail(`${id}: ${reason}`);
}

function records(value: unknown, message: string): Item[] {
  if (!Array.isArray(value) || !value.every(isRecord)) fail(message);
  return value;
}

function hasId(item: Item): item is Named {
  return typeof item.id === "string" && item.id.length > 0;
}

function index<T extends { id: string }>(items: T[]) {
  return new Map(items.map((item) => [item.id, item]));
}

function lookup<T>(entries: Map<string, T>, id: unknown) {
  return typeof id === "string" ? entries.get(id) : undefined;
}

function named(value: unknown, field: string) {
  const items = records(value, `${field} must be a list`);
  if (!items.every(hasId)) invalid(field, "nonempty string IDs required");
  if (!unique(items.map((item) => item.id))) invalid(field, "duplicate IDs");
  return items;
}

function unique(items: unknown[]) {
  return new Set(items).size === items.length;
}

function strings(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((id) => typeof id === "string");
}

type Ids = { has(id: string): boolean };
function resolved(value: unknown, ids: Ids): value is string[] {
  return strings(value) && value.every((id) => ids.has(id));
}

function distinct(value: unknown, ids: Ids): value is string[] {
  return resolved(value, ids) && unique(value);
}

function refs(item: Item, field: string, id = item.id) {
  const ids = item[field];
  if (ids === undefined) return [];
  if (!strings(ids)) invalid(id, `${field} must be an array of string IDs`);
  return ids;
}

function citations(ids: Ids, item: Item, id = item.id) {
  const cited = refs(item, "evidence", id);
  for (const ref of cited)
    if (!ids.has(ref)) invalid(id, `unresolved evidence ${ref}`);
  return cited.length;
}

function supplied(value: unknown) {
  if (Array.isArray(value)) return value.length > 0;
  if (isRecord(value)) return Object.keys(value).length > 0;
  return Boolean(value);
}

function nonempty(value: unknown): value is string {
  // Match str.strip(), including the four information separators.
  return (
    typeof value === "string" && /[^\p{White_Space}\u001c-\u001f]/u.test(value)
  );
}

function finite(value: unknown, label: string) {
  const numeric = typeof value === "number" || typeof value === "bigint";
  if (!numeric || !Number.isFinite(Number(value)))
    invalid(label, "finite number required");
  return Number(value);
}

function positive(value: unknown, label: string) {
  const size = finite(value, label);
  if (size <= 0) fail(`${label} must be positive`);
  return size;
}

function stepIndex(value: unknown, length: number, label: string) {
  if (value === undefined) return;
  if (typeof value !== "bigint" || value < 1 || value > length)
    fail(`${label} must be a one-based scenario step`);
  return Number(value) - 1;
}

function box(item: Named) {
  const { id, kind } = item;
  const x = finite(item.x, `${id}.x`);
  const y = finite(item.y, `${id}.y`);
  const w = finite(item.w, `${id}.w`);
  const h = finite(item.h, `${id}.h`);
  if (w <= 0 || h <= 0) invalid(id, "dimensions must be positive");
  if (typeof item.title !== "string") fail(`${id}.title must be a string`);
  return { id, kind, x, y, w, h };
}

function optionalText(value: unknown, field: string) {
  if (value != null && typeof value !== "string")
    fail(`${field} must be a string when supplied`);
}

function readEdge(item: Named, nodes: Ids) {
  const { id, points } = item;
  optionalText(item.label, `${id}.label`);
  const ends = [item.from, item.to];
  if (!resolved(ends, nodes)) invalid(id, "unresolved endpoint");
  if (!Array.isArray(points) || points.length < 2)
    invalid(id, "at least two route points required");
  const path = points.map((point): Point => {
    if (!Array.isArray(point) || point.length !== 2)
      invalid(id, "point needs x,y");
    return [finite(point[0], id), finite(point[1], id)];
  });
  finite(item.labelX, `${id}.labelX`);
  finite(item.labelY, `${id}.labelY`);
  return { id, from: ends[0], to: ends[1], points: path };
}

function readGraph(model: Item) {
  const { canvas, metadata, overviewEdges, regions = [] } = model;
  const rawNodes = named(model.nodes, "nodes");
  const rawEdges = named(model.edges, "edges");
  const scenarios = named(model.scenarios, "scenarios");
  const evidence = index(named(model.evidence, "evidence"));
  const boundaries = named(regions, "regions");
  if (!rawNodes.length) fail("At least one node is required");
  if (metadata !== undefined) {
    if (!Array.isArray(metadata))
      fail("metadata must be an array of {label, value} objects");
    for (const [i, item] of metadata.entries())
      if (
        !isRecord(item) ||
        typeof item.label !== "string" ||
        typeof item.value !== "string"
      )
        fail(`metadata[${i}] must have string label and value`);
  }
  if (!isRecord(canvas)) fail("'canvas'");
  const width = positive(canvas.width, "canvas.width");
  const height = positive(canvas.height, "canvas.height");
  const nodes = index(rawNodes.map(box));
  boundaries.forEach(box);
  const edges = index(rawEdges.map((item) => readEdge(item, nodes)));
  if (overviewEdges !== undefined && !distinct(overviewEdges, edges))
    fail("overviewEdges must contain unique resolved edge IDs (may be empty)");
  for (const item of rawNodes) {
    optionalText(item.subtitle, `${item.id}.subtitle`);
    citations(evidence, item);
  }
  return { width, height, nodes, edges, scenarios, evidence };
}

function member(value: unknown, choices: string[]) {
  return typeof value === "string" && choices.includes(value);
}

const sourceKinds = [
  "adversary",
  "compromised-component",
  "untrusted-input",
  "unknown",
];
const sourceBasis = ["scenario-assumption", "assessment-observed", "unknown"];

function readRoles(
  graph: Graph,
  label: string,
  value: unknown = [],
  routes?: Ids,
) {
  const items = records(value, `${label}: source roles must be an array`);
  if (!items.every(hasId) || !unique(items.map((s) => s.id)))
    invalid(label, "source role IDs must be unique nonempty strings");
  for (const source of items) {
    const node = lookup(graph.nodes, source.node);
    if (!node && (source.node !== null || !routes))
      invalid(label, "source node must resolve or explicitly be null");
    const kinds = routes ? sourceKinds : ["authorized-user"];
    if (!member(source.kind, kinds)) invalid(label, "invalid source role kind");
    if (!routes && node?.kind !== "actor")
      invalid(
        label,
        "authorized user needs an actor node, not its receiving component",
      );
    const fields = routes
      ? ["label", "description", "authority"]
      : ["label", "description"];
    for (const field of fields)
      if (!nonempty(source[field]))
        invalid(label, `source role requires ${field}`);
    if (!Array.isArray(source.evidence) || !source.evidence.length)
      invalid(label, "source role requires assessment evidence");
    citations(graph.evidence, source);
    if (!routes) continue;
    if (!member(source.basis, sourceBasis))
      invalid(label, "source role requires explicit basis");
    const ids = source.routeIds;
    if (ids !== undefined && (!distinct(ids, routes) || !ids.length))
      invalid(label, "source routeIds must resolve to scenario routes");
  }
  return items;
}

function continuous(edges: Edge[]) {
  return edges.every((edge, i) => !i || edges[i - 1].to === edge.from);
}

function readRoute(graph: Graph, scenario: Named, steps: Item[], route: Item) {
  const { id } = scenario;
  if (!hasId(route) || !supplied(route.label))
    invalid(id, "route ID and label required");
  if (scenario.focusNodes === undefined)
    invalid(id, "routes require explicit focusNodes (may be empty)");
  function chain(item: Item) {
    if (!resolved(item.edges, graph.edges) || !item.edges.length)
      invalid(id, "route needs resolved edges");
    if (!unique(item.edges)) invalid(id, "route cannot repeat an edge");
    const path = item.edges.map((id) => graph.edges.get(id)!);
    if (!continuous(path)) invalid(id, "disconnected route");
    if (!Array.isArray(item.evidence) || !item.evidence.length)
      invalid(id, "route requires assessment evidence");
    citations(graph.evidence, item, route.id);
    return path;
  }
  const main = chain(route);
  const positions = new Map(main.map((edge, i) => [edge.id, i]));
  const decisions = steps.map((step) => lookup(positions, step.edge) ?? -1);
  if (!decisions.every((p, i) => p >= 0 && (!i || decisions[i - 1] < p)))
    invalid(id, "route must contain the scenario steps in order");

  // Branches may attach to earlier branches. Prerequisites attach to the main path.
  const firstVisit = new Map([[main[0].from, -1]]);
  for (const [i, edge] of main.entries())
    if (!firstVisit.has(edge.to)) firstVisit.set(edge.to, i);
  const attached = new Set(firstVisit.keys());
  const edges = new Set(positions.keys());
  const arrivals = new Set<number>();
  const { branches = [] } = route;
  for (const branch of records(branches, `${id}: branches must be an array`)) {
    const path = chain(branch);
    const from = path[0].from;
    if (!attached.has(from)) invalid(id, "unattached route branch");
    if (path.some((e) => positions.has(e.id)))
      invalid(id, "branch repeats a main route edge");
    const { beforeStep, afterStep } = branch;
    if (beforeStep !== undefined && afterStep !== undefined)
      invalid(id, "branch cannot have both beforeStep and afterStep");
    stepIndex(afterStep, steps.length, `${id}: afterStep`);
    const before = stepIndex(beforeStep, steps.length, `${id}: beforeStep`);
    if (before !== undefined) {
      const decision = decisions[before];
      if ((firstVisit.get(from) ?? Infinity) > decision)
        invalid(
          id,
          "beforeStep branch must start on the route at or before its decision",
        );
      if (main[decision].to === from) arrivals.add(before);
    }
    for (const e of path) {
      attached.add(e.to);
      edges.add(e.id);
    }
  }
  return { id: route.id, edges, requiredArrivals: arrivals };
}

function references(graph: Graph, item: Item, type: "control" | "affected") {
  const nodes = refs(item, type === "control" ? "nodes" : "affectedNodes");
  if (!resolved(nodes, graph.nodes))
    invalid(item.id, `unresolved ${type} node`);
  const edges = refs(item, type === "control" ? "edges" : "affectedEdges");
  if (!resolved(edges, graph.edges))
    invalid(item.id, `unresolved ${type} edge`);
  return edges;
}

function readScenario(graph: Graph, scenario: Named) {
  const { id, sourceMode, focusNodes, routes: paths = [] } = scenario;
  citations(graph.evidence, scenario);
  const rawSteps = records(
    scenario.steps,
    `${id}: steps array required (may be empty)`,
  );
  const edges = new Set(references(graph, scenario, "affected"));
  if (focusNodes !== undefined && !resolved(focusNodes, graph.nodes))
    invalid(id, "unresolved focus node");
  const items = records(paths, `${id}: routes must be an array`);
  const routeIds = new Set(items.map((r) => r.id));
  if (routeIds.size !== items.length) invalid(id, "duplicate route ID");
  const actors = readRoles(graph, id, scenario.sources, routeIds);
  const alternatives = sourceMode === "alternatives";
  const unordered = alternatives && !rawSteps.length && !items.length;
  if (
    (actors.length > 1 || sourceMode !== undefined) &&
    !alternatives &&
    sourceMode !== "combined"
  )
    invalid(id, "multiple sources need explicit sourceMode");
  function related(source: Named, field: string, ids: Ids) {
    const value = source[field];
    if (value === undefined) return;
    if (!unordered)
      invalid(
        source.id,
        "source relationships require alternative unordered views without routes",
      );
    if (!distinct(value, ids))
      invalid(
        source.id,
        `${field} must contain unique resolved IDs (may be empty)`,
      );
    return value;
  }
  const sources = index(
    actors.map((source) => {
      related(source, "relatedNodes", graph.nodes);
      const scope = related(source, "relatedEdges", graph.edges);
      return {
        id: source.id,
        routes: refs(source, "routeIds"),
        edges: scope ? new Set(scope) : edges,
      };
    }),
  );
  const routes = index(
    items.map((item) => readRoute(graph, scenario, rawSteps, item)),
  );
  for (const route of routes.values())
    for (const edge of route.edges) edges.add(edge);
  const steps = rawSteps.map(({ from, to, edge: edgeId }) => {
    if (!resolved([from, to], graph.nodes)) invalid(id, "unresolved step node");
    const edge = lookup(graph.edges, edgeId);
    if (!edge) invalid(id, "unresolved step edge");
    if (edge.from !== from || edge.to !== to)
      invalid(id, "step edge does not connect stated nodes");
    edges.add(edge.id);
    return edge;
  });
  return {
    graph,
    sources,
    routes,
    edges,
    steps,
    alternatives,
    sourceViews: unordered && sources.size > 0,
    continuous: routes.size > 0 || continuous(steps),
    uniqueSteps: unique(steps),
  };
}

function select<T>(control: Item, field: string, entries: Map<string, T>) {
  const ids = control[field];
  if (ids === undefined) return;
  if (!distinct(ids, entries) || !ids.length)
    invalid(control.id, `${field} must contain nonempty unique resolved IDs`);
  return ids.map((id) => entries.get(id)!);
}

function* segments(points: Point[]): Generator<[Point, Point]> {
  for (let i = 1; i < points.length; i++) {
    const a = points[i - 1],
      b = points[i];
    if (a[0] !== b[0] || a[1] !== b[1]) yield [a, b];
  }
}

function validateMarker(
  graph: Graph,
  marker: unknown,
  id: unknown,
  edge?: Edge,
) {
  if (!isRecord(marker)) invalid(id, "marker must be an object");
  if (!edge) invalid(id, "marker needs an effect edge");
  const at = finite(marker.at, `${id}.marker.at`);
  const x = finite(marker.x, `${id}.marker.x`);
  const y = finite(marker.y, `${id}.marker.y`);
  const w = finite(marker.w, `${id}.marker.w`);
  if (at <= 0 || at >= 1) invalid(id, "marker.at must be inside the edge");
  if (w < 180) invalid(id, "marker width must be at least 180");
  if (x < 0 || x > graph.width - w || y < 0 || y > graph.height - 72)
    invalid(id, "marker label must fit the canvas (height 72)");
  if (segments(edge.points).next().done)
    invalid(id, "marker edge must have nonzero length");
}

function controlKey(id: unknown) {
  // Legacy scalar IDs use Python equality, where true, 1 and 1.0 share a key.
  if (typeof id === "boolean") return id ? 1n : 0n;
  if (typeof id === "number" && Number.isInteger(id)) return BigInt(id);
  return id;
}

const outcomes = ["blocks", "limits", "detects", "does-not-block", "unknown"];
const bases = ["declared", "verified", "hypothetical", "unverified"];

function controlScope(scenario: Scenario, control: Item) {
  const sources = select(control, "sourceIds", scenario.sources);
  if (sources && !scenario.alternatives)
    invalid(
      control.id,
      "source-scoped controls require alternative sources; combined semantics are not inferred",
    );
  const routes = select(control, "routeIds", scenario.routes);
  if (control.effect == null) return { sources, applicable: [] };
  let applicable = routes ?? Array.from(scenario.routes.values());
  if (sources?.every((s) => s.routes.length)) {
    const allowed = new Set(sources.flatMap((s) => s.routes));
    applicable = applicable.filter((r) => allowed.has(r.id));
  }
  return { sources, applicable };
}

function validateControl(scenario: Scenario, control: Item) {
  const { graph, steps } = scenario;
  const { id, kind, effect } = control;
  if (id === undefined) fail("'id'");
  if (id !== null && typeof id === "object")
    fail("control ID must be a scalar");
  if (kind !== "existing" && kind !== "proposed")
    invalid(id, "invalid control kind");
  const evidence = citations(graph.evidence, control);
  references(graph, control, "control");
  const { sources, applicable } = controlScope(scenario, control);
  if (effect == null) return;
  if (!isRecord(effect)) invalid(id, "effect must be an object");
  const { outcome, basis, traffic, arrival, marker } = effect;
  const blocks = outcome === "blocks";
  const stops = blocks && (traffic === undefined || traffic === "stops");
  if (!member(outcome, outcomes)) invalid(id, "invalid control outcome");
  if (!member(basis, bases)) invalid(id, "invalid effect basis");
  if ((kind === "proposed") !== (basis === "hypothetical"))
    invalid(
      id,
      "proposals require hypothetical basis; existing controls cannot use it",
    );
  if (!evidence) invalid(id, "effects require assessment evidence");
  for (const field of ["label", "reason", "conditions", "residual"])
    if (!nonempty(effect[field])) invalid(id, `effect.${field} is required`);
  if (
    traffic !== undefined &&
    (!blocks || (traffic !== "stops" && traffic !== "continues"))
  )
    invalid(id, "traffic must be stops or continues on a blocking effect");
  if (arrival !== undefined && (!stops || typeof arrival !== "boolean"))
    invalid(id, "arrival must be a boolean on a traffic-stopping block");

  const edge = lookup(graph.edges, effect.edge);
  if (effect.edge !== undefined) {
    if (!edge) invalid(id, "unresolved effect edge");
    if (scenario.sourceViews) {
      const selected = sources && new Set(sources);
      for (const source of scenario.sources.values())
        if ((!selected || selected.has(source)) && !source.edges.has(edge.id))
          invalid(id, `effect edge is outside source ${source.id}`);
    } else if (!scenario.edges.has(edge.id))
      invalid(id, "effect edge is outside this scenario");
    if (!applicable.every((r) => r.edges.has(edge.id)))
      invalid(id, "effect edge must occur in each applicable route");
  }
  const step = stepIndex(effect.step, steps.length, `${id}: effect.step`);
  if (step !== undefined && steps[step] !== edge)
    invalid(id, "effect edge must match its scenario step");
  if (blocks && basis === "unverified")
    invalid(id, "unverified effect cannot block");
  if (stops) {
    if (step === undefined || marker == null)
      invalid(id, "blocking needs a step and marker");
    if (!scenario.continuous)
      invalid(
        id,
        "blocking needs a continuous ordered path; separate independent branches",
      );
    if (!scenario.uniqueSteps)
      invalid(
        id,
        "blocking cannot reuse an edge; separate repeated traversals",
      );
    if (!arrival && applicable.some((r) => r.requiredArrivals.has(step)))
      invalid(
        id,
        "beforeStep branch at the stopping decision destination requires arrival:true",
      );
  }
  if (marker != null) validateMarker(graph, marker, id, edge);
}

function validateEvidence(items: Graph["evidence"], assessment: string): void {
  const offsets = [0];
  for (const match of assessment.matchAll(/\r\n?|\n/g))
    offsets.push(match.index + match[0].length);
  if (offsets.at(-1) !== assessment.length) offsets.push(assessment.length);
  for (const { id, quote, startLine, endLine, paths = [] } of items.values()) {
    if (!nonempty(quote)) invalid(id, "quotation required");
    if (!quote.isWellFormed() || !assessment.includes(quote))
      invalid(id, "quotation is not exact assessment text");
    if (startLine !== undefined || endLine !== undefined) {
      if (
        typeof startLine !== "bigint" ||
        typeof endLine !== "bigint" ||
        startLine < 1 ||
        startLine > endLine ||
        endLine >= offsets.length
      )
        invalid(id, "invalid assessment line range");
      const first = offsets[Number(startLine) - 1],
        last = offsets[Number(endLine)];
      if (!assessment.slice(first, last).includes(quote))
        invalid(id, "quotation outside stated range");
    }
    if (!strings(paths)) invalid(id, "paths must be an array of strings");
    for (const path of paths)
      if (!path.isWellFormed() || !quote.includes(path))
        invalid(id, `cited path not present in quotation: ${path}`);
  }
}

function entersNode([a, b]: [Point, Point], node: Box): boolean {
  // Intersect the segment's parameter range with each open axis interval.
  let enter = 0,
    leave = 1;
  for (const [i, low, size] of [
    [0, node.x, node.w],
    [1, node.y, node.h],
  ]) {
    const high = low + size;
    if (a[i] === b[i]) {
      if (!(low < a[i] && a[i] < high)) return false;
    } else {
      const first = (low - a[i]) / (b[i] - a[i]);
      const last = (high - a[i]) / (b[i] - a[i]);
      enter = Math.max(enter, Math.min(first, last));
      leave = Math.min(leave, Math.max(first, last));
    }
  }
  return enter < leave;
}

function* connectorWarnings(graph: Graph): Generator<string> {
  for (const edge of graph.edges.values()) {
    const lines = [...segments(edge.points)];
    const diagonal = lines.map(([a, b]) => a[0] !== b[0] && a[1] !== b[1]);
    if (lines.length > 1)
      for (const [index, neighbor, port] of [
        [0, 1, "source"],
        [-1, -2, "destination"],
      ] as const)
        if (diagonal.at(index) && !diagonal.at(neighbor))
          yield `${edge.id}: diagonal ${port} leg meets an axis-aligned segment. Check the adjacent bend.`;
    for (const node of graph.nodes.values())
      if (lines.some((line) => entersNode(line, node)))
        yield `${edge.id}: enters node ${node.id}. Route outside its box.`;
  }
}

function strictText(bytes: Buffer) {
  if (isUtf8(bytes)) return bytes.toString("utf8");
  // Track the start of each code point until the decoder encounters the first error.
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  let start = 0;
  let end = 0;
  let reason = "unexpected end of data";
  try {
    for (; end < bytes.length; end++) {
      const ascii = start === end && bytes[end]! < 0x80;
      if (
        ascii ||
        decoder.decode(bytes.subarray(end, end + 1), { stream: true })
      )
        start = end + 1;
    }
  } catch {
    reason = end === start ? "invalid start byte" : "invalid continuation byte";
  }
  const location =
    end <= start + 1
      ? `byte 0x${bytes[start].toString(16)} in position ${start}`
      : `bytes in position ${start}-${end - 1}`;
  throw new Error(`'utf-8' codec can't decode ${location}: ${reason}`);
}

function checkEncoding(value: unknown): void {
  if (typeof value === "number" && !Number.isFinite(value))
    fail("Out of range float values are not JSON compliant");
  if (typeof value === "string" && !value.isWellFormed())
    fail("UTF-8 cannot encode an unpaired surrogate");
  if (Array.isArray(value)) value.forEach(checkEncoding);
  else if (isRecord(value)) {
    for (const [key, item] of Object.entries(value)) {
      checkEncoding(key);
      checkEncoding(item);
    }
  }
}

export function prepareExplorer(modelBytes: Buffer, bytes: Buffer) {
  const source = strictText(modelBytes).replace(/^\ufeff/, "");
  // Distinguish integer step and line numbers from decimal or exponent tokens (even 1.0).
  const model = parseJsonNumbers(source, (value, token) => {
    if (!token || !("rawJSON" in JSON))
      fail(
        "build-explorer requires Node.js 22.13.0 or later. Set CODEX_MCP_NODE_PATH to a supported Node executable.",
      );
    return /^-?\d+$/.test(token) ? BigInt(token) : value;
  });
  const assessment = strictText(bytes);
  if (!isRecord(model)) fail("model must be an object");
  const graph = readGraph(model);
  readRoles(graph, "participants", model.participants);
  for (const item of graph.scenarios) {
    const scenario = readScenario(graph, item);
    const { controls = [] } = item;
    const list = records(controls, `${item.id}: controls must be an array`);
    if (!unique(list.map((c) => controlKey(c.id))))
      invalid(item.id, "duplicate control ID");
    for (const control of list) validateControl(scenario, control);
  }
  validateEvidence(graph.evidence, assessment);
  if (
    supplied(model.assessmentSha256) &&
    createHash("sha256").update(bytes).digest("hex") !== model.assessmentSha256
  )
    fail("Assessment SHA256 mismatch");
  checkEncoding(model);
  return {
    modelJson: stringifyJson(model, 0),
    assessment,
    nodeCount: graph.nodes.size,
    scenarioCount: graph.scenarios.length,
    warnings: connectorWarnings(graph),
  };
}
