import { isUtf8 } from "node:buffer";
import { hash } from "node:crypto";
import { hasRequiredFindingText } from "../contract-values";
import { isRecord } from "../record";
import { parseJsonNumbers } from "./json";

type Item = Record<string, unknown>;
type Named = Item & { id: string };
type Point = [number, number];
type Box = ReturnType<typeof box>;
type Edge = ReturnType<typeof readEdge>;
type Graph = ReturnType<typeof readGraph>;
type Scenario = ReturnType<typeof readScenario>;
type Coverage = {
  edges: Set<string>;
  missingEdge: string;
  requiredArrivals?: Set<number>;
};
type Source = Coverage & { order: number; routeIds: string[] };

function fail(label: unknown, reason?: string): never {
  throw new Error(reason === undefined ? String(label) : `${label}: ${reason}`);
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
  if (!items.every(hasId)) fail(field, "nonempty string IDs required");
  if (!unique(items.map((item) => item.id))) fail(field, "duplicate IDs");
  return items;
}

function unique(items: unknown[]) {
  return new Set(items).size === items.length;
}

type Ids = { has(id: string): boolean };
function resolved(value: unknown, ids?: Ids): value is string[] {
  return (
    Array.isArray(value) &&
    value.every((id) => typeof id === "string" && (!ids || ids.has(id)))
  );
}

function distinct(value: unknown, ids: Ids): value is string[] {
  return resolved(value, ids) && unique(value);
}

function refs(item: Item, field: string, id = item.id) {
  const ids = item[field];
  if (ids === undefined) return [];
  if (!resolved(ids)) fail(id, `${field} must be an array of string IDs`);
  return ids;
}

function citations(ids: Ids, item: Item, id = item.id) {
  const cited = refs(item, "evidence", id);
  for (const ref of cited)
    if (!ids.has(ref)) fail(id, `unresolved evidence ${ref}`);
  return cited.length;
}

function supplied(value: unknown) {
  if (Array.isArray(value)) return value.length > 0;
  if (isRecord(value)) return Object.keys(value).length > 0;
  return Boolean(value);
}

function nonempty(value: unknown): value is string {
  return typeof value === "string" && hasRequiredFindingText(value);
}

function finite(value: unknown, label: string) {
  const numeric = typeof value === "number" || typeof value === "bigint";
  if (!numeric || !Number.isFinite(Number(value)))
    fail(label, "finite number required");
  return Number(value);
}

function geometry(item: Item, id: unknown, fields: string[]) {
  return fields.map((field) => finite(item[field], `${id}.${field}`));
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
  const [x, y, w, h] = geometry(item, id, ["x", "y", "w", "h"]);
  if (w <= 0 || h <= 0) fail(id, "dimensions must be positive");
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
  if (!resolved(ends, nodes)) fail(id, "unresolved endpoint");
  if (!Array.isArray(points) || points.length < 2)
    fail(id, "at least two route points required");
  const path: Point[] = [];
  for (const point of points) {
    if (!Array.isArray(point) || point.length !== 2)
      fail(id, "point needs x,y");
    const x = finite(point[0], id),
      y = finite(point[1], id);
    const last = path.at(-1);
    if (!last || last[0] !== x || last[1] !== y) path.push([x, y]);
  }
  geometry(item, id, ["labelX", "labelY"]);
  return { id, from: ends[0], to: ends[1], path };
}

function readGraph(model: Item) {
  const { canvas, metadata = [], overviewEdges, regions = [] } = model;
  const rawNodes = named(model.nodes, "nodes");
  const rawEdges = named(model.edges, "edges");
  const scenarios = named(model.scenarios, "scenarios");
  const evidence = index(named(model.evidence, "evidence"));
  const boundaries = named(regions, "regions");
  if (!rawNodes.length) fail("At least one node is required");
  if (!Array.isArray(metadata))
    fail("metadata must be an array of {label, value} objects");
  for (const [i, item] of metadata.entries())
    if (
      !isRecord(item) ||
      typeof item.label !== "string" ||
      typeof item.value !== "string"
    )
      fail(`metadata[${i}] must have string label and value`);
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

function readRoles(graph: Graph, label: string, value: unknown, routes?: Ids) {
  if (value === undefined) return [];
  const items = records(value, `${label}: source roles must be an array`);
  if (!items.every(hasId) || !unique(items.map((s) => s.id)))
    fail(label, "source role IDs must be unique nonempty strings");
  const kinds = routes ? sourceKinds : ["authorized-user"];
  const fields = ["label", "description"];
  if (routes) fields.push("authority");
  for (const source of items) {
    const node = lookup(graph.nodes, source.node);
    if (!node && (source.node !== null || !routes))
      fail(label, "source node must resolve or explicitly be null");
    if (!member(source.kind, kinds)) fail(label, "invalid source role kind");
    if (!routes && node?.kind !== "actor")
      fail(
        label,
        "authorized user needs an actor node, not its receiving component",
      );
    for (const field of fields)
      if (!nonempty(source[field]))
        fail(label, `source role requires ${field}`);
    if (!Array.isArray(source.evidence) || !source.evidence.length)
      fail(label, "source role requires assessment evidence");
    citations(graph.evidence, source);
    if (!routes) continue;
    if (!member(source.basis, sourceBasis))
      fail(label, "source role requires explicit basis");
    const ids = source.routeIds;
    if (ids !== undefined && (!distinct(ids, routes) || !ids.length))
      fail(label, "source routeIds must resolve to scenario routes");
  }
  return items;
}

function continuous(edges: Edge[]) {
  return edges.every((edge, i) => !i || edges[i - 1].to === edge.from);
}

function readRoute(graph: Graph, scenario: Named, steps: Item[], route: Item) {
  const { id } = scenario;
  if (!hasId(route) || !supplied(route.label))
    fail(id, "route ID and label required");
  if (scenario.focusNodes === undefined)
    fail(id, "routes require explicit focusNodes (may be empty)");
  function chain(item: Item) {
    if (!resolved(item.edges, graph.edges) || !item.edges.length)
      fail(id, "route needs resolved edges");
    if (!unique(item.edges)) fail(id, "route cannot repeat an edge");
    const path = item.edges.map((id) => graph.edges.get(id)!);
    if (!continuous(path)) fail(id, "disconnected route");
    if (!Array.isArray(item.evidence) || !item.evidence.length)
      fail(id, "route requires assessment evidence");
    citations(graph.evidence, item, route.id);
    return path;
  }
  const main = chain(route);
  const positions = new Map(main.map((edge, i) => [edge.id, i]));
  const decisions = steps.map((step) => lookup(positions, step.edge) ?? -1);
  if (!decisions.every((p, i) => p >= 0 && (!i || decisions[i - 1] < p)))
    fail(id, "route must contain the scenario steps in order");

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
    if (!attached.has(from)) fail(id, "unattached route branch");
    if (path.some((e) => positions.has(e.id)))
      fail(id, "branch repeats a main route edge");
    const { beforeStep, afterStep } = branch;
    if (beforeStep !== undefined && afterStep !== undefined)
      fail(id, "branch cannot have both beforeStep and afterStep");
    stepIndex(afterStep, steps.length, `${id}: afterStep`);
    const before = stepIndex(beforeStep, steps.length, `${id}: beforeStep`);
    if (before !== undefined) {
      const decision = decisions[before];
      if ((firstVisit.get(from) ?? Infinity) > decision)
        fail(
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
  return {
    id: route.id,
    edges,
    requiredArrivals: arrivals,
    missingEdge: "effect edge must occur in each applicable route",
  };
}

function references(graph: Graph, item: Item, type: "control" | "affected") {
  const nodes = refs(item, type === "control" ? "nodes" : "affectedNodes");
  if (!resolved(nodes, graph.nodes)) fail(item.id, `unresolved ${type} node`);
  const edges = refs(item, type === "control" ? "edges" : "affectedEdges");
  if (!resolved(edges, graph.edges)) fail(item.id, `unresolved ${type} edge`);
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
    fail(id, "unresolved focus node");
  const items = records(paths, `${id}: routes must be an array`);
  const routeIds = new Set(items.map((r) => r.id));
  if (routeIds.size !== items.length) fail(id, "duplicate route ID");
  const actors = readRoles(graph, id, scenario.sources, routeIds);
  const alternatives = sourceMode === "alternatives";
  const unordered = alternatives && !rawSteps.length && !items.length;
  const hasMode = alternatives || sourceMode === "combined";
  if (!hasMode && (actors.length > 1 || sourceMode !== undefined))
    fail(id, "multiple sources need explicit sourceMode");
  const sources = new Map<string, Source>();
  for (const source of actors) {
    let related = edges;
    for (const field of ["relatedNodes", "relatedEdges"]) {
      const ids = source[field];
      if (ids === undefined) continue;
      if (!unordered)
        fail(
          `${source.id}: source relationships require alternative unordered views without routes`,
        );
      const targets = field === "relatedNodes" ? graph.nodes : graph.edges;
      if (!distinct(ids, targets))
        fail(
          source.id,
          `${field} must contain unique resolved IDs (may be empty)`,
        );
      if (field === "relatedEdges") related = new Set(ids);
    }
    sources.set(source.id, {
      order: sources.size,
      routeIds: refs(source, "routeIds"),
      edges: related,
      missingEdge: `effect edge is outside source ${source.id}`,
    });
  }
  const routes = index(
    items.map((item) => readRoute(graph, scenario, rawSteps, item)),
  );
  for (const route of routes.values())
    for (const edge of route.edges) edges.add(edge);
  const steps = rawSteps.map(({ from, to, edge: edgeId }) => {
    if (!resolved([from, to], graph.nodes)) fail(id, "unresolved step node");
    const edge = lookup(graph.edges, edgeId);
    if (!edge) fail(id, "unresolved step edge");
    if (edge.from !== from || edge.to !== to)
      fail(id, "step edge does not connect stated nodes");
    edges.add(edge.id);
    return edge;
  });
  let stopError: string | undefined;
  if (!routes.size && !continuous(steps))
    stopError =
      "blocking needs a continuous ordered path; separate independent branches";
  else if (!unique(steps))
    stopError = "blocking cannot reuse an edge; separate repeated traversals";
  // Unordered alternatives can override the shared edges for each source.
  const base =
    unordered && sources.size
      ? undefined
      : { edges, missingEdge: "effect edge is outside this scenario" };
  return { graph, steps, stopError, base, sources, routes, alternatives };
}

function effectCoverage(scenario: Scenario, control: Item): Coverage[] {
  const { sources, routes, base, alternatives } = scenario;
  const selected = select(control, "sourceIds", sources);
  if (selected && !alternatives)
    fail(
      `${control.id}: source-scoped controls require alternative sources; combined semantics are not inferred`,
    );
  const chosen = select(control, "routeIds", routes);
  // Report the first uncovered source in scenario order.
  if (!base)
    return selected?.sort((a, b) => a.order - b.order) ?? [...sources.values()];
  if (!selected?.every((source) => source.routeIds.length))
    return [base, ...(chosen ?? routes.values())];
  const allowed = new Set(selected.flatMap((source) => source.routeIds));
  const applicable = chosen
    ? chosen.filter((route) => allowed.has(route.id))
    : Array.from(allowed, (id) => routes.get(id)!);
  if (!applicable.length)
    fail(control.id, "sourceIds and routeIds must share a route");
  return [base, ...applicable];
}

function select<T>(control: Item, field: string, entries: Map<string, T>) {
  const ids = control[field];
  if (ids === undefined) return;
  if (!distinct(ids, entries) || !ids.length)
    fail(control.id, `${field} must contain nonempty unique resolved IDs`);
  return ids.map((id) => entries.get(id)!);
}

function checkMarker(graph: Graph, marker: unknown, id: unknown, edge?: Edge) {
  if (!isRecord(marker)) fail(id, "marker must be an object");
  if (!edge) fail(id, "marker needs an effect edge");
  const prefix = `${id}.marker`;
  const [at, x, y, w] = geometry(marker, prefix, ["at", "x", "y", "w"]);
  if (at <= 0 || at >= 1) fail(id, "marker.at must be inside the edge");
  if (w < 180) fail(id, "marker width must be at least 180");
  if (x < 0 || x > graph.width - w || y < 0 || y > graph.height - 72)
    fail(id, "marker label must fit the canvas (height 72)");
  if (edge.path.length < 2) fail(id, "marker edge must have nonzero length");
}

const outcomes = ["blocks", "limits", "detects", "does-not-block", "unknown"];
const bases = ["declared", "verified", "hypothetical", "unverified"];

function validateControl(scenario: Scenario, control: Named) {
  const { graph, steps } = scenario;
  const { id, kind, effect } = control;
  if (kind !== "existing" && kind !== "proposed")
    fail(id, "invalid control kind");
  const evidence = citations(graph.evidence, control);
  references(graph, control, "control");
  const paths = effectCoverage(scenario, control);
  if (effect == null) return;
  if (!isRecord(effect)) fail(id, "effect must be an object");
  const { outcome, basis, traffic, arrival, marker } = effect;
  const blocks = outcome === "blocks";
  const stops = blocks && (traffic === undefined || traffic === "stops");
  if (!member(outcome, outcomes)) fail(id, "invalid control outcome");
  if (!member(basis, bases)) fail(id, "invalid effect basis");
  if ((kind === "proposed") !== (basis === "hypothetical"))
    fail(
      id,
      "proposals require hypothetical basis; existing controls cannot use it",
    );
  if (!evidence) fail(id, "effects require assessment evidence");
  for (const field of ["label", "reason", "conditions", "residual"])
    if (!nonempty(effect[field])) fail(id, `effect.${field} is required`);
  if (traffic !== undefined && !stops && !(blocks && traffic === "continues"))
    fail(id, "traffic must be stops or continues on a blocking effect");
  if (arrival !== undefined && (!stops || typeof arrival !== "boolean"))
    fail(id, "arrival must be a boolean on a traffic-stopping block");

  const edge = lookup(graph.edges, effect.edge);
  if (effect.edge !== undefined) {
    if (!edge) fail(id, "unresolved effect edge");
    for (const path of paths)
      if (!path.edges.has(edge.id)) fail(id, path.missingEdge);
  }
  const step = stepIndex(effect.step, steps.length, `${id}: effect.step`);
  if (step !== undefined && steps[step] !== edge)
    fail(id, "effect edge must match its scenario step");
  if (blocks && basis === "unverified")
    fail(id, "unverified effect cannot block");
  if (stops) {
    if (step === undefined || marker == null)
      fail(id, "blocking needs a step and marker");
    if (scenario.stopError) fail(id, scenario.stopError);
    if (!arrival && paths.some((r) => r.requiredArrivals?.has(step)))
      fail(
        id,
        "beforeStep branch at the stopping decision destination requires arrival:true",
      );
  }
  if (marker != null) checkMarker(graph, marker, id, edge);
}

function validateEvidence(items: Graph["evidence"], assessment: string): void {
  const offsets = [0];
  for (const match of assessment.matchAll(/\r\n?|\n/g))
    offsets.push(match.index + match[0].length);
  if (offsets.at(-1) !== assessment.length) offsets.push(assessment.length);
  for (const { id, quote, startLine, endLine, paths = [] } of items.values()) {
    if (!nonempty(quote)) fail(id, "quotation required");
    const validRange =
      typeof startLine === "bigint" &&
      typeof endLine === "bigint" &&
      startLine >= 1 &&
      startLine <= endLine &&
      endLine < offsets.length;
    const inRange =
      validRange &&
      assessment
        .slice(offsets[Number(startLine) - 1], offsets[Number(endLine)])
        .includes(quote);
    if (!quote.isWellFormed() || (!inRange && !assessment.includes(quote)))
      fail(id, "quotation is not exact assessment text");
    if (startLine !== undefined || endLine !== undefined) {
      if (!validRange) fail(id, "invalid assessment line range");
      if (!inRange) fail(id, "quotation outside stated range");
    }
    if (!resolved(paths)) fail(id, "paths must be an array of strings");
    for (const path of paths)
      if (!path.isWellFormed() || !quote.includes(path))
        fail(id, `cited path not present in quotation: ${path}`);
  }
}

function entersNode(a: Point, b: Point, node: Box): boolean {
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
    const { path } = edge;
    const diagonal = (i: number) =>
      path[i][0] !== path[i + 1][0] && path[i][1] !== path[i + 1][1];
    const last = path.length - 2;
    if (last > 0)
      for (const [index, neighbor, port] of [
        [0, 1, "source"],
        [last, last - 1, "destination"],
      ] as const)
        if (diagonal(index) && !diagonal(neighbor))
          yield `${edge.id}: diagonal ${port} leg meets an axis-aligned segment. Check the adjacent bend.`;
    for (const node of graph.nodes.values())
      if (path.some((point, i) => i && entersNode(path[i - 1], point, node)))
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

// Match the existing explorer's json.dumps(..., ensure_ascii=False) output.
// Integer tokens are bigints, so 1, 1.0 and large integers stay distinct.
function modelJson(value: unknown): string {
  if (Array.isArray(value)) return "[" + value.map(modelJson).join(", ") + "]";
  if (isRecord(value)) {
    const fields = Object.entries(value).map(
      ([key, item]) => modelJson(key) + ": " + modelJson(item),
    );
    return "{" + fields.join(", ") + "}";
  }
  if (typeof value === "string" && !value.isWellFormed())
    fail("UTF-8 cannot encode an unpaired surrogate");
  if (typeof value === "bigint") return String(value);
  if (typeof value !== "number") return JSON.stringify(value);
  if (!Number.isFinite(value))
    fail("Out of range float values are not JSON compliant");
  if (Object.is(value, -0)) return "-0.0";
  const magnitude = Math.abs(value);
  if (magnitude >= 1e16 || (magnitude > 0 && magnitude < 1e-4))
    return value.toExponential().replace(/e-(\d)$/, "e-0$1");
  return Number.isInteger(value) ? value.toFixed(1) : String(value);
}

export function prepareExplorer(modelBytes: Buffer, bytes: Buffer) {
  const source = strictText(modelBytes).replace(/^\ufeff/, "");
  // Distinguish integer step and line numbers from decimal or exponent tokens (even 1.0).
  const model = parseJsonNumbers(source, (value, token) => {
    if (!token)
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
    for (const control of named(controls, `${item.id}: controls`))
      validateControl(scenario, control);
  }
  validateEvidence(graph.evidence, assessment);
  if (
    supplied(model.assessmentSha256) &&
    hash("sha256", bytes) !== model.assessmentSha256
  )
    fail("Assessment SHA256 mismatch");
  return {
    modelJson: modelJson(model),
    assessment,
    nodeCount: graph.nodes.size,
    scenarioCount: graph.scenarios.length,
    warnings: connectorWarnings(graph),
  };
}
