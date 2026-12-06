import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { parseArgs } from "node:util";
import { isRecord } from "../record";
import {
  filesystemErrorMessage,
  mkdir,
  normalizePath,
  readFile,
  writeFile,
} from "./helper-files";
import { parseJsonNumbers, stringifyJson } from "./json";
import { sameFile } from "./inventory-paths";
import { decodePosixBytes } from "./posix-path";
import { decodeUtf8 } from "./utf8";

type Item = Record<string, unknown>;
type NamedItem = Item & { id: string };
type Point = [number, number];
type Box = {
  id: string;
  kind: unknown;
  x: number;
  y: number;
  w: number;
  h: number;
};
type Edge = { id: string; from: string; to: string; points: Point[] };
type Graph = {
  width: number;
  height: number;
  nodes: Map<string, Box>;
  edges: Map<string, Edge>;
  evidence: Map<string, NamedItem>;
};
type Route = {
  id: string;
  edges: Set<string>;
  requiredArrivals: Set<number>;
};

function check(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function records(value: unknown, message: string): Item[] {
  check(Array.isArray(value) && value.every(isRecord), message);
  return value;
}

function hasId(item: Item): item is NamedItem {
  return typeof item.id === "string" && item.id.length > 0;
}

function unique(ids: unknown[]): boolean {
  return new Set(ids).size === ids.length;
}

function indexed(key: string, value: unknown): Map<string, NamedItem> {
  const items = records(value, `${key} must be a list`);
  check(items.every(hasId), `${key}: nonempty string IDs required`);
  const index = new Map(items.map((item) => [item.id, item]));
  check(index.size === items.length, `${key}: duplicate IDs`);
  return index;
}

function strings(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((id) => typeof id === "string");
}

function resolved(
  value: unknown,
  index: { has(id: string): boolean },
): value is string[] {
  return strings(value) && value.every((id) => index.has(id));
}

function scoped(
  value: unknown,
  index: { has(id: string): boolean },
): value is string[] {
  return resolved(value, index) && value.length > 0 && unique(value);
}

function ids(item: Item, field: string, id = item.id): string[] {
  const values = item[field];
  if (values === undefined) return [];
  check(strings(values), `${id}: ${field} must be an array of string IDs`);
  return values;
}

function refs(graph: Graph, item: Item, id = item.id): void {
  for (const ref of ids(item, "evidence", id))
    check(graph.evidence.has(ref), `${id}: unresolved evidence ${ref}`);
}

function supplied(value: unknown): boolean {
  if (Array.isArray(value)) return value.length > 0;
  if (isRecord(value)) return Object.keys(value).length > 0;
  return Boolean(value);
}

function nonempty(value: unknown): value is string {
  // Match str.strip() in the original model contract, including the four information separators.
  return (
    typeof value === "string" && /[^\p{White_Space}\u001c-\u001f]/u.test(value)
  );
}

function finite(value: unknown, label: string): number {
  check(
    (typeof value === "number" || typeof value === "bigint") &&
      Number.isFinite(Number(value)),
    `${label}: finite number required`,
  );
  return Number(value);
}

function stepNumber(value: unknown, length: number, label: string): number {
  check(
    typeof value === "bigint" && value >= 1 && value <= length,
    `${label} must be a one-based scenario step`,
  );
  return Number(value);
}

function box(item: NamedItem): Box {
  const { id, kind } = item;
  const x = finite(item.x, `${id}.x`);
  const y = finite(item.y, `${id}.y`);
  const w = finite(item.w, `${id}.w`);
  const h = finite(item.h, `${id}.h`);
  check(w > 0 && h > 0, `${id}: dimensions must be positive`);
  check(typeof item.title === "string", `${id}.title must be a string`);
  return { id, kind, x, y, w, h };
}

function edge(item: NamedItem, nodes: Graph["nodes"]): Edge {
  const { id, from, to, label, points } = item;
  check(
    label == null || typeof label === "string",
    `${id}.label must be a string when supplied`,
  );
  check(
    typeof from === "string" &&
      nodes.has(from) &&
      typeof to === "string" &&
      nodes.has(to),
    `${id}: unresolved endpoint`,
  );
  check(
    Array.isArray(points) && points.length >= 2,
    `${id}: at least two route points required`,
  );
  const path = points.map((point): Point => {
    check(Array.isArray(point) && point.length === 2, `${id}: point needs x,y`);
    return [finite(point[0], id), finite(point[1], id)];
  });
  finite(item.labelX, `${id}.labelX`);
  finite(item.labelY, `${id}.labelY`);
  return { id, from, to, points: path };
}

function sourceRoles(
  graph: Graph,
  value: unknown,
  label: string,
  routes?: Set<unknown>,
): Map<string, NamedItem> {
  const sources = records(value, `${label}: source roles must be an array`);
  check(
    sources.every(hasId) && unique(sources.map((s) => s.id)),
    `${label}: source role IDs must be unique nonempty strings`,
  );
  for (const source of sources) {
    const node =
      typeof source.node === "string" && graph.nodes.get(source.node);
    check(
      node || (source.node === null && routes),
      `${label}: source node must resolve or explicitly be null`,
    );
    const kinds = routes
      ? ["adversary", "compromised-component", "untrusted-input", "unknown"]
      : ["authorized-user"];
    check(
      typeof source.kind === "string" && kinds.includes(source.kind),
      `${label}: invalid source role kind`,
    );
    if (!routes)
      check(
        node && node.kind === "actor",
        `${label}: authorized user needs an actor node, not its receiving component`,
      );
    const fields = routes
      ? ["label", "description", "authority"]
      : ["label", "description"];
    for (const field of fields)
      check(nonempty(source[field]), `${label}: source role requires ${field}`);
    check(
      Array.isArray(source.evidence) && source.evidence.length,
      `${label}: source role requires assessment evidence`,
    );
    refs(graph, source);
    if (routes) {
      check(
        typeof source.basis === "string" &&
          ["scenario-assumption", "assessment-observed", "unknown"].includes(
            source.basis,
          ),
        `${label}: source role requires explicit basis`,
      );
      if (source.routeIds !== undefined)
        check(
          scoped(source.routeIds, routes),
          `${label}: source routeIds must resolve to scenario routes`,
        );
    }
  }
  return new Map(sources.map((source) => [source.id, source]));
}

function continuous(edges: Edge[]): boolean {
  return edges.every((edge, i) => !i || edges[i - 1].to === edge.from);
}

function chain(
  graph: Graph,
  item: Item,
  scenario: string,
  route: string,
): Edge[] {
  check(
    resolved(item.edges, graph.edges) && item.edges.length,
    `${scenario}: route needs resolved edges`,
  );
  check(unique(item.edges), `${scenario}: route cannot repeat an edge`);
  const edges = item.edges.map((id) => graph.edges.get(id)!);
  check(continuous(edges), `${scenario}: disconnected route`);
  check(
    Array.isArray(item.evidence) && item.evidence.length,
    `${scenario}: route requires assessment evidence`,
  );
  refs(graph, item, route);
  return edges;
}

function validateRoute(
  graph: Graph,
  scenario: NamedItem,
  steps: Item[],
  route: Item,
): Route {
  const { id } = scenario;
  check(
    hasId(route) && supplied(route.label),
    `${id}: route ID and label required`,
  );
  check(
    scenario.focusNodes !== undefined,
    `${id}: routes require explicit focusNodes (may be empty)`,
  );
  const main = chain(graph, route, id, route.id);
  const positions = new Map(main.map((edge, i) => [edge.id, i]));
  const decisions = steps.map((step) =>
    typeof step.edge === "string" ? (positions.get(step.edge) ?? -1) : -1,
  );
  check(
    decisions.every((p, i) => p >= 0 && (!i || decisions[i - 1] < p)),
    `${id}: route must contain the scenario steps in order`,
  );
  const firstVisit = new Map([[main[0].from, -1]]);
  for (const [index, edge] of main.entries())
    if (!firstVisit.has(edge.to)) firstVisit.set(edge.to, index);
  const attached = new Set(firstVisit.keys());
  const validated: Route = {
    id: route.id,
    edges: new Set(positions.keys()),
    requiredArrivals: new Set(),
  };
  const { branches = [] } = route;
  for (const branch of records(branches, `${id}: branches must be an array`)) {
    const edges = chain(graph, branch, id, route.id);
    const from = edges[0].from;
    check(attached.has(from), `${id}: unattached route branch`);
    check(
      !edges.some((e) => positions.has(e.id)),
      `${id}: branch repeats a main route edge`,
    );
    check(
      branch.beforeStep === undefined || branch.afterStep === undefined,
      `${id}: branch cannot have both beforeStep and afterStep`,
    );
    if (branch.afterStep !== undefined)
      stepNumber(branch.afterStep, steps.length, `${id}: afterStep`);
    if (branch.beforeStep !== undefined) {
      const beforeStep = stepNumber(
        branch.beforeStep,
        steps.length,
        `${id}: beforeStep`,
      );
      const decision = decisions[beforeStep - 1];
      const first = firstVisit.get(from);
      check(
        first !== undefined && first <= decision,
        `${id}: beforeStep branch must start on the route at or before its decision`,
      );
      if (main[decision].to === from)
        validated.requiredArrivals.add(beforeStep);
    }
    for (const e of edges) {
      attached.add(e.to);
      validated.edges.add(e.id);
    }
  }
  return validated;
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
  id: string,
  edge?: Edge,
): void {
  check(isRecord(marker), `${id}: marker must be an object`);
  check(edge, `${id}: marker needs an effect edge`);
  const at = finite(marker.at, `${id}.marker.at`);
  const x = finite(marker.x, `${id}.marker.x`);
  const y = finite(marker.y, `${id}.marker.y`);
  const w = finite(marker.w, `${id}.marker.w`);
  check(at > 0 && at < 1, `${id}: marker.at must be inside the edge`);
  check(w >= 180, `${id}: marker width must be at least 180`);
  check(
    x >= 0 && x <= graph.width - w && y >= 0 && y <= graph.height - 72,
    `${id}: marker label must fit the canvas (height 72)`,
  );
  check(
    !segments(edge.points).next().done,
    `${id}: marker edge must have nonzero length`,
  );
}

type Scenario = {
  steps: Edge[];
  sources: Map<string, NamedItem>;
  alternatives: boolean;
  unorderedAlternatives: boolean;
  routes: Map<string, Route>;
  edges: Set<string>;
  continuous: boolean;
  uniqueSteps: boolean;
};

function applicableRoutes(
  scenario: Scenario,
  routeIds?: string[],
  sourceIds?: string[],
): Route[] {
  const { routes, sources } = scenario;
  const selected = routeIds
    ? routeIds.map((id) => routes.get(id)!)
    : Array.from(routes.values());
  if (!sourceIds) return selected;
  const allowed = new Set<string>();
  for (const id of sourceIds) {
    const source = sources.get(id)!;
    if (source.routeIds === undefined) return selected;
    for (const route of ids(source, "routeIds")) allowed.add(route);
  }
  return selected.filter((r) => allowed.has(r.id));
}

function controlKey(id: unknown): unknown {
  // Legacy scalar IDs use Python equality, where true, 1 and 1.0 share a key.
  if (typeof id === "boolean") return id ? 1n : 0n;
  if (typeof id === "number" && Number.isInteger(id)) return BigInt(id);
  return id;
}

function validateControl(
  graph: Graph,
  scenario: Scenario,
  control: Item,
): void {
  const { steps, sources, routes, alternatives } = scenario;
  const { kind, effect, sourceIds, routeIds } = control;
  check(control.id !== undefined, "'id'");
  check(
    control.id === null || typeof control.id !== "object",
    "control ID must be a scalar",
  );
  const id = String(control.id);
  check(
    kind === "existing" || kind === "proposed",
    `${id}: invalid control kind`,
  );
  refs(graph, control);
  check(
    resolved(ids(control, "nodes"), graph.nodes),
    `${id}: unresolved control node`,
  );
  check(
    resolved(ids(control, "edges"), graph.edges),
    `${id}: unresolved control edge`,
  );
  if (sourceIds !== undefined) {
    check(
      scoped(sourceIds, sources),
      `${id}: sourceIds must contain nonempty unique resolved IDs`,
    );
    check(
      alternatives,
      `${id}: source-scoped controls require alternative sources; combined semantics are not inferred`,
    );
  }
  if (routeIds !== undefined)
    check(
      scoped(routeIds, routes),
      `${id}: routeIds must contain nonempty unique resolved IDs`,
    );
  if (effect == null) return;
  check(isRecord(effect), `${id}: effect must be an object`);
  const { outcome, basis, traffic, arrival, marker } = effect;
  const blocks = outcome === "blocks";
  const stops = blocks && (traffic === undefined || traffic === "stops");
  check(
    typeof outcome === "string" &&
      ["blocks", "limits", "detects", "does-not-block", "unknown"].includes(
        outcome,
      ),
    `${id}: invalid control outcome`,
  );
  check(
    typeof basis === "string" &&
      ["declared", "verified", "hypothetical", "unverified"].includes(basis),
    `${id}: invalid effect basis`,
  );
  check(
    (kind === "proposed") === (basis === "hypothetical"),
    `${id}: proposals require hypothetical basis; existing controls cannot use it`,
  );
  check(
    ids(control, "evidence").length,
    `${id}: effects require assessment evidence`,
  );
  for (const field of ["label", "reason", "conditions", "residual"])
    check(nonempty(effect[field]), `${id}: effect.${field} is required`);
  if (traffic !== undefined)
    check(
      blocks && (traffic === "stops" || traffic === "continues"),
      `${id}: traffic must be stops or continues on a blocking effect`,
    );
  if (arrival !== undefined)
    check(
      stops && typeof arrival === "boolean",
      `${id}: arrival must be a boolean on a traffic-stopping block`,
    );

  const applicable = applicableRoutes(scenario, routeIds, sourceIds);
  const edge =
    typeof effect.edge === "string" ? graph.edges.get(effect.edge) : undefined;
  if (effect.edge !== undefined) {
    check(edge, `${id}: unresolved effect edge`);
    if (scenario.unorderedAlternatives && sources.size) {
      const scope = sourceIds && new Set(sourceIds);
      for (const source of sources.values()) {
        if (scope && !scope.has(source.id)) continue;
        check(
          source.relatedEdges === undefined
            ? scenario.edges.has(edge.id)
            : ids(source, "relatedEdges").includes(edge.id),
          `${id}: effect edge is outside source ${source.id}`,
        );
      }
    } else {
      check(
        scenario.edges.has(edge.id),
        `${id}: effect edge is outside this scenario`,
      );
    }
    check(
      applicable.every((r) => r.edges.has(edge.id)),
      `${id}: effect edge must occur in each applicable route`,
    );
  }
  const step =
    effect.step === undefined
      ? undefined
      : stepNumber(effect.step, steps.length, `${id}: effect.step`);
  if (step !== undefined)
    check(
      steps[step - 1] === edge,
      `${id}: effect edge must match its scenario step`,
    );
  if (blocks)
    check(basis !== "unverified", `${id}: unverified effect cannot block`);
  if (stops) {
    check(
      step !== undefined && marker != null,
      `${id}: blocking needs a step and marker`,
    );
    check(
      scenario.continuous,
      `${id}: blocking needs a continuous ordered path; separate independent branches`,
    );
    check(
      scenario.uniqueSteps,
      `${id}: blocking cannot reuse an edge; separate repeated traversals`,
    );
    if (!arrival)
      check(
        !applicable.some((route) => route.requiredArrivals.has(step)),
        `${id}: beforeStep branch at the stopping decision destination requires arrival:true`,
      );
  }
  if (marker != null) validateMarker(graph, marker, id, edge);
}

function validateScenario(graph: Graph, scenario: NamedItem): void {
  const {
    id,
    sourceMode,
    focusNodes,
    routes = [],
    sources = [],
    controls = [],
  } = scenario;
  refs(graph, scenario);
  const steps = records(
    scenario.steps,
    `${id}: steps array required (may be empty)`,
  );
  check(
    resolved(ids(scenario, "affectedNodes"), graph.nodes),
    `${id}: unresolved affected node`,
  );
  const affectedEdges = ids(scenario, "affectedEdges");
  check(
    resolved(affectedEdges, graph.edges),
    `${id}: unresolved affected edge`,
  );
  if (focusNodes !== undefined)
    check(resolved(focusNodes, graph.nodes), `${id}: unresolved focus node`);
  const routeItems = records(routes, `${id}: routes must be an array`);
  const routeIds = new Set(routeItems.map((r) => r.id));
  check(routeIds.size === routeItems.length, `${id}: duplicate route ID`);
  const actors = sourceRoles(graph, sources, id, routeIds);
  const alternatives = sourceMode === "alternatives";
  const unorderedAlternatives =
    alternatives && !steps.length && !routeItems.length;
  if (actors.size > 1 || sourceMode !== undefined)
    check(
      alternatives || sourceMode === "combined",
      `${id}: multiple sources need explicit sourceMode`,
    );
  for (const source of actors.values()) {
    for (const [field, index] of [
      ["relatedNodes", graph.nodes],
      ["relatedEdges", graph.edges],
    ] as const) {
      const values = source[field];
      if (values === undefined) continue;
      check(
        unorderedAlternatives,
        `${source.id}: source relationships require alternative unordered views without routes`,
      );
      check(
        resolved(values, index) && unique(values),
        `${source.id}: ${field} must contain unique resolved IDs (may be empty)`,
      );
    }
  }
  const paths = new Map<string, Route>();
  const edges = new Set(affectedEdges);
  for (const item of routeItems) {
    const route = validateRoute(graph, scenario, steps, item);
    paths.set(route.id, route);
    for (const id of route.edges) edges.add(id);
  }
  const ordered = steps.map((step) => {
    check(
      resolved([step.from, step.to], graph.nodes),
      `${id}: unresolved step node`,
    );
    const edge = typeof step.edge === "string" && graph.edges.get(step.edge);
    check(edge, `${id}: unresolved step edge`);
    check(
      edge.from === step.from && edge.to === step.to,
      `${id}: step edge does not connect stated nodes`,
    );
    edges.add(edge.id);
    return edge;
  });
  const items = records(controls, `${id}: controls must be an array`);
  check(
    unique(items.map((c) => controlKey(c.id))),
    `${id}: duplicate control ID`,
  );
  const scope = {
    steps: ordered,
    routes: paths,
    sources: actors,
    alternatives,
    unorderedAlternatives,
    edges,
    continuous: paths.size > 0 || continuous(ordered),
    uniqueSteps: unique(ordered),
  };
  for (const control of items) validateControl(graph, scope, control);
}

function validateEvidence(items: Graph["evidence"], assessment: string): void {
  const offsets = [0];
  for (const match of assessment.matchAll(/\r\n?|\n/g))
    offsets.push(match.index + match[0].length);
  if (offsets.at(-1) !== assessment.length) offsets.push(assessment.length);
  for (const { id, quote, startLine, endLine, paths = [] } of items.values()) {
    check(nonempty(quote), `${id}: quotation required`);
    check(
      quote.isWellFormed() && assessment.includes(quote),
      `${id}: quotation is not exact assessment text`,
    );
    if (startLine !== undefined || endLine !== undefined) {
      check(
        typeof startLine === "bigint" &&
          typeof endLine === "bigint" &&
          1 <= startLine &&
          startLine <= endLine &&
          endLine < offsets.length,
        `${id}: invalid assessment line range`,
      );
      check(
        assessment
          .slice(offsets[Number(startLine) - 1], offsets[Number(endLine)])
          .includes(quote),
        `${id}: quotation outside stated range`,
      );
    }
    check(strings(paths), `${id}: paths must be an array of strings`);
    for (const path of paths)
      check(
        path.isWellFormed() && quote.includes(path),
        `${id}: cited path not present in quotation: ${path}`,
      );
  }
}

function validate(model: unknown, assessment: string, bytes: Buffer) {
  check(isRecord(model), "model must be an object");
  const {
    regions = [],
    metadata,
    canvas,
    overviewEdges,
    participants = [],
    assessmentSha256,
  } = model;
  const nodes = indexed("nodes", model.nodes);
  const edges = indexed("edges", model.edges);
  const scenarios = indexed("scenarios", model.scenarios);
  const evidence = indexed("evidence", model.evidence);
  const boundaries = indexed("regions", regions);
  check(nodes.size, "At least one node is required");
  if (metadata !== undefined) {
    check(
      Array.isArray(metadata),
      "metadata must be an array of {label, value} objects",
    );
    for (const [i, item] of metadata.entries())
      check(
        isRecord(item) &&
          typeof item.label === "string" &&
          typeof item.value === "string",
        `metadata[${i}] must have string label and value`,
      );
  }
  check(isRecord(canvas), "'canvas'");
  const width = finite(canvas.width, "canvas.width");
  check(width > 0, "canvas.width must be positive");
  const height = finite(canvas.height, "canvas.height");
  check(height > 0, "canvas.height must be positive");
  const graph: Graph = {
    width,
    height,
    nodes: new Map(),
    edges: new Map(),
    evidence,
  };
  for (const n of nodes.values()) graph.nodes.set(n.id, box(n));
  for (const r of boundaries.values()) box(r);
  for (const e of edges.values()) graph.edges.set(e.id, edge(e, graph.nodes));
  if (overviewEdges !== undefined)
    check(
      resolved(overviewEdges, edges) && unique(overviewEdges),
      "overviewEdges must contain unique resolved edge IDs (may be empty)",
    );
  for (const node of nodes.values()) {
    check(
      node.subtitle == null || typeof node.subtitle === "string",
      `${node.id}.subtitle must be a string when supplied`,
    );
    refs(graph, node);
  }
  sourceRoles(graph, participants, "participants");
  for (const scenario of scenarios.values()) validateScenario(graph, scenario);
  validateEvidence(evidence, assessment);
  if (supplied(assessmentSha256))
    check(
      createHash("sha256").update(bytes).digest("hex") === assessmentSha256,
      "Assessment SHA256 mismatch",
    );
  return { graph, scenarioCount: scenarios.size };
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

function strictText(bytes: Buffer): string {
  const text = decodePosixBytes(bytes);
  const invalid = /[\udc80-\udcff]/u.exec(text);
  if (invalid) {
    const offset = Buffer.byteLength(text.slice(0, invalid.index));
    const byte = bytes[offset];
    let reason = "invalid start byte";
    let end = offset;
    if (byte >= 0xc2 && byte <= 0xf4) {
      const count = byte < 0xe0 ? 2 : byte < 0xf0 ? 3 : 4;
      let min = byte === 0xe0 ? 0xa0 : byte === 0xf0 ? 0x90 : 0x80;
      let max = byte === 0xed ? 0x9f : byte === 0xf4 ? 0x8f : 0xbf;
      while (
        end + 1 < offset + count &&
        bytes[end + 1] >= min &&
        bytes[end + 1] <= max
      ) {
        end++;
        min = 0x80;
        max = 0xbf;
      }
      reason =
        end + 1 === bytes.length
          ? "unexpected end of data"
          : "invalid continuation byte";
    }
    const location =
      end === offset
        ? `byte 0x${byte.toString(16)} in position ${offset}`
        : `bytes in position ${offset}-${end}`;
    throw new Error(`'utf-8' codec can't decode ${location}: ${reason}`);
  }
  return text;
}

function embed(json: string): string {
  return json
    .replaceAll("<", "\\u003c")
    .replaceAll(">", "\\u003e")
    .replaceAll("&", "\\u0026");
}

function render(assets: string, model: string, assessment: string): string {
  const asset = (name: string) => decodeUtf8(readFile(join(assets, name)));
  const replacements: Record<string, string> = {
    __MODEL_JSON__: embed(model),
    __ASSESSMENT_JSON__: embed(JSON.stringify(assessment)),
    __CONTROL_EFFECTS_JS__: asset("control-effects.js"),
    __ROUTE_PATHS_JS__: asset("route-paths.js"),
    __SOURCE_ROLES_JS__: asset("source-roles.js"),
    __EXPLORER_CSS__: asset("explorer.css"),
    __SVG_LAYOUT_JS__: asset("svg-layout.js"),
    __EXPLORER_JS__: asset("explorer.js"),
  };
  const tokens = new RegExp(Object.keys(replacements).join("|"), "g");
  return asset("explorer.html").replace(tokens, (token) => replacements[token]);
}

function checkEncoding(value: unknown): void {
  if (typeof value === "number")
    check(
      Number.isFinite(value),
      "Out of range float values are not JSON compliant",
    );
  if (typeof value === "string")
    check(value.isWellFormed(), "UTF-8 cannot encode an unpaired surrogate");
  if (Array.isArray(value)) value.forEach(checkEncoding);
  if (isRecord(value)) {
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
    check(
      token && "rawJSON" in JSON,
      "build-explorer requires Node.js 22.13.0 or later. Set CODEX_MCP_NODE_PATH to a supported Node executable.",
    );
    return /^-?\d+$/.test(token) ? BigInt(token) : value;
  });
  const assessment = strictText(bytes);
  const { graph, scenarioCount } = validate(model, assessment, bytes);
  checkEncoding(model);
  return {
    graph,
    scenarioCount,
    modelJson: stringifyJson(model, 0),
    assessment,
  };
}

export function buildExplorerCommand(
  args: string[],
  pluginDir: string,
): number {
  const usage =
    "usage: launch_codex_security_mcp[.cmd] --helper build-explorer <model.json> --assessment <threat-model.md> --output <explorer.html>";
  try {
    const { values, positionals } = parseArgs({
      args,
      allowPositionals: true,
      options: {
        assessment: { type: "string" },
        output: { type: "string" },
        help: { type: "boolean", short: "h" },
      },
    });
    if (values.help) {
      console.log(usage);
      return 0;
    }
    check(
      positionals.length === 1 &&
        values.assessment !== undefined &&
        values.output !== undefined,
      usage,
    );
    const modelPath = normalizePath(positionals[0]);
    const assessmentPath = normalizePath(values.assessment);
    const output = normalizePath(values.output);
    const { graph, scenarioCount, modelJson, assessment } = prepareExplorer(
      readFile(modelPath),
      readFile(assessmentPath),
    );
    const assets = join(
      pluginDir,
      "skills",
      "threat-model-visualize",
      "assets",
    );
    const html = render(assets, modelJson, assessment);
    mkdir(dirname(output));
    check(
      !sameFile(output, modelPath) && !sameFile(output, assessmentPath),
      "output must not overwrite the model or assessment input",
    );
    writeFile(output, [Buffer.from(html)]);
    console.log(
      `Built ${output} (${graph.nodes.size} nodes, ${scenarioCount} scenarios)`,
    );
    for (const warning of connectorWarnings(graph))
      console.log(`Connector warning: ${warning}`);
    return 0;
  } catch (error) {
    console.error("Build error: " + filesystemErrorMessage(error));
    return 2;
  }
}
