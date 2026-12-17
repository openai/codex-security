import { asRecord, isRecord } from "./record.js";

export type ComparisonFinding = { occurrenceId: string } & Record<
  string,
  unknown
>;

export function findingIdentity(finding: ComparisonFinding) {
  const id = finding["findingId"];
  return typeof id === "string" && id.trim().length > 0 ? id : undefined;
}

export function findingHistory(
  before: readonly ComparisonFinding[],
  after: readonly ComparisonFinding[] = [],
  groups: readonly (readonly string[])[] = [],
) {
  const roots = findingGroupRoots(
    groups.values().map((group) => group.filter((id) => id.trim().length > 0)),
  );
  // Globally unique occurrence IDs let the first member identify each issue.
  const firstByIssue = new Map<string, string>();
  const aliases = new Map<string, string>();
  for (const side of [before, after]) {
    for (const finding of side) {
      const id = findingIdentity(finding);
      if (id === undefined) continue;
      const issue = roots.get(id) ?? id;
      const first = firstByIssue.get(issue);
      if (first === undefined) firstByIssue.set(issue, finding.occurrenceId);
      else aliases.set(finding.occurrenceId, first);
    }
  }
  const issueKey = (id: string) => aliases.get(id) ?? id;
  const history = Map.groupBy(before, ({ occurrenceId }) =>
    issueKey(occurrenceId),
  );
  const catalogue = new Map<string, readonly ComparisonFinding[]>();
  for (const occurrences of history.values()) {
    catalogue.set(occurrences.at(-1)!.occurrenceId, occurrences);
  }
  return { issueKey, catalogue };
}

export function catalogueCard(occurrences: readonly ComparisonFinding[]) {
  const latest = occurrences.at(-1)!;
  const card = compactFinding(latest);
  if (occurrences.length > 1) {
    const seen = new Set<string>();
    const aliases = occurrences.slice(0, -1).flatMap((finding) => {
      const value = Object.fromEntries(
        Object.entries(compactFinding(finding)).filter(
          ([field, value]) =>
            field !== "occurrenceId" &&
            field !== "findingId" &&
            JSON.stringify(value) !== JSON.stringify(card[field]),
        ),
      );
      if (Object.keys(value).length === 0) return [];
      const key = JSON.stringify(value);
      if (seen.has(key)) return [];
      seen.add(key);
      return [value];
    });
    card["occurrenceCount"] = occurrences.length;
    if (aliases.length > 0) card["earlierDescriptions"] = aliases;
  }
  const findingId = findingIdentity(occurrences[0]!);
  if (findingId !== undefined) card["issueId"] = findingId;
  return card;
}

export function compactFinding(finding: ComparisonFinding): ComparisonFinding {
  const rootCause = finding["rootCause"] ?? finding["root_cause"];
  const attackPath = asRecord(finding["attackPath"]);
  const dataFlow =
    attackPath?.["dataFlow"] ??
    attackPath?.["data_flow"] ??
    attackPath?.["dataflow"];
  const locations = Array.isArray(finding["locations"])
    ? finding["locations"].flatMap((item) => (isRecord(item) ? [item] : []))
    : [];
  const isFallback = (role: unknown) =>
    role === "expected_control" || role === "concrete_implementation";
  let controls = locations.filter(
    (location) => location["role"] === "root_control",
  );
  if (controls.length === 0)
    controls = locations.filter((location) => isFallback(location["role"]));
  if (controls.length === 0) controls = locations.slice(0, 1);

  return {
    occurrenceId: finding.occurrenceId,
    ...present({
      findingId: finding["findingId"],
      title: finding["title"],
      identity: pick(finding["identity"], ["anchor", "instance"]),
      ruleId: finding["ruleId"],
      taxonomy: pick(finding["taxonomy"], ["category", "cwe"]),
      rootCause:
        (typeof rootCause === "string"
          ? rootCause
          : asRecord(rootCause)?.["summary"]) ?? finding["summary"],
      remediation: finding["remediation"],
      locations: controls.map((location) =>
        pick(location, ["path", "startLine", "endLine", "role"]),
      ),
      attackPath: present({
        dataFlow: pick(dataFlow, ["source", "sink"]),
        reachability: pick(attackPath?.["reachability"], [
          "attacker",
          "entrypoint",
        ]),
      }),
      affectedComponent: finding["affectedComponent"],
      boundaryCrossed: finding["boundaryCrossed"],
    }),
  };
}

function pick(value: unknown, fields: readonly string[]) {
  if (typeof value === "string") return value;
  if (isRecord(value)) return present(value, fields);
}

function present(value: Record<string, unknown>, fields?: readonly string[]) {
  const entries = fields
    ? fields.map((key): [string, unknown] => [key, value[key]])
    : Object.entries(value);
  return Object.fromEntries(
    entries.filter(
      ([, item]) =>
        item !== undefined &&
        item !== null &&
        item !== "" &&
        (!Array.isArray(item) || item.length > 0) &&
        (!isRecord(item) || Object.keys(item).length > 0),
    ),
  );
}

/** @internal */
export function findingGroupRoots(
  groups: Iterable<readonly string[]>,
): ReadonlyMap<string, string> {
  const parents = new Map<string, string>();
  const root = (identity: string): string => {
    if (!parents.has(identity)) parents.set(identity, identity);
    const path: string[] = [];
    let current = identity;
    while (parents.get(current) !== current) {
      path.push(current);
      current = parents.get(current)!;
    }
    for (const item of path) parents.set(item, current);
    return current;
  };
  for (const group of groups) {
    if (!group.length) continue;
    const first = root(group[0]!);
    for (let i = 1; i < group.length; i++) parents.set(root(group[i]!), first);
  }
  for (const id of parents.keys()) root(id);
  return parents;
}
