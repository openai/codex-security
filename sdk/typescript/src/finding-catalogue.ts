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
  leadIds: readonly string[] = [],
) {
  const roots = findingGroupRoots(
    groups.values().map((group) => group.filter((id) => id.trim().length > 0)),
  );
  const root = (id: string) => roots.get(id) ?? id;
  const leads = new Set(leadIds.map(root));
  const originalIds = new Set<string>();
  const identityKey = (finding: ComparisonFinding, identity: unknown) => {
    const value = record(identity);
    return value?.["anchor"]
      ? JSON.stringify([
          finding["ruleId"],
          value["anchor"],
          value["instance"] ?? "",
        ])
      : undefined;
  };
  const byId = new Map<string, { issue: string; finding: ComparisonFinding }>();
  for (const side of [before, after]) {
    for (const finding of side) {
      const id = findingIdentity(finding);
      if (id === undefined) continue;
      const issue = root(id);
      byId.set(finding.occurrenceId, { issue, finding });
      const provenance = record(finding["provenance"]);
      const corroborating = provenance?.["corroboratingLeads"];
      if (Array.isArray(corroborating) && corroborating.length)
        leads.add(issue);
      if (record(provenance?.["lead"])) {
        leads.add(issue);
        const key = identityKey(finding, provenance?.["preservedIdentity"]);
        if (key) originalIds.add(key);
      }
    }
  }

  // Standard can reuse a lead's original identity even before a saved match.
  if (originalIds.size)
    for (const { issue, finding } of byId.values()) {
      const key = identityKey(finding, finding["identity"]);
      if (key && originalIds.has(key)) leads.add(issue);
    }

  // Cross-component comparison uses unique occurrence IDs as finding IDs.
  // Its saved groups are explicit matches, with no reused ID to disambiguate.
  if (
    leads.size &&
    byId.entries().every(([id, row]) => findingIdentity(row.finding) === id)
  )
    leads.clear();

  // A saved alias group may already span callers. If several of its
  // IDs are present, a matching site alone cannot select the right one.
  const active = Map.groupBy(byId.values(), ({ issue }) => issue);
  const ambiguous = new Set<string>();
  for (const [issue, rows] of active)
    if (
      leads.has(issue) &&
      rows.some(
        ({ finding }) =>
          findingIdentity(finding) !== findingIdentity(rows[0]!.finding),
      )
    )
      ambiguous.add(issue);

  // A Standard reviewer can reuse an ID for a different caller. When a
  // confirmed match links that ID to a lead, infer recurrences only at the
  // same site. Explicit matches can still connect callers that moved.
  function issueKeys(matches: readonly string[][]) {
    const linked = findingGroupRoots(
      matches
        .values()
        .map((group) => group.flatMap((id) => byId.get(id)?.issue ?? [])),
    );
    const component = (issue: string) => linked.get(issue) ?? issue;
    const sensitive = new Set(leads.values().map(component));
    const confirmed = new Set(matches.flat());
    return (id: string) => {
      const row = byId.get(id);
      if (!row) return JSON.stringify(id);
      const { issue, finding } = row;
      if (!sensitive.has(component(issue))) return JSON.stringify([issue]);
      // Never bridge two explicit caller decisions, even at the same
      // location. Two callers can have exchanged lines.
      return JSON.stringify(
        confirmed.has(id) || ambiguous.has(issue)
          ? id
          : [findingIdentity(finding), sourceSites(finding)],
      );
    };
  }

  const issueKey = issueKeys([]);
  // A match can make an ordinary identity site-sensitive too. Expose
  // its earlier sites to the reviewer before asking for that decision.
  const activeLead = active.keys().some((issue) => leads.has(issue));
  const history = Map.groupBy(before, (finding) => {
    const key = issueKey(finding.occurrenceId);
    return activeLead ? JSON.stringify([key, sourceSites(finding)]) : key;
  });
  const catalogue = new Map<string, readonly ComparisonFinding[]>();
  for (const occurrences of history.values()) {
    catalogue.set(occurrences.at(-1)!.occurrenceId, occurrences);
  }
  return { issueKeys, catalogue };
}

function sourceSites(finding: ComparisonFinding) {
  const locations = finding["locations"];
  if (!Array.isArray(locations)) return;
  const controls = locations.filter(
    (row) => record(row)?.["role"] === "root_control",
  );
  return (controls.length ? controls : locations)
    .map((value) => {
      const row = record(value);
      return JSON.stringify([
        row?.["path"],
        row?.["startLine"],
        row?.["endLine"] ?? row?.["startLine"],
        row?.["role"],
      ]);
    })
    .sort();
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
  const attackPath = record(finding["attackPath"]);
  const dataFlow =
    attackPath?.["dataFlow"] ??
    attackPath?.["data_flow"] ??
    attackPath?.["dataflow"];
  const locations = Array.isArray(finding["locations"])
    ? finding["locations"].flatMap((value) => {
        const location = record(value);
        return location === undefined ? [] : [location];
      })
    : [];
  let controls = locations.filter(
    (location) => location["role"] === "root_control",
  );
  if (controls.length === 0) {
    controls = locations.filter((location) =>
      ["expected_control", "concrete_implementation"].includes(
        String(location["role"]),
      ),
    );
  }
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
          : record(rootCause)?.["summary"]) ?? finding["summary"],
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

function record(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function pick(value: unknown, fields: readonly string[]): unknown {
  if (typeof value === "string") return value;
  const object = record(value);
  return object === undefined
    ? undefined
    : present(
        Object.fromEntries(fields.map((field) => [field, object[field]])),
      );
}

function present(value: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(value).filter(
      ([, item]) =>
        item !== undefined &&
        item !== null &&
        item !== "" &&
        (!Array.isArray(item) || item.length > 0) &&
        (record(item) === undefined || Object.keys(item as object).length > 0),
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
