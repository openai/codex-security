import type { Detail, TicketLabel } from "../types.ts";
import { markup, type Markup, offset, pager, ticketPath } from "./html.ts";

function excerpt(value = "") {
  let code = false;
  const passages = value
    .slice(0, 8192)
    .split(/\r?\n\r?\n/)
    .map((block) =>
      block
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter((s) => {
          if (/^(?:\x60{3}|~~~)/.test(s)) {
            code = !code;
            return false;
          }
          return s && !code && !s.startsWith("#");
        })
        .join(" ")
        .replace(/\x60/g, ""),
    )
    .filter(Boolean);
  const prose = passages.filter((p) => !/^([-*] |\|)/.test(p));
  const sentence = prose
    .flatMap((p) => p.split(/(?<=\.) /))
    .find((s) => s.split(/\s+/).length >= 7 && !/\b[0-9a-f]{16,}\b/i.test(s));
  const chars = Array.from(sentence ?? prose[0] ?? passages[0] ?? "");
  if (chars.length <= 220) return chars.join("");
  return (
    chars
      .slice(0, 220)
      .join("")
      .replace(/\s+\S+$/, "") + "…"
  );
}
function node(label: TicketLabel, latest?: string) {
  const line = label.briefing?.trim().split("\n")[0] ?? "";
  const match = /^(\w[\w-]*) (\w+-[\w/-]+)(?:: | — |$)/;
  const declared = line.startsWith("# ") ? line.slice(2).match(match) : null;
  const titled = label.title.match(match);
  const kind =
    declared && titled && declared[1] === titled[1] && declared[2] === titled[2]
      ? declared[1]
      : "";
  const report = excerpt(latest),
    text = report || excerpt(label.briefing);
  return markup`<strong>${label.title}</strong><span class="graph-meta">${kind && kind + " · "}${label.stage}</span>
    ${text && markup`<span class="graph-context"><b>${report ? "Latest report" : "Original assignment"}</b><br>${text}</span>`}`;
}

export function relationships(d: Detail, url: URL) {
  const t = d.ticket,
    start = offset(url, "relations");
  const incoming = new Map<string, Markup[]>(),
    outgoing = new Map<string, Markup[]>(),
    self: Markup[] = [];
  function edge(
    id: string,
    kind: string,
    group: Map<string, Markup[]>,
    revision?: number,
  ) {
    const source = ticketPath(t.board_id, group === incoming ? id : t.id);
    const label = markup`<span class="graph-predicate">${kind}
      ${revision ? markup`<a class="graph-evidence" href="${source}?revision=${revision}#recorded-context" aria-label="Source for ${kind}, revision ${revision}">Source · r${revision}</a>` : null}</span>`;
    if (id === t.id) self.push(label);
    else if (d.peers?.[id]) {
      if (!group.has(id)) group.set(id, []);
      group.get(id)!.push(label);
    }
  }
  t.dependencies
    ?.slice(start, start + 20)
    .forEach((id) => edge(id, "Depends on", outgoing));
  d.dependents?.forEach((id) => edge(id, "Depends on", incoming));
  if (t.parent && !start) edge(t.parent, "Created this ticket", incoming);
  d.children?.forEach((id) => edge(id, "Created", outgoing));
  d.links?.forEach((l) => {
    if (l.source === t.id) edge(l.target, l.kind, outgoing, l.revision);
    else if (l.target === t.id) edge(l.source, l.kind, incoming, l.revision);
  });
  const branches = (direction: string, group: Map<string, Markup[]>) =>
    group.size > 0 &&
    markup`<div class="graph-direction" data-direction="${direction}">
    <h3>${group === incoming ? "Incoming to this ticket" : "Outgoing from this ticket"}</h3>
    <ul class="graph-branches">${[...group].map(
      ([id, edges]) => markup`<li class="graph-branch">
      <span class="graph-edge"><span>${edges}</span></span><a class="graph-node" href="${ticketPath(t.board_id, id)}?tab=relationships">${node(d.peers![id])}</a></li>`,
    )}</ul></div>`;
  return markup`<div class="panel"><h2>Relationships</h2><p class="muted">Source links open the revision that recorded a relationship.</p>
    ${offset(url, "revision") > 0 && markup`<p>Related tickets show their current titles and stages.</p>`}
    ${
      incoming.size || outgoing.size || self.length
        ? markup`<div class="relationship-graph" role="group" aria-label="Ticket relationship graph">
    <div class="graph-node graph-focus"><span class="eyebrow">This ticket</span>${node({ ...t, briefing: d.focus_briefing }, t.reports?.at(-1)?.text)}
    ${self.length > 0 && markup`<span class="graph-self">Self-link ${self}</span>`}</div>${branches("incoming", incoming)}${branches("outgoing", outgoing)}</div>`
        : markup`<p>No relationships on this page.</p>`
    }
    ${pager(url, "relations", 20, !!d.more_relations, "Relationship")}</div>`;
}
