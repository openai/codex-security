import type { Coverage } from "./contracts.ts";
import type { PoolResult } from "./pool.ts";

export const views = [
  "gaps",
  "files",
  "candidates",
  "findings",
  "issues",
  "threatModel",
] as const;
function* gaps(c: Coverage) {
  for (const file of c.files)
    if (file.status !== "reviewed" || file.unknownFunctions)
      yield { kind: "file", ...file };
  for (const item of c.candidates)
    if (item.status !== "dismissed" && item.status !== "reportable")
      yield { kind: "candidate", ...item };
  for (const issue of c.issues) yield { kind: "issue", reason: issue };
}

export function summary({
  files,
  candidates,
  issues,
  threatModel,
  ...coverage
}: Coverage) {
  return {
    ...coverage,
    candidates: candidates.length,
    findings: candidates.filter((c) => c.status === "reportable").length,
    findingCountUnit: "reportable_candidate" as const,
    issues: issues.length,
    unresolvedCandidates: candidates.filter(
      (c) => c.status !== "dismissed" && c.status !== "reportable",
    ).length,
  };
}

export function page(
  c: Coverage,
  {
    view,
    offset,
    limit,
    atCursor,
  }: {
    view: (typeof views)[number];
    offset: number;
    limit: number;
    atCursor?: number;
  },
) {
  if (atCursor !== undefined && c.cursor !== atCursor)
    throw new Error(
      "The board changed since the previous page. Restart at offset 0.",
    );
  const rows =
    view === "gaps"
      ? gaps(c)
      : view === "threatModel"
        ? (c.threatModel?.split("\n") ?? [])
        : view === "findings"
          ? c.candidates.filter((x) => x.status === "reportable")
          : c[view];
  const items = [];
  let total = 0;
  for (const row of rows)
    if (total++ >= offset && items.length < limit) items.push(row);
  const next = offset + items.length;
  return {
    ...summary(c),
    view,
    items,
    total,
    offset,
    nextOffset: next < total ? next : null,
  };
}

type Page = ReturnType<typeof page>;
export type ThoroughResult =
  | Page
  | (ReturnType<typeof summary> & Partial<PoolResult>)
  | ({ boardId: string; coverageError: string } & PoolResult);
const count = (value: number, noun: string) =>
  `${value} ${noun}${value === 1 ? "" : "s"}`;

function describe(item: Page["items"][number]) {
  if (typeof item === "string") return item;
  if (!("path" in item)) return item.reason;
  const id = item.ticketId ? " · Ticket " + item.ticketId : "";
  const path = JSON.stringify(item.path);
  if ("title" in item) {
    return [
      [item.severity, item.title, item.status].filter(Boolean).join(" · ") + id,
      `${path}, lines ${item.start}–${item.end}`,
      item.hypothesis,
      item.validation,
      item.attackPath,
    ]
      .filter(Boolean)
      .join("\n  ");
  }
  return [
    `${path} · ${item.status} · ${count(item.lines, "line")}${id}`,
    item.reason,
    item.unknownFunctions,
  ]
    .filter(Boolean)
    .join("\n  ");
}

function coverageLines(data: ReturnType<typeof summary>) {
  const t = data.totals;
  const reasons = [
    t.pending && `${t.pending} pending`,
    t.unsupported && `${t.unsupported} unsupported`,
    t.deferred && `${t.deferred} deferred`,
    t.invalid && `${t.invalid} with invalid evidence`,
  ].filter(Boolean);
  const outstanding =
    `${t.files - t.reviewed} outstanding` +
    (reasons.length ? " (" + reasons.join(", ") + ")" : "");
  const findings = data.findings
    ? count(data.findings, "reportable finding")
    : "No reportable findings";
  const lines = [
    `Coverage is ${data.complete ? "complete" : "incomplete"}. Reviewed ${t.reviewed} of ${count(t.files, "file")}, with ${outstanding}. ${findings}${data.complete ? "" : " so far"}.`,
    `Reviews cover ${t.reviewedLines} of ${count(t.lines, "inventoried line")} and ${t.reviewedFunctions} of ${count(t.functions, "identified function")}.`,
  ];
  if (data.findings)
    lines.push(
      "Each finding is a reportable candidate. Several candidates can share a root cause.",
    );
  if (t.filesWithUnknownFunctions)
    lines.push(
      `Function counts remain unknown in ${count(t.filesWithUnknownFunctions, "file")}.`,
    );
  if (!data.complete && data.workflowComplete)
    lines.push("The workflow finished with coverage gaps.");
  if (data.unresolvedCandidates || data.issues)
    lines.push(
      `The board has ${count(data.unresolvedCandidates, "unresolved candidate")} and ${count(data.issues, "reconciliation issue")}.`,
    );
  return lines;
}

export function present(data: ThoroughResult, storePath: string) {
  const interruption = "interruption" in data && data.interruption;
  const lines: string[] = [];
  if (interruption) {
    lines.push(
      "The run stopped" +
        (interruption.ticketId ? " on ticket " + interruption.ticketId : "") +
        ".",
    );
  }
  if ("coverageError" in data)
    lines.push(
      "Could not verify the board’s current coverage.",
      data.coverageError,
    );
  else lines.push(...coverageLines(data));
  if ("budget" in data && data.budget) {
    const { attempted, maxReviews, finished, failed, cancelled } = data.budget;
    const outcomes = cancelled
      ? `${finished} finished, ${failed} failed and ${cancelled} cancelled.`
      : `${finished} finished and ${failed} failed.`;
    lines.push(
      `Used ${attempted} of ${count(maxReviews, "authorized attempt")}. ${outcomes}`,
    );
  }
  lines.push("");
  if ("plan" in data) {
    const { repo, commit, scope } = data.plan;
    lines.push(
      `Board ${data.boardId} covers ${scope.length === 0 ? "the whole tree" : scope.length === 1 ? JSON.stringify(scope[0]) : count(scope.length, "selected path")} in ${JSON.stringify(repo)} at commit ${commit}.`,
    );
  } else lines.push(`Board ${data.boardId}.`);
  lines.push(`The board is saved in ${JSON.stringify(storePath)}.`);
  if (interruption)
    lines.push(
      "Call get_codex_security_thorough_scan with this board ID and view=gaps to see outstanding work.",
      "",
      interruption.message,
    );
  if ("view" in data) {
    const { view, items, offset, total, nextOffset } = data;
    const label =
      view === "threatModel"
        ? "Threat model lines"
        : view[0].toUpperCase() + view.slice(1);
    lines.push(
      "",
      label +
        " · " +
        (items.length
          ? `${offset + 1}–${offset + items.length} of ${total}`
          : total === 0
            ? "none"
            : "end of results"),
    );
    for (const item of items)
      lines.push((view === "threatModel" ? "" : "- ") + describe(item));
    if (nextOffset !== null)
      lines.push(
        `Continue at offset ${nextOffset} with atCursor ${data.cursor}.`,
      );
  }
  return {
    ...(interruption && { isError: true }),
    content: [{ type: "text" as const, text: lines.join("\n") }],
    structuredContent: { ...data, storePath },
  };
}
