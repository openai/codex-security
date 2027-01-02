import { isDeepStrictEqual } from "node:util";
import type { z } from "zod";
import type { Board, Ticket, Report } from "../types.ts";
import {
  boardPrompt,
  stagesFor,
  task,
  receipt,
  threat,
  model,
  discovery,
  discoveryReceipt,
  assumptionDiscoveryReceipt,
  challenge,
  challengeDecision,
  validate,
  validation,
  trace,
  attack,
  findings,
  deferred,
  unsupported,
} from "../thorough/schemas.ts";
import type { Assumption, suspicion } from "../thorough/schemas.ts";
import { markdown } from "./files.ts";
import { boardPath, markup, ticketPath } from "./html.ts";

function value(text = ""): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}
function plan(b: Board) {
  const p = boardPrompt.safeParse(value(b.prompt)).data?.plan;
  if (p && isDeepStrictEqual(b.stages, stagesFor(p))) return p;
}
const line = (start: number, end: number) =>
  start === end ? "Line " + start : "Lines " + start + "–" + end;
function citations(
  rows: { path: string; start: number; end: number; quote: string }[],
) {
  return rows.map(
    ({ path, start, end, quote }) => markup`
   <figure class="audit-evidence"><figcaption><code>${path}</code> · ${line(start, end)}</figcaption><pre><code>${quote}</code></pre></figure>`,
  );
}
function raw(label: string, text: string) {
  return markup`<details class="audit-evidence"><summary>${label}</summary><pre>${JSON.stringify(value(text), null, 2)}</pre></details>`;
}

function suspicionDetails(s: z.infer<typeof suspicion>) {
  return markup`<p>${s.hypothesis}</p>${citations([s.at])}<h3>Caller and sink</h3><p>${s.callerAndSink}</p><h3>Counterevidence</h3><p>${s.counterevidence}</p>`;
}

function assumptionContext(a: Assumption) {
  return markup`${a.status === "open" && markup`<p><strong>What must be true</strong><br>${a.condition}</p>`}
    <p><strong>If this is false</strong><br>${a.consequence}</p>
    <strong>Where the code relies on it</strong>${citations([a.at])}`;
}

function fileAssumptions(rows: Assumption[]) {
  if (!rows.length)
    return markup`<h3>Assumptions</h3><p>The reviewer reported no security assumptions for this file.</p>`;
  return markup`<h3>Assumptions</h3>
    ${rows.map(
      (a) => markup`<details class="audit-evidence">
      <summary>${a.status === "open" ? "Follow-up requested · " + a.question : "Supported · " + a.condition}</summary>
      ${a.status === "supported" && markup`<p>${a.reasoning}</p>${citations(a.evidence)}`}
      ${assumptionContext(a)}
    </details>`,
    )}
    ${rows.some((a) => a.status === "open") && markup`<p><a href="?tab=relationships">Check for answers on the follow-up tickets</a></p>`}`;
}

const stageLabels = new Map<string, string>([
  [discovery, "Awaiting file review"],
  [challenge, "Awaiting assumption review"],
]);

// Column totals help navigate large boards. Full coverage needs reconciliation
// against the pinned tree, including assignments that never made it onto the board.
export function auditHeader(b: Board, counts: ReadonlyMap<string, number>) {
  const p = plan(b);
  if (!p) return;
  const repoName = p.repo.split(/[/\\]/u).at(-1);
  const reviews = p.assumptionPolicy ? [discovery, challenge] : [discovery];
  return markup`<section class="panel audit-summary" aria-label="Thorough scan">
   <span class="eyebrow">Inventory · ${repoName} · <code>${p.commit.slice(0, 12)}</code></span>
   <h2>${p.fileCount.toLocaleString("en-US")} ${p.fileCount === 1 ? "file" : "files"} in scope</h2>
   <nav class="audit-stages" aria-label="Inspect tickets by stage">
    ${[...reviews, findings, deferred, unsupported].map((stage) => markup`<a href="${boardPath(b.id)}?stage=${encodeURIComponent(stage)}"><strong>${(counts.get(stage) ?? 0).toLocaleString("en-US")}</strong> ${stageLabels.get(stage) ?? stage}</a>`)}
   </nav>
   <p>These counts show tickets. For checked coverage, ask Codex <q>Which files and functions still need review on board ${b.id}?</q></p>
   <details><summary>Inspect scope</summary>
     <p><code>${p.repo}</code> at <code>${p.commit}</code></p>
     ${p.scope.length ? markup`<ul>${p.scope.map((path) => markup`<li><code>${path}</code></li>`)}</ul>` : "Entire committed tree."}
     ${p.userContext && markup`<h3>User context</h3><p>${p.userContext}</p>`}
     ${raw("Plan JSON", b.prompt!)}
   </details></section>`;
}

export function auditAssignment(b: Board, t: Ticket) {
  const p = plan(b);
  if (!p) return;
  const item = task.safeParse(value(t.assignment)).data;
  if (!item || item.plan !== p.digest) return;
  const original = raw("Assignment JSON", t.assignment);
  const parent = t.parent && ticketPath(t.board_id, t.parent);
  switch (item.kind) {
    case "model":
      return markup`<p>Map the trust boundaries of this commit before file reviews begin.</p>${original}`;
    case "file":
      return markup`<p>${item.unsupported ?? "Review every line and record evidence for each function."}</p><p><code>${item.path}</code> · Git blob <code>${item.blob}</code></p>${original}`;
    case "challenge":
      if (!p.assumptionPolicy) return;
      return markup`${item.assumption.question !== t.title && markup`<h3>${item.assumption.question}</h3>`}${assumptionContext(item.assumption)}
        ${parent && markup`<p><a href="${parent}">Read the file review that raised this question</a></p>`}${original}`;
    case "candidate":
      return markup`${suspicionDetails(item.suspicion)}
        ${item.challengeId && parent && markup`<p><a href="${parent}">Read the question that led to this validation</a></p>`}${original}`;
  }
}

export function auditReport(b: Board, r: Report) {
  const p = plan(b);
  if (!p) return;
  const pub = receipt.safeParse(value(r.text)).data;
  if (!pub) return;
  const original = raw("Receipt JSON", r.text);
  switch (pub.stage) {
    case threat: {
      const m = model.safeParse(pub.body).data;
      if (m)
        return markup`${markdown(m.markdown, r.files)}${citations(m.evidence)}${original}`;
      break;
    }
    case discovery: {
      const withAssumptions =
        p.assumptionPolicy &&
        assumptionDiscoveryReceipt.safeParse(pub.body).data;
      const m = p.assumptionPolicy
        ? withAssumptions
        : discoveryReceipt.safeParse(pub.body).data;
      if (m)
        return markup`<p>${m.assessment}</p>
        ${m.deferred.map((reason) => markup`<p class="notice attention">Review deferred. ${reason}</p>`)}
        ${m.suspicions.map((s) => markup`<h3>${s.title}</h3><p>${s.hypothesis}</p>${citations([s.at])}`)}
        ${withAssumptions && fileAssumptions(withAssumptions.assumptions)}
        <details><summary>Function reviews (${m.functions.length})</summary>${m.functions.map((f) => markup`<figure class="audit-evidence"><figcaption>UTF-8 byte range ${f.id}</figcaption><pre>${f.quote}</pre><p>${f.assessment}</p></figure>`)}</details>
        <details><summary>Source delivered to the worker</summary>
          <p>The coordinator recorded the bytes returned by the source tool for <code>${m.path}</code>. Offsets start at zero and exclude the end byte.</p>
          <ul>${m.delivery.map((d) => markup`<li class="audit-evidence">Bytes ${d.startByte}–${d.endByte} · SHA-256 <code>${d.sha256}</code></li>`)}</ul>
        </details>
        <details><summary>Line reviews (${m.ranges.length})</summary>${m.ranges.map((f) => markup`<h3>${line(f.start, f.end)}</h3><p>${f.assessment}</p>`)}</details>
        ${original}`;
      break;
    }
    case challenge: {
      if (!p.assumptionPolicy) return;
      const m = challengeDecision.safeParse(pub.body).data;
      if (!m) return;
      const outcome = {
        supported: "Evidence supports the assumption",
        counterexample: "Counterexample found",
        deferred: "Question still unresolved",
      }[m.status];
      return markup`<h3>${outcome}</h3><p>${m.reasoning}</p>${citations(m.evidence)}
        ${
          m.suspicion &&
          markup`<details class="audit-evidence"><summary>${m.suspicion.title}</summary>${suspicionDetails(m.suspicion)}</details>
          <p><a href="?tab=relationships">Follow this counterexample through validation</a></p>`
        }
        ${original}`;
    }
    case validate: {
      const m = validation.safeParse(pub.body).data;
      if (m)
        return markup`<p class="eyebrow">Validation · ${m.status}</p><p>${m.reasoning}</p>${citations(m.evidence)}<h3>Counterevidence</h3><p>${m.counterevidence}</p>${original}`;
      break;
    }
    case trace: {
      const m = attack.safeParse(pub.body).data;
      if (m)
        return markup`<p class="eyebrow">${m.status}${m.severity && " · " + m.severity + " severity"}</p>
      <p>${m.impact}</p><h3>What an attacker needs</h3><p>${m.prerequisites}</p><h3>Path to exploitation</h3><p>${m.path}</p>${citations(m.evidence)}<h3>Counterevidence</h3><p>${m.counterevidence}</p>${original}`;
    }
  }
}
