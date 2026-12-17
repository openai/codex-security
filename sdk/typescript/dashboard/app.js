(() => {
  "use strict";

  const SEV = {
    critical: { label: "Critical", color: "var(--critical)" },
    high: { label: "High", color: "var(--high)" },
    medium: { label: "Medium", color: "var(--medium)" },
    low: { label: "Low", color: "var(--low)" },
    informational: { label: "Info", color: "var(--info)" },
  };
  const SEV_ORDER = ["critical", "high", "medium", "low", "informational"];
  const VIEW_TITLES = {
    overview: "Overview",
    scans: "Scans",
    findings: "Findings",
    repositories: "Repositories",
    usage: "Usage",
  };
  const PHASE_LABELS = {
    queued: "Queued",
    preparing: "Preparing",
    file_inventory: "File inventory",
    "reviewing files": "Reviewing files",
    reviewing_files: "Reviewing files",
    reviewing: "Reviewing files",
    validating: "Validating findings",
    "validating findings": "Validating findings",
    validating_findings: "Validating findings",
    attack_paths: "Analyzing attack paths",
    "analyzing attack paths": "Analyzing attack paths",
    analyzing_attack_paths: "Analyzing attack paths",
    reporting: "Writing report",
    "writing report": "Writing report",
    writing_report: "Writing report",
    complete: "Complete",
    completed: "Complete",
    threat_model: "Threat model",
    "threat model": "Threat model",
  };

  const state = {
    snapshot: null,

    view: "overview",
    query: "",
    scanTab: "all",
    scanPage: 0,
    findingSeverity: "all",
    findingStatus: "all",
    findingRepo: "all",
    findingPage: 0,
    live: true,
    timer: null,
    loading: false,
    drawer: null,
    days: 7,
    usagePage: 0,
    repoPage: 0,
    error: "",
    toastTimer: null,
  };

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [
    ...root.querySelectorAll(selector),
  ];

  function esc(value) {
    return String(value ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }
  function fmtNum(value) {
    return new Intl.NumberFormat("en-US").format(Number(value) || 0);
  }
  function fmtCompact(value) {
    const n = Number(value) || 0;
    if (Math.abs(n) >= 1_000_000)
      return `${(n / 1_000_000).toFixed(n >= 10_000_000 ? 0 : 1)}M`;
    if (Math.abs(n) >= 1_000)
      return `${(n / 1_000).toFixed(n >= 100_000 ? 0 : 1)}k`;
    return fmtNum(n);
  }
  function fmtUsd(value) {
    if (value === null || value === undefined) return "—";
    return `$${Number(value).toFixed(Number(value) < 0.01 && value > 0 ? 4 : 2)}`;
  }
  function pct(value) {
    if (value === null || value === undefined) return "—";
    return `${Math.round(value * 100)}%`;
  }
  function fmtDate(iso) {
    if (!iso) return "—";
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return "—";
    return date.toLocaleString("en-US", {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  }
  function timeAgo(iso) {
    if (!iso) return "—";
    const ms = Date.now() - new Date(iso).getTime();
    if (!Number.isFinite(ms) || ms < 0) return fmtDate(iso);
    const mins = Math.floor(ms / 60_000);
    if (mins < 1) return "just now";
    if (mins < 60) return `${mins}m ago`;
    const hours = Math.floor(mins / 60);
    if (hours < 24) return `${hours}h ago`;
    const days = Math.floor(hours / 24);
    if (days < 30) return `${days}d ago`;
    return new Date(iso).toLocaleDateString("en-US", {
      month: "short",
      day: "numeric",
      year: "numeric",
    });
  }
  function fmtDuration(seconds) {
    if (seconds === null || seconds === undefined) return "—";
    if (seconds < 60) return `${seconds}s`;
    const mins = Math.floor(seconds / 60);
    const secs = seconds % 60;
    if (mins < 60) return `${mins}m ${secs}s`;
    const hours = Math.floor(mins / 60);
    return `${hours}h ${mins % 60}m`;
  }
  function phaseLabel(raw, status) {
    if (status === "completed") return "Complete";
    const key = String(raw ?? "")
      .toLowerCase()
      .trim();
    if (PHASE_LABELS[key]) return PHASE_LABELS[key];
    return key
      ? key.replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase())
      : "Queued";
  }
  const pipeline = [
    ["threat_model", "Threat model"],
    ["reviewing_files", "Review"],
    ["validating_findings", "Validate"],
    ["analyzing_attack_paths", "Attack paths"],
    ["writing_report", "Report"],
  ];

  function scanRail(scan, compact = false) {
    // Imported runs can finish with their last phase still set to "reporting".
    const phase = phaseLabel(scan.phase, scan.status);
    const complete = phase === "Complete";
    const current = complete
      ? pipeline.length
      : pipeline.findIndex(([key]) => PHASE_LABELS[key] === phase);
    const description = complete
      ? "Report complete · All five stages complete"
      : `${statusLabel(scan.status)} · ${phase}`;
    const nodes = pipeline.map(([, name], index) => {
      const stage =
        index < current
          ? "done"
          : index === current
            ? scan.status === "running"
              ? "current"
              : "stopped"
            : "pending";
      return `<span class="stage ${stage}"><span class="station">${!compact && stage === "done" ? icon("check", 13) : ""}</span>${compact ? "" : `<span class="stage-name">${name}</span>`}</span>`;
    });
    return `<span class="pipeline${compact ? " compact" : ""}" role="img" title="${esc(description)}" aria-label="Scan pipeline · ${esc(description)}">${nodes.join("")}</span>`;
  }

  function statusLabel(status) {
    return (
      {
        running: "Running",
        completed: "Completed",
        failed: "Failed",
        canceled: "Canceled",
        unknown: "Unknown",
      }[status] ?? status
    );
  }

  const paths = {
    overview: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
    scan: "M3 8V5q0-2 2-2h3m8 0h3q2 0 2 2v3m0 8v3q0 2-2 2h-3m-8 0H5q-2 0-2-2v-3M2 12h20",
    finding: "m12 2 8.5 3v6q0 7-8.5 11Q3.5 18 3.5 11V5zM12 7.5v5m0 3v.3",
    repo: "M5 19a2 2 0 0 1 2-2h12V3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12m-1-4v4M9 7h5",
    usage: "M4 20V10m5 10V4m6 16v-7m5 7V7",
    folder: "M3 6a2 2 0 0 1 2-2h5l2 3h7q2 0 2 2v9q0 2-2 2H5q-2 0-2-2z",
    search: "M17 10.5a7 7 0 1 1-14 0 7 7 0 1 1 14 0Zm-2 5L21 21",
    refresh:
      "M20 10a8 8 0 0 0-14-3L4 10m0-6v6h6m-6 4a8 8 0 0 0 14 3l2-3m0 6v-6h-6",
    sun: "M16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0ZM12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5",
    moon: "M21 13A9 9 0 1 1 11 3a8 8 0 0 0 10 10Z",
    lock: "M6 10h12a1 1 0 0 1 1 1v9H5v-9a1 1 0 0 1 1-1Zm2 0V7a4 4 0 1 1 8 0v3m-4 4v2",
    cpu: "M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3m-6 14v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3",
    menu: "M3 6h18M3 12h18M3 18h18",
    close: "m6 6 12 12M6 18 18 6",
    arrow: "M4 12h16m-6-6 6 6-6 6",
    right: "m9 6 6 6-6 6",
    download: "M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4",
    alert: "M12 3 2 20h20zM12 9v4m0 3v.2",
    check: "m5 12 4 4 10-10",
    clock: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM12 7v5l3 2",
    pulse: "M2 12h5l3-8 4 16 3-8h5",
    layers: "M2 7 12 2l10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5",
  };
  function icon(name, size = 16) {
    return `<svg aria-hidden="true" viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[name]}"/></svg>`;
  }

  // Decorative contour lines, independent of the workspace data.
  function terrain() {
    const lines = Array.from({ length: 24 }, (_, i) => {
      const ridge = (x, center, width) =>
        Math.exp(-(((x - center) / width) ** 2));
      const points = Array.from({ length: 81 }, (_, j) => {
        const x = j * 3;
        const y =
          74 +
          i * 1.8 -
          (59 - i * 1.8) * ridge(x, 160 - i * 2.6, 36 + i * 0.8) -
          (34 - i * 0.8) * ridge(x, 50 + i * 1.2, 49) +
          4 * Math.sin(x / 14 + i * 0.23);
        return `${x},${y.toFixed(1)}`;
      });
      return `<polyline points="${points.join(" ")}"/>`;
    });
    return `<svg viewBox="0 0 240 122" width="100%" fill="none" stroke="currentColor" stroke-width=".85">${lines.join("")}</svg>`;
  }

  function sevBadge(level) {
    const key = SEV_ORDER.includes(level) ? level : "informational";
    return `<span class="badge severity" style="--tone:${SEV[key].color}"><i></i>${SEV[key].label}</span>`;
  }
  function statusBadge(status) {
    const label = statusLabel(status);
    const kind = [
      "running",
      "completed",
      "failed",
      "canceled",
      "open",
      "closed",
    ].includes(status)
      ? status
      : "unknown";
    return `<span class="badge ${kind}">${kind === "completed" ? icon("check", 14) : "<i></i>"}${esc(label)}</span>`;
  }
  function compact(value) {
    const s = String(value ?? "");
    return s.replace(/([0-9a-f]{8})[0-9a-f]{12,}([0-9a-f]{5})/gi, "$1…$2");
  }
  function shortId(id) {
    return id.length > 14 ? `${id.slice(0, 8)}…${id.slice(-4)}` : id;
  }
  function label(value, display = compact(value), cls = "") {
    return `<span class="truncate ${cls}" title="${esc(value)}">${esc(display)}</span>`;
  }
  function safeJson(value) {
    return JSON.stringify(value, null, 2);
  }
  async function fetchJson(url, options) {
    const response = await fetch(url, options);
    const body = await response.json().catch(() => ({}));
    if (!response.ok)
      throw new Error(
        body.message || body.error || `Request failed (${response.status})`,
      );
    return body;
  }

  function toast(message, isError = false) {
    const el = $("#toast");
    el.textContent = message;
    el.className = `toast${isError ? " error" : ""}`;
    el.hidden = false;
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => {
      el.hidden = true;
    }, 3200);
  }

  function activity(trend) {
    const days = trend.slice(-state.days);
    const peak = days.reduce((max, d) => Math.max(max, d.scans, d.findings), 0);
    const top = Math.max(1, peak);
    const height = (n) => (100 * n) / top;
    const ticks = [];
    const intervals = Math.min(top, 4);
    for (let i = 0; i <= intervals; i++) {
      const n = Math.round((top * i) / intervals);
      ticks.push(
        `<div class="tick" style="bottom:${height(n)}%"><span>${fmtCompact(n)}</span></div>`,
      );
    }
    const shortDate = (date) =>
      new Date(date).toLocaleDateString("en-US", {
        month: "short",
        day: "numeric",
        timeZone: "UTC",
      });
    const points = days
      .map(
        (d, i) =>
          `${((i + 0.5) * 100) / days.length},${100 - height(d.findings)}`,
      )
      .join(" ");
    const dates = days
      .map(
        (d, i) =>
          `<span class="date" style="left:${((i + 0.5) * 100) / days.length}%">${shortDate(d.date)}</span>`,
      )
      .join("");
    const columns = days
      .map((d, i) => {
        const summary = `${shortDate(d.date)} UTC · ${fmtNum(d.scans)} ${d.scans === 1 ? "scan" : "scans"} · ${fmtNum(d.findings)} ${d.findings === 1 ? "finding" : "findings"}`;
        return `<div class="day" role="img" aria-label="${esc(summary)}" style="--bar-height:${height(d.scans)}%;--point:${height(d.findings)}%">
        ${d.scans ? '<span class="bar"></span>' : ""}
        ${d.findings ? '<i class="point"></i>' : ""}
        <span class="tip" style="${i < days.length / 3 ? "left:0" : i >= (days.length * 2) / 3 ? "right:0" : ""}">${esc(summary)}</span>
      </div>`;
      })
      .join("");
    const total = (key) => fmtNum(days.reduce((sum, d) => sum + d[key], 0));
    return `<section class="panel activity">
      <div class="section-head"><h2>Scan activity</h2>
        <div class="switch" role="group" aria-label="Activity range">${[7, 14].map((n) => `<button data-days="${n}" aria-label="Last ${n} days" aria-pressed="${state.days === n}">${n}D</button>`).join("")}</div>
      </div>
      <div class="legend"><span><i></i>Scans <b>${total("scans")}</b></span><span><i></i>Findings <b>${total("findings")}</b></span></div>
      ${
        peak
          ? `<div class="plot ${state.days === 14 ? "fortnight" : ""}" role="group" aria-label="Daily activity in UTC">
        ${ticks.join("")}${columns}<div class="axis" aria-hidden="true">${dates}</div>
        <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
          <defs><linearGradient id="area" x2="0" y2="1"><stop stop-color="currentColor" stop-opacity=".19"/><stop offset="1" stop-color="currentColor" stop-opacity=".01"/></linearGradient></defs>
          <polygon points="0,100 ${points} 100,100" fill="url(#area)"/>
          <polyline points="${points}" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>
        </svg></div>`
          : `<div class="no-activity">${icon("pulse", 25)}No activity in the last ${state.days} days</div>`
      }
    </section>`;
  }

  function severityMix(s) {
    const total = s.totals.findings;
    let offset = 0;
    const arcs = [];
    const legend = SEV_ORDER.map((key) => {
      const count = s.severityCounts[key] ?? 0;
      const { color, label } = SEV[key];
      const share = total ? (100 * count) / total : 0;
      if (count) {
        arcs.push(
          `<circle pathLength="100" cx="80" cy="80" r="62" stroke="${color}" stroke-dasharray="${share} ${100 - share}" stroke-dashoffset="${-offset}"><title>${label} · ${fmtNum(count)}</title></circle>`,
        );
        offset += share;
      }
      return `<button data-severity="${key}" style="--tone:${color}"><i></i>${label}<b>${fmtNum(count)}</b><span>${Math.round(share)}%</span></button>`;
    });
    return `<section class="panel mix"><div class="section-head"><h2>Severity mix</h2>${viewLink("findings", "Details")}</div>
      <div class="mix-body">
        <div class="ring" title="${fmtNum(total)} findings">
          <svg viewBox="0 0 160 160" fill="none" stroke-width="14" aria-hidden="true">
            <defs><mask id="segments"><circle cx="80" cy="80" r="62" pathLength="100" stroke="white" stroke-width="16" stroke-dasharray="0.79 0.21"/></mask></defs>
            <circle cx="80" cy="80" r="75" stroke="var(--muted)" opacity=".65" stroke-width="4" pathLength="60" stroke-dasharray=".1 .9"/>
            <g transform="rotate(-90 80 80)" mask="url(#segments)"><circle cx="80" cy="80" r="62" stroke="var(--line)"/>${arcs.join("")}</g>
          </svg>
          <div><strong>${fmtCompact(total)}</strong>${total === 1 ? "Finding" : "Findings"}</div>
        </div>
        <div class="levels">${legend.join("")}</div>
      </div>
    </section>`;
  }

  function distribution(title, items, href, empty) {
    const sorted = items.sort((a, b) => b.count - a.count);
    const max = sorted[0]?.count || 1;
    const rows = (state.view === "overview" ? sorted.slice(0, 5) : sorted)
      .map(
        ({ name, count }) =>
          `<div class="distribution">${label(name)}<span class="meter"><i style="width:${(100 * count) / max}%"></i></span><b>${fmtNum(count)}</b></div>`,
      )
      .join("");
    return `<section class="panel"><div class="section-head"><h2>${title}</h2>${href ? viewLink(href, VIEW_TITLES[href]) : ""}</div>
      <div class="breakdown">${rows || `<p>${empty}</p>`}</div></section>`;
  }
  function models(s) {
    return distribution(
      "Scans by model",
      Object.entries(s.modelCounts).map(([name, count]) => ({ name, count })),
      state.view === "overview" ? "usage" : null,
      "No model recorded for these scans.",
    );
  }
  function viewLink(view, text = "View all") {
    return `<button class="link" data-view="${view}" aria-label="${text} ${VIEW_TITLES[view].toLowerCase()}">${text}${icon("arrow", 15)}</button>`;
  }

  function metric(name, title, value, foot, view) {
    const body = `<span>${icon(name)}${title}</span><strong>${value}</strong><small>${foot}</small>`;
    return view
      ? `<button data-view="${view}">${body}</button>`
      : `<div>${body}</div>`;
  }
  function header(title, subtitle = "") {
    return `<div class="page-head"><div><h1>${title}</h1>${subtitle ? `<p>${subtitle}</p>` : ""}</div>
      <span id="updated"></span></div>`;
  }
  function empty(title, description, filtered = false) {
    return `<div class="empty">${icon(filtered ? "search" : "layers", 26)}<h3>${title}</h3><p>${description}</p>
      ${filtered ? '<button class="action" data-reset>Clear filters</button>' : ""}</div>`;
  }
  function noData(noun) {
    return empty(
      `No ${noun} yet`,
      `Run a scan from a repository to populate this view.<code>codex-security scan . --provider basalt --effort low</code>`,
    );
  }

  function stamp(date) {
    return `<time title="${esc(fmtDate(date))}">${esc(timeAgo(date))}</time>`;
  }
  function recordName(item) {
    return `<div class="identity">${icon("repo", 17)}<div>${label(item.repositoryName)}${label(item.scanId, shortId(item.scanId), "mono")}</div></div>`;
  }
  function scanRow(scan) {
    const phase = phaseLabel(scan.phase, scan.status);
    const model = scan.model
      ? `${label(scan.model)}<small>${esc(scan.reasoningEffort || "Default")} effort</small>`
      : "—";
    return `<tr data-scan-id="${esc(scan.scanId)}" tabindex="0" aria-haspopup="dialog">
      <td>${recordName(scan)}</td>
      <td><div class="scan-state" title="${esc(phase)}">${statusBadge(scan.status)}${scanRail(scan, true)}</div></td>
      <td data-unit="${scan.findingCount === 1 ? "finding" : "findings"}">${fmtNum(scan.findingCount)}</td>
      <td>${model}</td>
      <td>${scan.usage.available ? label(fmtNum(scan.usage.totalTokens), fmtCompact(scan.usage.totalTokens)) : "—"}</td>
      <td>${fmtDuration(scan.durationSeconds)}</td>
      <td>${stamp(scan.startedAt)}</td>
      <td>${icon("right")}</td>
    </tr>`;
  }
  function findingRow(f) {
    return `<tr data-finding-id="${esc(f.occurrenceId || f.findingId)}" tabindex="0" aria-haspopup="dialog">
      <td>${sevBadge(f.severity)}</td>
      <td><span class="issue" title="${esc(f.summary || f.title)}">${esc(f.title)}</span>${label(f.locationPath ?? "Location unavailable", f.locationPath ?? "Location unavailable", "mono")}</td>
      <td>${label(f.repositoryName)}</td>
      <td>${statusBadge(f.status)}</td>
      <td>${fmtNum(f.occurrenceCount)}</td>
      <td>${stamp(f.updatedAt ?? f.createdAt ?? f.knownSince)}</td>
      <td>${icon("right")}</td>
    </tr>`;
  }
  function repoRow(repo) {
    const last = repo.latestScan;
    const path = repo.targetPath || "Path unavailable";
    return `<tr data-repo-id="${esc(repo.targetId)}" tabindex="0" title="View repository findings">
      <td><div class="identity">${icon("repo", 18)}<div>${label(repo.displayName)}${label(
        path,
        compact(path)
          .replaceAll("\\", "/")
          .replace(/^.*\/(?=[^/]+\/[^/]+$)/, "…/"),
        "mono",
      )}</div></div></td>
      <td>${repo.checkoutAvailable ? "Available" : "Unavailable"}</td>
      <td data-unit="${repo.scanCount === 1 ? "scan" : "scans"}">${fmtNum(repo.scanCount)}</td>
      <td data-unit="${repo.openFindingsCount === 1 ? "open finding" : "open findings"}">${fmtNum(repo.openFindingsCount)}</td>
      <td>${last ? `${statusBadge(last.status)}<small>${fmtNum(last.findingCount)} ${last.findingCount === 1 ? "finding" : "findings"} · ${fmtDuration(last.durationSeconds)}</small>` : "—"}</td>
      <td>${last ? stamp(last.startedAt) : "—"}</td>
      <td>${icon("right")}</td>
    </tr>`;
  }
  function usageRow(item) {
    const u = item.usage;
    return `<tr data-scan-id="${esc(item.scanId)}" tabindex="0" aria-haspopup="dialog">
      <td>${recordName(item)}</td><td>${label(item.model || "—")}</td>
      ${[u.inputTokens, u.cachedInputTokens, u.outputTokens, u.reasoningOutputTokens, u.totalTokens].map((n) => `<td>${label(fmtNum(n), fmtCompact(n))}</td>`).join("")}
      <td>${fmtUsd(u.estimatedUsd)}</td><td>${stamp(item.startedAt)}</td><td>${icon("right")}</td>
    </tr>`;
  }
  const tables = {
    scan: [
      "Scans",
      scanRow,
      [
        "Repository / ID",
        "Status",
        "Findings",
        "Model",
        "Tokens",
        "Duration",
        "Started",
        "",
      ],
    ],
    finding: [
      "Findings",
      findingRow,
      [
        "Severity",
        "Finding / Location",
        "Repository",
        "Status",
        "Seen",
        "Updated",
        "",
      ],
    ],
    repo: [
      "Repositories",
      repoRow,
      [
        "Repository",
        "Checkout",
        "Scans",
        "Open findings",
        "Latest scan",
        "Started",
        "",
      ],
    ],
    usage: [
      "Per-scan usage",
      usageRow,
      [
        "Repository / ID",
        "Model",
        "Input",
        "Cached",
        "Output",
        "Reasoning",
        "Total",
        "Cost",
        "Started",
        "",
      ],
    ],
  };
  function table(kind, items, heading = "", noRows = "") {
    const [name, row, fields] = tables[kind];
    const home = state.view === "overview";
    const size = home ? 5 : 10;
    const pages = Math.ceil(items.length / size);
    const page = home
      ? 0
      : Math.min(state[`${kind}Page`], Math.max(0, pages - 1));
    const start = page * size;
    const rows = items
      .slice(start, start + size)
      .map(row)
      .join("");
    const view = kind === "repo" ? "repositories" : `${kind}s`;
    const caption = heading
      ? `<div class="section-head"><h2>${heading}</h2>${home ? viewLink(view) : ""}</div>`
      : "";
    const footer =
      home || pages <= 1
        ? ""
        : `<div class="pagination"><span>${fmtNum(start + 1)}–${fmtNum(Math.min(start + size, items.length))} of ${fmtNum(items.length)}</span>
      <button data-${kind}-page="${page - 1}" ${page === 0 ? "disabled" : ""}>Previous</button>
      <button data-${kind}-page="${page + 1}" ${page === pages - 1 ? "disabled" : ""}>Next</button></div>`;
    return `<section class="panel records ${kind}">${caption}${
      rows
        ? `<div class="table-wrap"><table aria-label="${heading || name}">
        <thead><tr>${fields.map((f) => `<th scope="col">${f}</th>`).join("")}</tr></thead>
        <tbody>${rows}</tbody></table></div>${footer}`
        : noRows || noData(name.toLowerCase())
    }</section>`;
  }
  function renderOverview(s) {
    if (state.query.trim()) {
      const results = [
        ["finding", matchingFindings(s)],
        ["scan", matchingScans(s)],
        ["repo", matchingRepos(s)],
      ].filter(([, rows]) => rows.length);
      return `${header("Search results", `Top matches for “${esc(state.query)}”`)}
        ${results.map(([kind, rows]) => table(kind, rows, tables[kind][0])).join("") || empty("No results", "Try a different keyword, path, or ID.", true)}`;
    }
    const t = s.totals;
    const { critical = 0, high = 0 } = s.severityCounts;
    const available = s.usageByScan.length > 0;
    return `${header("Security overview")}
      <div class="metrics">
        ${metric("finding", "Open findings", fmtNum(t.openFindings), `${fmtNum(t.findings)} total tracked`, "findings")}
        ${metric("alert", "Critical + high", fmtNum(critical + high), `<span class="critical">${fmtNum(critical)} critical</span> · <span class="high">${fmtNum(high)} high</span>`, "findings")}
        ${metric("scan", "Total scans", fmtNum(t.scans), `${fmtNum(t.completed)} completed · ${fmtNum(t.running)} running`, "scans")}
        ${metric("repo", "Repositories", fmtNum(t.repositories), `${fmtNum(s.repositories.filter((r) => r.openFindingsCount > 0).length)} with open findings`, "repositories")}
      </div>
      <div class="split">${activity(s.trend)}${severityMix(s)}</div>
      ${table("finding", s.latestFindings, "Latest findings")}
      ${table("scan", s.recentScans, "Recent scans")}
      <div class="split">
        ${distribution(
          "Open findings by repository",
          s.repositories.map((r) => ({
            name: r.displayName,
            count: r.openFindingsCount,
          })),
          "repositories",
          "No repositories tracked.",
        )}
        ${models(s)}
      </div>
      <div class="summary">${icon("usage")} ${available ? `${fmtCompact(t.totalTokens)} tokens · ${fmtCompact(t.outputTokens)} output · ${fmtCompact(t.cachedInputTokens)} cached / ${fmtCompact(t.inputTokens)} input · ${pct(t.cacheHitRate)} hit rate · ${fmtUsd(t.estimatedUsd)}` : "No token usage recorded"}${viewLink("usage", "Usage")}</div>`;
  }

  function matches(...values) {
    const q = state.query.trim().toLowerCase();
    return !q || values.some((v) => v && String(v).toLowerCase().includes(q));
  }
  function matchingScans(s) {
    return s.scans.filter((x) =>
      matches(
        x.repositoryName,
        x.targetPath,
        x.scanId,
        x.model,
        x.phase,
        x.reasoningEffort,
        x.status,
      ),
    );
  }
  function matchingFindings(s) {
    return s.findings.filter((f) =>
      matches(
        f.title,
        f.summary,
        f.repositoryName,
        f.locationPath,
        f.findingId,
        f.occurrenceId,
        f.scanId,
        f.severity,
        f.status,
      ),
    );
  }
  function matchingRepos(s) {
    return s.repositories.filter((r) =>
      matches(r.displayName, r.targetPath, r.targetId),
    );
  }
  function noMatches(noun) {
    return empty(
      `No matching ${noun}`,
      "Try another search or clear your filters.",
      true,
    );
  }
  function renderScans(s) {
    const rows = matchingScans(s).filter(
      (x) => state.scanTab === "all" || x.status === state.scanTab,
    );
    const tabs = ["all", "running", "completed", "failed", "canceled"]
      .map(
        (key) =>
          `<button data-scan-tab="${key}" aria-pressed="${state.scanTab === key}">${key === "all" ? "All" : statusLabel(key)}<b>${fmtNum(key === "all" ? s.totals.scans : s.totals[key])}</b></button>`,
      )
      .join("");
    return `${header("Scans", `${fmtNum(s.totals.running)} running · ${fmtNum(s.totals.completed)} completed`)}
      <div class="tabs" role="group" aria-label="Scan status">${tabs}</div>
      ${table("scan", rows, "", s.scans.length ? noMatches("scans") : "")}`;
  }
  function renderFindings(s) {
    const rows = matchingFindings(s).filter(
      (f) =>
        (state.findingSeverity === "all" ||
          f.severity === state.findingSeverity) &&
        (state.findingStatus === "all" || f.status === state.findingStatus) &&
        (state.findingRepo === "all" || f.targetId === state.findingRepo),
    );
    const chips = ["all", ...SEV_ORDER]
      .map(
        (key) =>
          `<button data-sev-filter="${key}" aria-pressed="${state.findingSeverity === key}">${key === "all" ? "All" : `<i style="background:${SEV[key].color}"></i>${SEV[key].label}`}<b>${fmtNum(key === "all" ? s.totals.findings : s.severityCounts[key])}</b></button>`,
      )
      .join("");
    const option = (value, name, current) =>
      `<option value="${esc(value)}" title="${esc(name)}" ${value === current ? "selected" : ""}>${esc(compact(name))}</option>`;
    const statuses = new Set([
      "open",
      "closed",
      ...s.findings.map((f) => f.status),
    ]);
    return `${header("Findings", `${fmtNum(s.totals.openFindings)} open · ${fmtNum(s.totals.findings)} tracked`)}
      <div class="toolbar">
        <div class="tabs" role="group" aria-label="Finding severity">${chips}</div>
        <div class="filters">
          <select id="finding-status" aria-label="Filter by status"><option value="all">Any status</option>
          ${Array.from(statuses, (key) => option(key, key.charAt(0).toUpperCase() + key.slice(1), state.findingStatus)).join("")}</select>
          <select id="finding-repo" aria-label="Filter by repository"><option value="all">All repositories</option>
          ${s.repositories.map((r) => option(r.targetId, r.displayName, state.findingRepo)).join("")}</select>
        </div>
      </div>
      ${table("finding", rows, "", s.findings.length ? noMatches("findings") : "")}`;
  }
  function renderRepositories(s) {
    return `${header("Repositories", `${fmtNum(s.repositories.filter((r) => r.checkoutAvailable).length)} of ${fmtNum(s.totals.repositories)} checked out`)}
      ${table("repo", matchingRepos(s), "", s.repositories.length ? noMatches("repositories") : "")}`;
  }
  function renderUsage(s) {
    const t = s.totals;
    // usageByScan is a limited preview. Count and paginate all measured runs.
    const measured = s.scans.filter((scan) => scan.usage.available);
    const heading = header(
      "Usage",
      `${fmtNum(measured.length)} of ${fmtNum(t.scans)} ${t.scans === 1 ? "scan" : "scans"} with usage data`,
    );
    if (!measured.length) {
      return `${heading}<section class="panel">${empty("No token usage recorded", "Token and cost totals appear when a scan records model usage. Imported scans may lack these details.<code>codex-security scans show latest</code>")}</section>
        ${s.scans.length ? table("scan", matchingScans(s), "Scans without usage", noMatches("scans")) : ""}
        ${Object.keys(s.modelCounts).length ? models(s) : ""}`;
    }
    const tokens = (n) => label(fmtNum(n), fmtCompact(n));
    const rows = measured.filter((x) =>
      matches(x.repositoryName, x.model, x.scanId),
    );
    return `${heading}
      <div class="metrics">
        ${metric("layers", "Total tokens", tokens(t.totalTokens), `${tokens(t.inputTokens)} input`)}
        ${metric("usage", "Output tokens", tokens(t.outputTokens), `${tokens(t.reasoningOutputTokens)} reasoning`)}
        ${metric("pulse", "Cache hit rate", pct(t.cacheHitRate), `${tokens(t.cachedInputTokens)} cached input`)}
        ${metric("scan", "Estimated cost", fmtUsd(t.estimatedUsd), "USD")}
      </div>
      <div class="split">
        <section class="panel"><div class="section-head"><h2>Input cache</h2></div>
          <div class="breakdown">
            ${
              t.cacheHitRate === null
                ? "<p>No measured input tokens.</p>"
                : `<div class="meter"><i style="width:${100 * t.cacheHitRate}%"></i></div>
            <div class="stat-line">Cached<strong>${tokens(t.cachedInputTokens)}</strong></div>
            <div class="stat-line">Uncached<strong>${tokens(Math.max(0, t.inputTokens - t.cachedInputTokens))}</strong></div>`
            }
          </div>
        </section>${models(s)}
      </div>
      ${table("usage", rows, "Per-scan usage", noMatches("scans"))}`;
  }

  function drawerShell(kicker, title, sub, body) {
    return `<div class="drawer-head">
      <div style="min-width:0">
        <div class="drawer-kicker">${kicker}</div>
        <h2 class="drawer-title" id="drawer-title" title="${esc(title)}">${esc(compact(title))}</h2>
        <p class="drawer-sub" title="${esc(sub)}">${esc(compact(sub))}</p>
      </div>
    </div>
    ${body}`;
  }

  function usageStatLines(usage) {
    return `<div>
      <div class="stat-line"><span>Input tokens</span><strong>${fmtNum(usage.inputTokens)}</strong></div>
      <div class="stat-line"><span>Cached input</span><strong>${fmtNum(usage.cachedInputTokens)}</strong></div>
      <div class="stat-line"><span>Output tokens</span><strong>${fmtNum(usage.outputTokens)}</strong></div>
      <div class="stat-line"><span>Reasoning tokens</span><strong>${fmtNum(usage.reasoningOutputTokens)}</strong></div>
      <div class="stat-line"><span>Total tokens</span><strong>${fmtNum(usage.totalTokens)}</strong></div>
      <div class="stat-line"><span>Estimated cost</span><strong>${fmtUsd(usage.estimatedUsd)}</strong></div>
      <div class="stat-line"><span>Coverage</span><strong>${esc(usage.coverage)}</strong></div>
    </div>`;
  }

  function renderScanDrawer(detail) {
    const scan = detail.scan;
    const progress = scan.progress;
    const progressText =
      progress.reviewed !== null && progress.total !== null
        ? `${fmtNum(progress.reviewed)} / ${fmtNum(progress.total)} reviews`
        : progress.reportable !== null
          ? `${fmtNum(progress.reportable)} reportable ${progress.reportable === 1 ? "candidate" : "candidates"}`
          : "Progress detail unavailable";
    const progressPct =
      progress.reviewed !== null && progress.total
        ? Math.min(100, Math.round((progress.reviewed / progress.total) * 100))
        : scan.status === "completed"
          ? 100
          : 0;
    const findingsHtml = detail.findings.length
      ? detail.findings
          .map(
            (
              finding,
            ) => `<button class="finding-row" type="button" data-finding-id="${esc(finding.occurrenceId || finding.findingId)}">
              <span class="cell-main"><span class="cell-title">${esc(finding.title)}</span><span class="cell-sub">${esc(finding.locations?.length ? locationText(finding.locations[0]) : (finding.locationPath ?? "Location unavailable"))} · ${esc(finding.status)}</span></span>
              ${sevBadge(finding.severity)}
            </button>`,
          )
          .join("")
      : `<p class="panel-sub" style="margin:0">No reportable findings stored for this scan.</p>`;
    const artifacts = detail.artifacts ?? {};
    const exportLink = (format, label) =>
      `<a class="artifact-link" href="/api/export/${encodeURIComponent(scan.scanId)}?format=${format}" download>${icon("download", 13)} ${label}</a>`;
    const body = `
      <div class="drawer-section">
        <div class="meta-grid">
          <div class="meta-cell"><span>Mode</span><strong>${esc(scan.mode)}</strong></div>
          <div class="meta-cell"><span>Phase</span><strong>${esc(phaseLabel(scan.phase, scan.status))}</strong></div>
          <div class="meta-cell"><span>Model</span><code>${esc(scan.model ?? "—")}</code></div>
          <div class="meta-cell"><span>Effort</span><strong>${esc(scan.reasoningEffort ?? "default")}</strong></div>
          <div class="meta-cell"><span>Started</span><strong>${esc(fmtDate(scan.startedAt))}</strong></div>
          <div class="meta-cell"><span>Duration</span><strong>${esc(fmtDuration(scan.durationSeconds))}</strong></div>
          <div class="meta-cell"><span>Scope</span><code>${esc(scan.scope)}</code></div>
          <div class="meta-cell"><span>Revision</span><code>${esc(scan.revision ?? "—")}</code></div>
        </div>
      </div>
      <div class="drawer-section">
        <h3>Scan pipeline</h3>
        ${scanRail(scan)}
        <h3>Progress</h3>
        <div class="progress-track"><div class="progress-fill" style="width:${progressPct}%"></div></div>
        <div class="panel-sub" style="margin:0">${esc(progressText)}${progress.deepPass !== null ? ` · deep pass ${fmtNum(progress.deepPass)}` : ""}</div>
      </div>
      ${detail.failureMessage ? `<div class="drawer-section"><h3>Failure</h3><div class="note note-danger"><p>${esc(detail.failureMessage)}</p></div></div>` : ""}
      ${detail.warnings.length ? `<div class="drawer-section"><h3>Warnings</h3>${detail.warnings.map((warning) => `<div class="note note-warn"><p>${esc(warning)}</p></div>`).join("")}</div>` : ""}
      ${detail.userContext ? `<div class="drawer-section"><h3>User context</h3><div class="note"><p>${esc(detail.userContext)}</p></div></div>` : ""}
      ${detail.targetSummary ? `<div class="drawer-section"><h3>Target summary</h3><div class="note"><p>${esc(detail.targetSummary)}</p></div></div>` : ""}
      <div class="drawer-section">
        <h3>Findings · ${fmtNum(detail.findings.length)}</h3>
        ${findingsHtml}
      </div>
      <div class="drawer-section">
        <h3>Artifacts</h3>
        <div class="artifact-links">
          ${exportLink("json", "JSON")}
          ${exportLink("csv", "CSV")}
          ${exportLink("sarif", "SARIF")}
          ${detail.threatModelAvailable ? exportLink("md", "Threat model") : ""}
        </div>
        ${
          Object.keys(artifacts).length
            ? `<dl class="kv-list artifact-paths">${Object.entries(artifacts)
                .map(
                  ([key, value]) =>
                    `<div class="kv-row"><dt>${esc(key)}</dt><dd><code class="mono">${esc(typeof value === "object" ? safeJson(value) : value)}</code></dd></div>`,
                )
                .join("")}</dl>`
            : ""
        }
      </div>
      <div class="drawer-section">
        <h3>Token usage</h3>
        ${scan.usage.available ? usageStatLines(scan.usage) : "<p>Token usage unavailable.</p>"}
        ${scan.usage.warnings.length ? `<div class="note note-warn" style="margin-top:8px"><p>${esc(scan.usage.warnings.join(" · "))}</p></div>` : ""}
      </div>
      <div class="drawer-section artifact-paths"><h3>Target path</h3><code>${esc(scan.targetPath)}</code></div>
      ${
        detail.recipe
          ? `<div class="drawer-section"><h3>Launch recipe</h3><pre class="code-block">${esc(safeJson(detail.recipe))}</pre></div>`
          : ""
      }`;
    return drawerShell(
      `${statusBadge(scan.status)}<span class="badge badge-plain">Scan</span>`,
      scan.repositoryName,
      scan.scanId,
      body,
    );
  }

  function locationText(location) {
    const start = location.startLine ?? null;
    const end = location.endLine ?? null;
    if (start !== null && end !== null && end !== start)
      return `${location.path}:${start}-${end}`;
    if (start !== null) return `${location.path}:${start}`;
    return location.path;
  }

  function renderFindingDrawer(detail) {
    const finding = detail.finding;
    const scan = detail.scan;
    const meta = [
      [
        "Severity score",
        finding.severityScore !== null
          ? `${finding.severityScore}${finding.severityVector ? ` · ${finding.severityVector}` : ""}`
          : "—",
      ],
      [
        "Confidence",
        finding.confidence.level
          ? `${finding.confidence.level}${finding.confidence.rationale ? ` — ${finding.confidence.rationale}` : ""}`
          : "—",
      ],
      ["Severity rationale", finding.severityRationale ?? "—"],
      ["Rule", finding.ruleId ?? "—"],
      ["Category", finding.taxonomy.category ?? "—"],
      [
        "CWE",
        finding.taxonomy.cwe.length ? finding.taxonomy.cwe.join(", ") : "—",
      ],
      ["Occurrences", fmtNum(finding.occurrenceCount)],
      ["Provenance", finding.provenance ?? "—"],
      ["First seen", fmtDate(finding.knownSince ?? finding.createdAt)],
      ["Last updated", fmtDate(finding.updatedAt)],
      ["Finding ID", finding.findingId],
      ["Repository", finding.repositoryName],
    ];
    const locations = finding.locations.length
      ? finding.locations
          .map(
            (location) =>
              `<div class="location-card"><code>${esc(locationText(location))}</code>${location.role ? `<span>Role: ${esc(location.role)}</span>` : ""}</div>`,
          )
          .join("")
      : `<div class="note"><p>${esc(finding.locationPath ?? "No source location recorded.")}</p></div>`;
    const evidence = finding.codeEvidence.length
      ? finding.codeEvidence
          .map((item) => {
            if (typeof item === "string")
              return `<pre class="code-block" style="margin-bottom:7px">${esc(item)}</pre>`;
            const obj = item && typeof item === "object" ? item : {};
            const snippet = obj.snippet ?? obj.code ?? obj.text ?? obj.content;
            const label = obj.path
              ? `${obj.path}${obj.startLine ? `:${obj.startLine}` : ""}`
              : "";
            return `<div style="margin-bottom:8px">${label ? `<div class="mono" style="margin-bottom:4px">${esc(label)}</div>` : ""}<pre class="code-block">${esc(typeof snippet === "string" ? snippet : safeJson(item))}</pre></div>`;
          })
          .join("")
      : "";
    const list = (items, ordered = false) =>
      items.length
        ? `<${ordered ? "ol" : "ul"} class="bullet-list">${items.map((item) => `<li>${esc(item)}</li>`).join("")}</${ordered ? "ol" : "ul"}>`
        : `<p class="panel-sub" style="margin:0">Not provided.</p>`;
    const body = `
      <div class="drawer-section">
        ${scan ? `<button class="source" type="button" data-open-scan="${esc(scan.scanId)}" title="${esc(scan.scanId + " · " + fmtDate(scan.startedAt))}">${icon("scan")} Source scan <code>${esc(shortId(scan.scanId))}</code>${statusBadge(scan.status)}${icon("arrow")}</button>` : ""}
        <div class="note summary-copy"><p>${esc(finding.summary || "No summary recorded.")}</p></div>
      </div>
      <div class="drawer-section">
        <h3>Details</h3>
        <dl class="kv-list">${meta
          .filter(([, value]) => value !== "—")
          .map(
            ([label, value]) =>
              `<div class="kv-row"><dt>${esc(label)}</dt><dd>${label === "Repository" && compact(value) !== value ? `<details><summary>${esc(compact(value))}</summary><code>${esc(value)}</code></details>` : esc(value)}</dd></div>`,
          )
          .join("")}</dl>
      </div>
      <div class="drawer-section">
        <h3>Locations</h3>
        ${locations}
      </div>
      ${evidence ? `<div class="drawer-section"><h3>Code evidence</h3>${evidence}</div>` : ""}
      <div class="drawer-section">
        <h3>Remediation</h3>
        <div class="note"><p>${esc(finding.remediation ?? "No remediation guidance recorded.")}</p></div>
      </div>
      <div class="drawer-section">
        <h3>Remediation tests</h3>
        ${list(finding.remediationTests, true)}
      </div>
      <div class="drawer-section">
        <h3>Preventive controls</h3>
        ${list(finding.preventiveControls)}
      </div>
      ${
        finding.validation !== null ||
        finding.attackPath !== null ||
        finding.triageNote ||
        finding.closeReason
          ? `<div class="drawer-section">
              <h3>Validation &amp; triage</h3>
              ${finding.triageNote ? `<div class="note"><p>${esc(finding.triageNote)}</p></div>` : ""}
              ${finding.closeReason ? `<div class="note"><p>Close reason: ${esc(finding.closeReason)}</p></div>` : ""}
              ${finding.validation !== null ? `<pre class="code-block" style="margin-top:8px">${esc(safeJson(finding.validation))}</pre>` : ""}
              ${finding.attackPath !== null ? `<pre class="code-block" style="margin-top:8px">${esc(safeJson(finding.attackPath))}</pre>` : ""}
            </div>`
          : ""
      }
`;
    return drawerShell(
      `${sevBadge(finding.severity)}${statusBadge(finding.status)}${finding.ruleId ? `<span class="badge badge-plain">${esc(finding.ruleId)}</span>` : ""}`,
      finding.title,
      `${finding.repositoryName}${finding.locationPath ? ` · ${finding.locationPath}` : ""}`,
      body,
    );
  }

  const drawer = $("#drawer");
  const search = $("#global-search");
  const sidebar = $("#sidebar");
  const mobile = matchMedia("(max-width: 880px)");
  const views = {
    overview: renderOverview,
    scans: renderScans,
    findings: renderFindings,
    repositories: renderRepositories,
    usage: renderUsage,
  };
  let previous = "";
  function render() {
    const s = state.snapshot;
    const view = $("#view");
    const title = VIEW_TITLES[state.view];
    $("#crumb-view").textContent = title;
    document.title = `${title} · Codex Security · Basalt Console`;
    $$(".nav-item").forEach((button) => {
      if (button.dataset.view === state.view)
        button.setAttribute("aria-current", "page");
      else button.removeAttribute("aria-current");
    });
    search.placeholder =
      state.view === "overview"
        ? "Search workspace"
        : `Search ${title.toLowerCase()}`;
    if (!s) {
      view.innerHTML = state.error
        ? `<section class="panel"><div class="empty" role="alert">${icon("alert", 26)}<h2>Couldn’t load the workspace</h2><p>${esc(state.error)}</p><button data-refresh class="action">Try again</button></div></section>`
        : '<div class="loading" role="status"><span class="spinner"></span>Loading workspace…</div>';
      return;
    }
    $("#nav-scan-count").textContent = fmtCompact(s.totals.scans);
    $("#nav-finding-count").textContent = fmtCompact(s.totals.findings);
    $("#workspace-name").textContent =
      s.stateDirectory.split(/[\\/]/).filter(Boolean).at(-1) || "Local state";
    $("#workspace-name").title = s.stateDirectory;
    const html = views[state.view](s);
    if (previous !== html) {
      const controls = "button, select, tr[tabindex]";
      const focus = $$(controls, view).indexOf(document.activeElement);
      const offsets = $$(".table-wrap", view).map((w) => w.scrollLeft);
      view.innerHTML = html;
      previous = html;
      $$(".table-wrap", view).forEach((w, i) => {
        w.scrollLeft = offsets[i] || 0;
      });
      if (focus >= 0) $$(controls, view)[focus]?.focus({ preventScroll: true });
    }
    const updated = $("#updated");
    updated.textContent = state.error
      ? "Refresh failed"
      : `Updated ${new Date(s.generatedAt).toLocaleTimeString("en-US", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false })}`;
    updated.title = state.error || fmtDate(s.generatedAt);
    updated.classList.toggle("critical", !!state.error);
  }

  async function openRecord(type, id) {
    const current = { type, id };
    state.drawer = current;
    const content = $("#drawer-content");
    content.innerHTML = drawerShell(
      type,
      shortId(id),
      "Loading record…",
      '<div role="status" class="loading"><span class="spinner"></span>Fetching details…</div>',
    );
    if (!drawer.open) drawer.showModal();
    drawer.scrollTop = 0;
    try {
      const detail = await fetchJson(`/api/${type}s/${encodeURIComponent(id)}`);
      if (state.drawer !== current) return;
      content.innerHTML =
        type === "scan"
          ? renderScanDrawer(detail)
          : renderFindingDrawer(detail);
    } catch (error) {
      if (state.drawer !== current) return;
      content.innerHTML = drawerShell(
        type,
        shortId(id),
        "Failed to load record",
        `<div class="drawer-section note-danger" role="alert">${esc(error.message)}</div>`,
      );
    }
    $(".drawer-close").focus({ preventScroll: true });
    drawer.scrollTop = 0;
  }
  drawer.addEventListener("close", () => {
    state.drawer = null;
  });
  drawer.addEventListener("click", (event) => {
    if (
      event.target === drawer &&
      event.clientX < drawer.getBoundingClientRect().left
    )
      drawer.close();
  });
  async function loadConfig() {
    try {
      const config = await fetchJson("/api/config");

      $("#engine-model").textContent = config.model || "—";
      $("#engine-model").title = config.model || "";
      $("#engine-provider").textContent = config.provider || "—";
      $("#engine-context").textContent = config.contextWindow
        ? fmtNum(config.contextWindow)
        : "—";
      $("#version").textContent = config.version ? `v${config.version}` : "";
    } catch {
      $("#engine-model").textContent = "Config unavailable";
    }
  }
  async function loadSnapshot(force = false) {
    if (state.loading) return;
    state.loading = true;
    const button = $("#refresh-button");
    if (force) {
      button.setAttribute("aria-busy", "true");
      loadConfig();
    }
    try {
      state.snapshot = await (force
        ? fetchJson("/api/refresh", { method: "POST" })
        : fetchJson("/api/overview"));
      state.error = "";
      if (force) toast("Workspace refreshed");
    } catch (error) {
      state.error = error.message;
      if (force) toast(`Refresh failed · ${error.message}`, true);
    } finally {
      state.loading = false;
      button.removeAttribute("aria-busy");
      render();
    }
  }
  function setLive(on) {
    state.live = on;
    $("#live-toggle").setAttribute("aria-pressed", String(on));
    $("#live-toggle span").textContent = on ? "Live" : "Paused";
    clearInterval(state.timer);
    if (on)
      state.timer = setInterval(() => {
        if (!document.hidden && !drawer.open) loadSnapshot();
      }, 5000);
  }
  function menu(open) {
    sidebar.classList.toggle("open", open);
    sidebar.inert = mobile.matches && !open;
    $(".main").inert = open;
    $("#menu-shade").hidden = !open;
    $("#mobile-menu").setAttribute("aria-expanded", String(open));
    if (open) $("#close-menu").focus();
    else if (mobile.matches) $("#mobile-menu").focus({ preventScroll: true });
  }
  function reset() {
    state.query = search.value = "";
    state.scanTab =
      state.findingRepo =
      state.findingSeverity =
      state.findingStatus =
        "all";
    state.scanPage = state.findingPage = state.usagePage = state.repoPage = 0;
  }
  function switchView(view, keepQuery = false) {
    const query = state.query;
    reset();
    if (keepQuery) search.value = state.query = query;
    state.view = view;
    if (sidebar.classList.contains("open")) menu(false);
    render();
    window.scrollTo(0, 0);
    $("#view").focus({ preventScroll: true });
  }
  document.addEventListener("click", (event) => {
    const target = event.target.closest("button, tr[tabindex]");
    if (!target) return;
    const d = target.dataset;
    if (d.view) {
      switchView(d.view, !!target.closest(".records") && !!state.query);
      return;
    }
    if ("closeDrawer" in d) return drawer.close();
    if (d.findingId) return openRecord("finding", d.findingId);
    if (d.openScan || d.scanId)
      return openRecord("scan", d.openScan || d.scanId);
    if (d.repoId || d.severity) {
      reset();
      state.findingRepo = d.repoId || "all";
      state.findingSeverity = d.severity || "all";
      state.view = "findings";
      window.scrollTo(0, 0);
      $("#view").focus({ preventScroll: true });
    } else if (d.scanTab) {
      state.scanTab = d.scanTab;
      state.scanPage = 0;
    } else if (d.sevFilter) {
      state.findingSeverity = d.sevFilter;
      state.findingPage = 0;
    } else if (d.days) state.days = Number(d.days);
    else if ("refresh" in d) return loadSnapshot(true);
    else if ("reset" in d) reset();
    else {
      const key = Object.keys(d).find((k) => k.endsWith("Page"));
      if (!key) return;
      state[key] = Number(d[key]);
      render();
      const first = $(".records tbody tr");
      first?.focus({ preventScroll: true });
      first?.scrollIntoView({ block: "nearest" });
      return;
    }
    render();
  });
  document.addEventListener("keydown", (event) => {
    if (drawer.open) return;
    if (sidebar.classList.contains("open")) {
      if (event.key === "Escape") menu(false);
      return;
    }
    if (
      event.key === "/" &&
      !event.ctrlKey &&
      !event.metaKey &&
      !event.target.matches("input,select,textarea")
    ) {
      event.preventDefault();
      search.focus();
    }
    if (
      ["Enter", " "].includes(event.key) &&
      event.target.matches("tr[tabindex]")
    ) {
      event.preventDefault();
      event.target.click();
    }
  });
  document.addEventListener("change", (event) => {
    if (event.target.id === "finding-status")
      state.findingStatus = event.target.value;
    else if (event.target.id === "finding-repo")
      state.findingRepo = event.target.value;
    else return;
    state.findingPage = 0;
    render();
  });
  search.addEventListener("input", () => {
    state.query = search.value;
    state.scanPage = state.findingPage = state.repoPage = state.usagePage = 0;
    render();
  });
  $("#refresh-button").addEventListener("click", () => loadSnapshot(true));
  $("#live-toggle").addEventListener("click", () => setLive(!state.live));
  $("#theme-toggle").addEventListener("click", () => {
    const root = document.documentElement;
    root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
    try {
      localStorage.setItem("codex-security-theme", root.dataset.theme);
    } catch {
      /* Storage disabled */
    }
  });
  try {
    const saved = localStorage.getItem("codex-security-theme");
    if (["light", "dark"].includes(saved))
      document.documentElement.dataset.theme = saved;
  } catch {
    /* Storage disabled */
  }
  $("#mobile-menu").addEventListener("click", () => menu(true));
  $("#menu-shade").addEventListener("click", () => menu(false));
  $("#close-menu").addEventListener("click", () => menu(false));
  sidebar.inert = mobile.matches;
  mobile.addEventListener("change", () => menu(false));
  $$("[data-icon]").forEach((el) => {
    el.innerHTML = icon(el.dataset.icon, 18);
  });
  $("#terrain").innerHTML = terrain();
  render();
  loadConfig();
  loadSnapshot();
  setLive(true);
})();
