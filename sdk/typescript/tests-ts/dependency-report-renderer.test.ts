import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { runInNewContext } from "node:vm";
import { renderDependencyCode } from "../src/validation/report/audit.js";
import { renderDependencyReport } from "../src/validation/report/renderer.js";
import { reportInteractions } from "../src/validation/report/ui.js";
import {
  renderDependencyReportMarkdown,
  renderDependencyReportSummary,
} from "../src/validation/report/text.js";
import {
  repositoryReport,
  report,
  reviewed,
  service,
  sourceRef,
  unresolved,
  variantReport,
  withExcerpts,
} from "./support/dependency-report-fixtures.js";

function renderRepository(input: Parameters<typeof repositoryReport>[0]) {
  return renderDependencyReport(repositoryReport(input));
}

function text(html: string) {
  const content = elements(html, "body")[0] ?? elements(html, "article")[0];
  if (!content) throw new Error("Missing report or finding");
  return content.text;
}
function elements(html: string, selector: string, attrs: string[] = []) {
  const result: { text: string; attrs: Record<string, string | null> }[] = [];
  new HTMLRewriter()
    .on(selector, {
      element(node) {
        result.push({
          text: "",
          attrs: Object.fromEntries(
            attrs.map((a) => [a, node.getAttribute(a)]),
          ),
        });
      },
      text(node) {
        result.at(-1)!.text += " " + node.text;
      },
    })
    .transform(html);
  return result.map((r) => ({
    ...r,
    text: r.text.replace(/\s+/gu, " ").trim(),
  }));
}
function attributes(html: string, selector: string, attr: string) {
  return elements(html, selector, [attr]).map((node) => node.attrs[attr]);
}

function panel(html: string, id: string) {
  const article = html.match(
    new RegExp('<article[^>]* id="' + id + '"[^>]*>[\\s\\S]*?</article>'),
  )?.[0];
  if (!article) throw new Error("Missing finding: " + id);
  return article;
}

function reportSearch(html: string) {
  const links = elements(html, "[data-entry]", [
    "data-verdict",
    "data-search-text",
  ]).map(({ text, attrs }) => ({
    textContent: text,
    dataset: {
      verdict: attrs["data-verdict"],
      searchText: attrs["data-search-text"],
    },
    parentElement: { hidden: false },
  }));
  const search = Object.assign(new EventTarget(), { value: "" });
  const verdict = Object.assign(new EventTarget(), { value: "" });
  const output = { textContent: "" };
  const tools = {
    hidden: true,
    querySelector: (selector: string) =>
      selector === "input" ? search : selector === "select" ? verdict : output,
  };
  runInNewContext(reportInteractions, {
    document: {
      querySelector: (selector: string) =>
        selector === "[data-tools]" ? tools : null,
      querySelectorAll: (selector: string) =>
        selector === "[data-entry]" ? links : [],
    },
  });
  expect(tools.hidden).toBe(false);
  return (query: string, state = "") => {
    search.value = query;
    search.dispatchEvent(new Event("input"));
    verdict.value = state;
    verdict.dispatchEvent(new Event("change"));
    const visible = links.flatMap(({ parentElement }, index) =>
      parentElement.hidden ? [] : [index],
    );
    expect(output.textContent).toBe(visible.length + " of " + links.length);
    return visible;
  };
}

test("report search finds composed and decomposed file names", () => {
  const names = ["src/plain.ts", "src/Résumé.ts", "src/설정.ts"];
  for (const stored of ["NFC", "NFD"]) {
    const find = reportSearch(
      renderRepository(
        report(
          names.map((name, index) =>
            reviewed(index, { location: name.normalize(stored) }),
          ),
        ),
      ),
    );
    expect(find("")).toEqual([0, 1, 2]);
    expect(find("PLAIN")).toEqual([0]);
    expect(find("PLAIN", "ruled_out")).toEqual([]);
    expect(find("plain", "unknown")).toEqual([0]);
    expect(find("src/re")).toEqual([]);
    for (const typed of ["NFC", "NFD"]) {
      expect(find("RÉSUMÉ".normalize(typed))).toEqual([1]);
      expect(find(" src  설정 ".normalize(typed))).toEqual([2]);
    }
  }
});

test("first-party results keep the supplied identity, verdict and cited evidence across formats", () => {
  const input = {
    schemaVersion: 4,
    subject: { kind: "findings" },
    target: { repository: "demo", sha: "a".repeat(40) },
    status: "complete",
    vulnerabilities: [
      {
        kind: "finding",
        id: 'F-7"><img>',
        title: "Profile update",
        status: "complete",
        result: {
          verdict: "potentially_exploitable",
          reason: "No ownership check",
          questions: ["Is the route public?"],
          findingRefs: [],
          review: { status: "not_reviewed" },
        },
        coverage: ["Checked both handlers"],
        evidence: [
          {
            path: "src/profile.ts",
            startLine: 4,
            endLine: 6,
            reason: "Uses request ID",
          },
        ],
      },
    ],
  };
  const html = renderDependencyReport(input);
  expect(elements(html, "img")).toHaveLength(0);
  expect(attributes(html, "[data-entry]", "data-verdict")).toEqual([
    "potentially_exploitable",
  ]);
  for (const output of [
    text(html),
    renderDependencyReportMarkdown(input),
    renderDependencyReportSummary(input),
  ]) {
    expect(output).toContain("F-7");
    expect(output).toContain("Profile update");
    expect(output).toContain("No ownership check");
    expect(output).toContain("Is the route public?");
    expect(output).toContain("Not independently reviewed");
    expect(output).toContain("Checked both handlers");
    expect(output).toContain("src/profile.ts:4–6");
    expect(output).toContain("Uses request ID");
    expect(output).not.toContain("No dependency use");
  }
});

test("renders untrusted source as escaped, numbered lines", () => {
  const source =
    'const item = "<img src=x onerror=alert(1)> & data";\r\n\nreturn item;\n';
  const html = renderDependencyCode(source, 17, 19);
  expect(html).not.toContain("<img");
  expect(html).toContain("&lt;img src=x onerror=alert(1)&gt; &amp; data");
  expect(html).toContain("&#13;");
  expect(attributes(html, ".code-row", "data-line")).toEqual([
    "17",
    "18",
    "19",
    "20",
  ]);
  expect(attributes(html, "[data-highlighted]", "data-line")).toEqual(["19"]);
  expect(elements(html, "pre code")).toHaveLength(1);
  const plain = renderDependencyCode(source, 17);
  expect(plain).not.toContain("<img");
  expect(plain).not.toContain("data-highlighted");
});

test("marks only unambiguous expressions on the cited line and escapes syntax inside the mark", () => {
  const listing = (line: string, argument: string) =>
    renderDependencyCode(line, 3, 3, argument);
  expect(listing("run(a, a)", "a")).not.toContain("<mark");
  expect(listing("run(payload)", "load")).not.toContain("<mark");
  const marked = listing('read(doc["<main>"])', 'doc["<main>"]');
  expect(marked).toContain("<mark>doc[&quot;&lt;main&gt;&quot;]</mark>");
});

describe("call site report", () => {
  test("source-only code starts at the reviewed call, with conditions and the deciding check", () => {
    const raw = variantReport();
    const html = renderRepository(
      withExcerpts(raw, ["return decodeFrame(document);"]),
    );
    const source = panel(html, "use-1-1");
    expect(text(source)).toContain("Source review");
    expect(attributes(source, "details.frame", "data-role")).toEqual([
      "call_site",
    ]);
    const active = elements(source, "details.frame[open] [data-highlighted]", [
      "data-line",
    ]);
    expect(active.map((row) => row.attrs["data-line"])).toEqual(["2"]);
    expect(active[0]!.text).toContain("decodeFrame");
    expect(attributes(source, "[data-condition]", "data-condition")).toEqual([
      "met",
      "unknown",
    ]);
    const shared = panel(html, "use-1-3");
    expect(text(shared)).toContain("Cedar");
    expect(text(shared)).toContain("Spruce");
    expect(elements(html, '[data-entry="use-1-3"]')).toHaveLength(1);
    const canary = panel(html, "use-1-2");
    expect(text(canary)).toContain("linux/arm64");
    expect(text(source)).toContain("sha256:" + "2".repeat(64));
    expect(text(canary)).toContain("sha256:" + "3".repeat(64));
    expect(canary).not.toContain("2".repeat(64));
    expect(source).not.toContain("3".repeat(64));
  });
  test("preserves links, dismissed coverage and source bindings after priority sorting", () => {
    const a = reviewed(1, {
        verdict: "ruled_out",
        reason: "Excluded by a source guard.",
      }),
      b = reviewed(2, { verdict: "potentially_exploitable", version: "1.0" });
    a.services = [service("svc:a", "Alpha", a.decidingEvidence[0]!)];
    // Both use the same range; only the first use has an approved source claim.
    b.evidence = a.evidence;
    b.decidingEvidence = a.decidingEvidence;
    b.services = [service("wrong", "Wrong service", sourceRef("other.ts", 9))];
    const dismissed = unresolved(2, {
      kind: "dismissed",
      evidence: [
        { path: "src/handler-1.ts", startLine: 1, endLine: 1, supports: [] },
      ],
      decidingEvidence: [sourceRef("src/handler-1.ts", 1)],
    });
    const input = withExcerpts(
      report([a], [dismissed]),
      ["safeMode();"],
      ["dismissedMode();"],
    );
    input.findings.push(b);
    input.dispositions.unshift(unresolved(1));
    input.dispositions.push(unresolved(3));
    input.claimEvidence.sources["uncited"] = {
      path: "src/handler-1.ts",
      startLine: 3,
      endLine: 3,
      excerpt: "uncitedMode();",
    };
    const raw = repositoryReport(input);
    Object.assign(raw.vulnerabilities[0]!.result!, {
      verdict: b.verdict,
      reason: b.reason,
      findingRefs: [1],
    });
    const html = renderDependencyReport(raw);
    expect(panel(html, "use-1-1")).toContain("Alpha");
    expect(html).not.toContain("Wrong service");
    expect(attributes(html, ".aggregate-result a", "href")).toEqual([
      "#use-1-2",
    ]);
    const [resultId] = attributes(html, ".aggregate-result", "id");
    expect(resultId).toBeTruthy();
    expect(attributes(panel(html, "use-1-2"), "a", "href")).toContain(
      "#" + resultId,
    );
    expect(attributes(html, "a[data-entry]", "href")).toEqual([
      "#use-1-2",
      "#use-1-1",
      "#coverage-1-1",
      "#coverage-1-3",
    ]);
    const dismissedItems = elements(html, "details#coverage-1-2");
    expect(dismissedItems).toHaveLength(1);
    expect(dismissedItems[0]!.text).toContain("dismissedMode");
    expect(html).not.toContain("uncitedMode");
    expect(panel(html, "use-1-1")).toContain("safeMode");
    expect(panel(html, "use-1-2")).not.toContain("safeMode");
  });
  test("shows the conclusion before its premise and binds excerpts to the cited revision and commit", () => {
    const use = reviewed(1);
    use.evidence[0]!.commit = "a".repeat(40);
    const input = withExcerpts(report([use]), ["hiddenExcerpt()"]);
    const premise = input.findings[0]!.supportingClaims![0]!;
    const ref = { ...premise, id: "conclusion" };
    const conclusion = {
      ...input.claims[0]!,
      ...ref,
      dependencies: [premise],
      decision: { ...input.claims[0]!.decision, reason: "Call path verified." },
      evidence: { sourceIds: [], receiptIds: [] },
    };
    const render = () =>
      renderRepository({
        ...input,
        findings: [
          { ...use, conclusionClaim: ref, supportingClaims: [premise] },
        ],
        claims: [conclusion, ...input.claims],
      });
    const complete = text(panel(render(), "use-1-1"));
    expect(complete).toMatch(/Call path verified\..*Source verified/u);
    expect(complete).toContain("hiddenExcerpt");
    input.claims[0]!.revision++;
    const stale = text(panel(render(), "use-1-1"));
    expect(stale).toContain("Missing claim: evidence-0 · r1");
    expect(stale).not.toContain("hiddenExcerpt");
    input.claims[0]!.revision--;
    input.claimEvidence.sources["cite-0-0"]!.commit = "f".repeat(40);
    expect(render()).not.toContain("hiddenExcerpt");
    delete use.evidence[0]!.commit;
    input.claimEvidence.sources["cite-0-0"]!.commit = "";
    expect(render()).not.toContain("hiddenExcerpt");
  });
  test("renders advisory description, affected package versions and vulnerable functions with safe links", () => {
    const u = reviewed(1),
      url = "https://example.invalid/advisories/CVE-2099-44001",
      raw = "<img src=x onerror=alert(1)>",
      suspicious =
        "https://fixture:synthetic-password@example.invalid/advisory?token=synthetic-token";
    const r = {
      ...report([u]),
      advisoryDetails: [
        {
          id: "CVE-2099-44001",
          url,
          summary: `Decoder issue ${raw}`,
          body: "A malformed frame crosses a bound.",
          affected: [
            {
              package: { ecosystem: "npm", name: "sample-codec" },
              ecosystem_specific: {
                affects: { functions: ["Decoder.decode " + raw] },
              },
              ranges: [
                {
                  type: "SEMVER",
                  events: [{ introduced: "0" }, { fixed: "1.2.4" }],
                },
              ],
            },
          ],
        },
        {
          id: "invalid",
          url: "javascript:alert(1)",
          affected: [],
        },
        { id: "sensitive", url: suspicious, affected: [] },
      ],
    };
    const html = renderRepository(r);
    for (const v of [
      "A malformed frame",
      "Decoder.decode",
      "sample-codec",
      "fixed in 1.2.4",
    ])
      expect(text(html)).toContain(v);
    expect(html).not.toContain(raw);
    expect(html).not.toContain('href="javascript:');
    expect(attributes(html, "a[rel=noreferrer]", "href")).toEqual([url]);
    expect(html).toContain("&lt;img");
    expect(html).toContain("Link omitted (credentials in URL)");
    expect(html).not.toContain("synthetic-password");
    expect(html).not.toContain("synthetic-token");
  });
  test("escapes untrusted metadata and snippets, verifies the script hash and loads no external resources", () => {
    const raw = '<svg onload="alert(1)">',
      u = reviewed(1, {
        location: raw,
        reason: raw,
        component: raw,
        services: [service("svc:x", raw, sourceRef("src/handler-1.ts", 2))],
      });
    const r = { ...withExcerpts(report([u]), [raw]), limitations: [raw] };
    const html = renderRepository(r);
    expect(html).not.toContain(raw);
    expect(html).toContain("&lt;svg");
    const scripts: string[] = [];
    new HTMLRewriter()
      .on("script", {
        element() {
          scripts.push("");
        },
        text(node) {
          scripts[scripts.length - 1] += node.text;
        },
      })
      .transform(html);
    expect(scripts).toHaveLength(1);
    const script = scripts[0]!;
    const policy = elements(
      html,
      'meta[http-equiv="Content-Security-Policy"]',
      ["content"],
    )[0]?.attrs["content"];
    expect(policy).toContain(
      `script-src 'sha256-${createHash("sha256").update(script).digest("base64")}'`,
    );
    expect(policy).toContain("default-src 'none'");
    expect(elements(html, "script[src]")).toHaveLength(0);
    expect(elements(html, "link[rel]")).toHaveLength(0);
  });
  test("follows cited argument renames and retains an exact anchor for each frame", () => {
    const input = "read.ts";
    const output = "write.ts";
    const item = reviewed(1, {
      evidence: [
        { path: input, startLine: 1, endLine: 2, supports: [] },
        { path: output, startLine: 4, endLine: 4, supports: [] },
      ],
      decidingEvidence: [
        sourceRef(input, 1),
        sourceRef(input, 2),
        sourceRef(output, 4),
      ],
      trace: [
        {
          kind: "source",
          label: "Request bytes",
          site: { path: input, line: 1 },
          argument: "request.body",
        },
        {
          kind: "handoff",
          label: "Document handler",
          site: { path: input, line: 2 },
          argument: "doc",
        },
      ],
      proof: {
        sink: {
          function: "codec.read",
          callSite: { path: output, line: 4 },
          argument: "payload",
        },
        conditions: [],
      },
    });
    const excerpts = [
      "const doc = request.body;\nhandle(doc);",
      "codec.read(payload);",
    ];
    const html = renderRepository(withExcerpts(report([item]), excerpts));
    expect(attributes(html, "details.frame", "data-role")).toEqual([
      "source",
      "call",
      "call_site",
    ]);
    expect(attributes(html, "details.frame [id]", "id")).toEqual([
      "use-1-1-frame-0",
      "use-1-1-frame-1",
      "use-1-1-frame-2",
    ]);
    expect(elements(html, 'a[href="#use-1-1-frame-2"]')).toHaveLength(1);
    expect(
      attributes(html, "details.frame [data-related]", "data-line"),
    ).toEqual(["2", "1"]);
    const gapped = {
      ...item,
      trace: [
        item.trace![0]!,
        { kind: "gap" as const, label: "Missing caller" },
        item.trace![1]!,
      ],
    };
    const gappedHtml = renderRepository(
      withExcerpts(report([gapped]), excerpts),
    );
    expect(
      elements(gappedHtml, "details.frame[open] [data-related]"),
    ).toHaveLength(0);

    for (const value of ["request.body", "doc", "payload"])
      expect(html).toContain(`<mark>${value}</mark>`);
  });

  test("never converts location labels into call frames or a coverage gap into a sink", () => {
    const item = reviewed(1, {
      location: "Upload → allegedWrapper() → allegedSink()",
    });
    expect(
      elements(renderRepository(report([item])), "details.frame"),
    ).toHaveLength(0);
    const gap = unresolved(1, {
      trace: [
        {
          kind: "source",
          label: "Upload",
          site: { path: "src/parser-1.ts", line: 2 },
        },
      ],
      handoff: {
        verified: "Bytes reach the parser.",
        missing: "Which plugin handles the document?",
      },
    });
    const html = renderRepository(report([], [gap]));
    expect(attributes(html, "details.frame", "data-role")).toEqual(["source"]);
    expect(html).toContain("Which plugin handles the document?");
    expect(html).toContain("Bytes reach the parser.");
  });
});

test("the index and supporting links reach every assessment with long paths and repeated sites", () => {
  const path = "src/" + "深".repeat(400) + "/same<file>.ts";
  const uses = Array.from({ length: 250 }, (_, i) =>
    reviewed(i, {
      location: "Same caller",
      evidence: [{ path, startLine: 4, endLine: 4, supports: [] }],
      decidingEvidence: [sourceRef(path, 4)],
    }),
  );
  const html = renderRepository(report(uses));
  const ids = attributes(html, "[id]", "id");
  expect(new Set(ids).size).toBe(ids.length);
  const hrefs = new Set(attributes(html, "a[data-entry]", "href"));
  expect(hrefs.size).toBe(uses.length);
  for (const id of attributes(html, "article", "id"))
    expect(hrefs.has("#" + id)).toBe(true);
  for (const target of attributes(html, 'a[href^="#"]', "href"))
    expect(ids.includes(target!.slice(1))).toBe(true);
  expect(html).toContain("深".repeat(400) + "/same&lt;file&gt;.ts:4");
  expect(elements(html, "article[hidden]")).toHaveLength(0);
  expect(text(html)).toContain("Handler 249 reaches the codec");
});

test("a captured stack keeps sparse original indices and jumps only to a unique reviewed sink", () => {
  const use = reviewed(1, {
    observationId: "obs",
    version: "2.0",
    proof: {
      sink: {
        function: "decode",
        callSite: { path: "src/handler-1.ts", line: 2 },
      },
      conditions: [],
    },
  });
  const raw = repositoryReport(withExcerpts(report([use]), ["decode(bytes)"]));
  const issue = raw.vulnerabilities[0]!;
  issue.findings[0]!.analyzer = "stacks";
  const analysis = issue.analyses[0]!;
  analysis.analyzer = "stacks";
  analysis.coverage!.observations = {
    ids: ["obs"],
    observed: 1,
    noMatch: 0,
    noCoverage: 0,
  };
  const selected = (index: number) => ({
    receiptId: "capture",
    originalPayloadSha256: "a".repeat(64),
    selection: { textBlock: null, record: ["stack", "frames", index] },
  });
  for (const index of [3, 1])
    issue.findings[0]!.decidingEvidence.push({
      kind: "receipt",
      ...selected(index),
    });
  const frame = (index: number, version: string, pkg = "sample-codec") => ({
    ...selected(index),
    server: "stack-packet",
    tool: "capture",
    result: {
      name: "decode",
      package: { name: pkg, version },
      binary: "bin<worker>",
      offset: 0,
    },
  });
  const receipts = analysis.evidence!.receipts;
  const capture = {
    server: "stack-packet",
    tool: "capture",
    id: "obs",
    receiptId: "capture",
    status: "observed",
    capturedFrameCount: 6,
    sinkMatches: [
      { rawIndex: 3, sinkId: "old" },
      { rawIndex: 1, sinkId: "new" },
    ],
    leads: [],
    origin: "profiler",
    labels: { env: "worker" },
    query: { coverage: "partial", selectors: { zone: "west" } },
  };
  receipts["capture"] = capture;
  receipts["old"] = frame(3, "1.0");
  receipts["new"] = frame(1, "2.0");
  const html = renderDependencyReport(raw);
  // Both bookmark formats must point inside the disclosure to open it.
  expect(attributes(html, "details.frame > div[id]", "id")).toEqual([
    "use-1-1-frame-0",
    "use-1-1-frame-1",
  ]);
  expect(attributes(html, "details.frame > div [id]", "id")).toEqual([
    "use-1-1-raw-3",
    "use-1-1-raw-1",
  ]);
  expect(elements(html, 'a[href="#use-1-1-raw-1"]')[0]?.text).toContain(
    "Jump to sink",
  );
  for (const value of [
    "2 frames omitted",
    "1 frame omitted from this report",
    "1 frame omitted at the leaf",
    "Partial or unknown search coverage",
    "decode(bytes)",
    "profiler",
    "west",
    "worker",
    "old",
    "new",
  ])
    expect(text(html)).toContain(value);
  expect(html).toContain("bin&lt;worker&gt;");
  receipts["old"] = frame(3, "2.0");
  const ambiguous = renderDependencyReport(raw);
  expect(ambiguous).not.toContain("Jump to sink");
  expect(text(ambiguous)).toContain("does not identify a single sink frame");

  // Without a catalog, a name alone cannot bind an unknown assessment.
  capture.sinkMatches = [];
  receipts["old"] = frame(3, "1.0", "other-codec");
  expect(renderDependencyReport(raw)).toContain("Jump to sink");
  receipts["new"] = frame(1, "2.0", "other-codec");
  expect(renderDependencyReport(raw)).not.toContain("Jump to sink");
  receipts["new"] = { ...frame(1, "2.0"), result: { name: "decode" } };
  receipts["capture"] = { ...capture, leads: [{ rawIndex: 1, sinkId: "new" }] };
  expect(
    attributes(renderDependencyReport(raw), "details.frame", "data-role"),
  ).toEqual(["call", "lead"]);
});
