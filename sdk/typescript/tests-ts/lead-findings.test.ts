import { expect, mock, test } from "bun:test";
import {
  appendFile,
  mkdir,
  readFile,
  utimes,
  writeFile,
} from "node:fs/promises";
import { basename, join } from "node:path";
import { exportArtifact } from "../src/artifact-export.js";
import { deriveFindingIdentity, loadContract } from "../src/contract.js";
import {
  appendLeadFindings,
  summarizePriorFindings,
} from "../src/lead-findings.js";
import { citeChain, indexLeadReports } from "../src/lead-reports.js";
import type { FindingsDocument } from "../src/models.js";
import { prepareScanLeads } from "../src/scan-leads.js";
import { atOrAboveSeverity } from "../src/scan-settings.js";
import { workbenchArgs } from "../src/workbench-arguments.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { readJson, writeJson } from "./support/json.js";
import { readReviewState } from "./support/review-state.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import {
  scanRegistrationArguments,
  workbenchCommand,
} from "./support/workbench-command.js";

function match(before = "standard-0") {
  return JSON.stringify({
    matches: [
      {
        beforeOccurrenceIds: [before],
        afterOccurrenceIds: ["lead-0"],
        confidence: "high",
        reason: "Same failed control and fix.",
      },
    ],
    uncertain: [],
    related: [],
  });
}

async function standardDraft(
  path: string,
  { customValidation = false, scope = "", ruleId = "", exclude = "" } = {},
) {
  const repo = join(path, "repo");
  const scanDir = join(path, "scan");
  await mkdir(repo);
  await mkdir(scanDir, { mode: 0o700 });
  const workbench = workbenchCommand(join(path, "state"));
  if (scope) await mkdir(join(repo, scope));
  const registration = await workbench(
    scanRegistrationArguments(
      repo,
      scanDir,
      "standard",
      scope ? [scope] : [],
      exclude ? [exclude] : undefined,
    ),
  );
  const scanId = String(registration["scanId"]);
  const example = await readJson<FindingsDocument>(
    join(PLUGIN_ROOT, "examples/completed-scan/findings.json"),
  );
  const { findingId, occurrenceId, fingerprints, ...finding } =
    example.findings[0]!;
  if (ruleId) finding.ruleId = ruleId;
  const standard = {
    ...finding,
    ...(customValidation && {
      extensions: { customValidationSurfaceIds: ["original"] },
    }),
    ...deriveFindingIdentity(
      scanId,
      String(registration["targetId"]),
      finding.ruleId,
      finding.identity,
    ),
  };
  const reviewState = {
    surfaces: [
      {
        id: "original",
        label: finding.title,
        disposition: "reported" as const,
        receiptRefs: [],
      },
    ],
    explicitExclusions: [],
    deferred: [],
  };
  const draftPath = join(scanDir, "drafts", `${scanId}.json`);
  await mkdir(join(scanDir, "drafts"), { recursive: true });
  await writeJson(draftPath, {
    manifest: { scan: { complete: true, extensions: { retained: true } } },
    findings: { findings: [standard] },
    reviewState,
  });
  await workbench(workbenchArgs("write-scan-draft", { scanId, draftPath }));
  const repeated = {
    ...finding,
    title: "Files escape the extraction root",
    identity: { anchor: "reworded" },
  };
  const distinct = {
    ...finding,
    title: "Unbounded extraction",
    identity: { anchor: "size" },
    rootCause: "No limit on extracted bytes",
    remediation: "Enforce a size limit",
  };
  return {
    scanDir,
    scanId,
    workbench,
    customValidation,
    warn: mock(),
    finding,
    standard,
    reviewState,
    repeated,
    distinct,
    async seal() {
      await workbench(["complete-scan", "--scan-id", scanId]);
      return loadContract(scanDir, {
        pluginRoot: PLUGIN_ROOT,
        expectedScanId: scanId,
      });
    },
  };
}

test("lead review reports an invalid draft without replacing findings", async () => {
  await using tmp = await scopedTemporaryDirectory("codex-security-alerts-");
  const review = await standardDraft(tmp.path);
  const manifest = join(review.scanDir, "scan-manifest.json");
  const findings = join(review.scanDir, "findings.json");
  const original = await readFile(findings);
  for (const [bytes, message] of [
    [Buffer.from([0xff]), /Invalid JSON in scan draft scan-manifest.json/u],
    [
      Buffer.from('{"scan":null}'),
      /Expected a scan draft object at manifest.scan/u,
    ],
  ] as const) {
    await writeFile(manifest, bytes);
    await expect(appendLeadFindings(review, [review.distinct])).rejects.toThrow(
      message,
    );
    expect(await readFile(manifest)).toEqual(bytes);
    expect(await readFile(findings)).toEqual(original);
  }
});

test("alert review appends distinct findings to Standard and seals both together", async () => {
  await using tmp = await scopedTemporaryDirectory("codex-security-alerts-");
  const review = await standardDraft(tmp.path);
  const { scanDir, finding, repeated, distinct } = review;
  const sibling = {
    ...finding,
    identity: { ...finding.identity, instance: "second-archive" },
  };
  const caller = { path: "src/import.js", startLine: 8 };
  const implementation = {
    version: "1.0.0",
    path: "node_modules/archive/index.js",
  };
  const citation = {
    report: "report.sarif",
    run: 0,
    result: 0,
    ruleId: "CVE-2099-1234",
    package: "npm:archive",
    versions: [implementation.version],
    implementations: [implementation],
  };
  const second = { ...citation, result: 1, ruleId: "CVE-2099-1235" };
  const lead = {
    ...finding,
    title: "A second archive entry point",
    locations: [caller],
    codeEvidence: [
      {
        ...caller,
        id: "caller",
        label: "Import",
        code: "archive.extract(entry)",
        explanation: "Passes the uploaded entry.",
      },
      {
        path: implementation.path,
        startLine: 2,
        id: "write",
        label: "Extraction",
        code: "write(entry.name)",
        explanation: "Uses the supplied path directly.",
      },
    ],
    provenance: { source: "local_plugin", lead: citation },
  };
  const compare = mock(async (prompt: string) => {
    expect(prompt).toContain(repeated.title);
    expect(prompt).toContain(distinct.remediation);
    expect(prompt).not.toContain(lead.title);
    return match();
  });
  expect(
    await appendLeadFindings(
      review,
      [
        { ...finding, title: lead.title },
        repeated,
        { ...distinct, title: finding.title },
        sibling,
        lead,
        lead,
        { ...lead, provenance: { source: "local_plugin", lead: second } },
      ],
      compare,
    ),
  ).toBeTruthy();
  expect(compare).toHaveBeenCalledTimes(1);
  expect(await readReviewState(scanDir)).toEqual(review.reviewState);
  const sealed = await review.seal();
  expect(sealed.findings.findings).toMatchObject([
    review.standard,
    { ...distinct, title: finding.title },
    {
      title: sibling.title,
      provenance: { preservedIdentity: sibling.identity },
    },
    {
      ...lead,
      identity: { ...finding.identity, instance: expect.any(String) },
      provenance: {
        ...lead.provenance,
        corroboratingLeads: [
          { ...second, locations: [caller], codeEvidence: lead.codeEvidence },
        ],
        preservedIdentity: finding.identity,
        originalSeverity: lead.severity,
      },
    },
  ]);
  expect(await readFile(join(scanDir, "report.md"), "utf8")).toContain(
    lead.title,
  );
  expect(await appendLeadFindings(review, [distinct])).toBe(false);
  expect(review.warn).toHaveBeenCalledTimes(1);
});

test.each(["before", "after"])(
  "an interruption %s switching the checkpoint head preserves both Standard findings",
  async (when) => {
    await using tmp = await scopedTemporaryDirectory("codex-security-draft-");
    const review = await standardDraft(tmp.path);
    const files = ["findings.json", "scan-manifest.json"];
    if (when === "before") files.push("checkpoint-head.json");
    const paths = files.map((name) => join(review.scanDir, name));
    const previous = await Promise.all(paths.map((path) => readFile(path)));

    // Leave the second checkpoint on disk and undo the writes after the interruption.
    await appendLeadFindings(review, [review.distinct]);
    for (const [i, path] of paths.entries()) {
      await writeFile(path, previous[i]!);
      await utimes(path, 1, 1);
    }

    await expect(
      appendLeadFindings({ ...review, customValidation: true }, [
        review.repeated,
      ]),
    ).rejects.toThrow("Cannot validate a stale draft");
    const appended = await appendLeadFindings(review, [review.repeated]);
    expect((await review.seal()).findings.findings).toMatchObject([
      review.standard,
      review.distinct,
    ]);
    expect(appended).toBe(false);
    expect(review.warn).toHaveBeenCalledTimes(1);
  },
);

test("a concurrent checkpoint wins over an in-flight comparison", async () => {
  await using tmp = await scopedTemporaryDirectory(
    "codex-security-checkpoint-",
  );
  const review = await standardDraft(tmp.path);
  const file = join(review.scanDir, "findings.json");
  const compare = async () => {
    await appendFile(file, "\n");
    return JSON.stringify({ matches: [], uncertain: [], related: [] });
  };
  await expect(
    appendLeadFindings(review, [review.distinct], compare),
  ).rejects.toThrow("scan_draft_conflict");
  expect((await review.seal()).findings.findings).toEqual([review.standard]);
});

test("exact and reworded alerts retain their evidence and application ratings on one issue", async () => {
  await using tmp = await scopedTemporaryDirectory("codex-security-citations-");
  const review = await standardDraft(tmp.path);
  const { scanDir, finding, standard } = review;
  const first = { report: "report.sarif", run: 0, result: 3, ruleId: null };
  const second = { ...first, result: 7, ruleId: "EXAMPLE|[link]" };
  const lead = {
    ...first,
    chain: [second],
    chainDescription: "An extracted file replaces a startup script.",
  };
  const evidence = {
    remediation: "Move startup scripts outside the writable tree.",
    attackPath: { impact: "The script runs as the service." },
    validation: { summary: "The service loads the script at startup." },
  };
  const exact = {
    ...finding,
    ...evidence,
    provenance: { source: "local_plugin", lead },
  };
  const paraphrase = "An overwritten startup script gives code execution.";
  const startup = {
    id: "startup",
    path: "startup.py",
    startLine: 2,
    label: "Service startup",
    code: 'run_path("uploads/install.py")',
    explanation: "The service runs the overwritten script.",
  };
  await writeFile(
    join(tmp.path, "repo", startup.path),
    "from runpy import run_path\n" + startup.code,
  );
  const repeated = {
    ...review.repeated,
    codeEvidence: [startup],
    attackPath: {
      impact: {
        level: "critical",
        why: "The service account can deploy to every tenant.",
        rationale: "The replacement inherits the deployment credentials.",
      },
    },
    validation: {
      method: "Restarted the service with an archive fixture.",
      evidenceRefs: [startup.id],
      assertions: ["The replacement script ran with deployment credentials."],
    },
  };
  repeated.provenance = {
    ...exact.provenance,
    lead: { ...lead, chainDescription: paraphrase },
  };
  repeated.severity = {
    level: "critical",
    rationale: "Additional application impact",
  };
  await appendLeadFindings(review, [exact]);
  expect(
    await appendLeadFindings(review, [repeated], async () => match()),
  ).toHaveLength(1);
  expect(await appendLeadFindings(review, [exact])).toBe(false);
  const sealed = await review.seal();
  expect(sealed.findings.findings).toMatchObject([
    {
      ...standard,
      severity: repeated.severity,
      provenance: {
        originalSeverity: standard.severity,
        corroboratingLeads: [
          {
            ...lead,
            ...evidence,
            severity: exact.severity,
            locations: exact.locations,
          },
          {
            ...first,
            severity: repeated.severity,
            locations: repeated.locations,
          },
        ],
      },
    },
  ]);
  const report = await readFile(join(scanDir, "report.md"), "utf8");
  expect(report).toContain(`#1 ${standard.title}`);
  expect(report).toContain("runs[0].results[3]");
  expect(report).toContain("EXAMPLE\\|\\[link\\]");
  expect(report).toContain(lead.chainDescription);
  expect(report).not.toContain(paraphrase);
  const chains = report
    .split("### Attack chains")[1]
    ?.split("### Lead evidence")[0];
  expect(chains).toContain(evidence.remediation);
  expect(chains).toContain(evidence.attackPath.impact);
  expect(chains).toContain(evidence.validation.summary);
  expect(chains).toContain(repeated.attackPath.impact.why);
  expect(chains).toContain(repeated.attackPath.impact.rationale);
  expect(chains).toContain(repeated.validation.method);
  expect(chains).toContain(repeated.validation.assertions[0]);
  expect(chains).toContain("startup.py:2");
  expect(chains).not.toContain(startup.code);
  expect(await summarizePriorFindings(sealed.findings.findings)).toMatchObject([
    {
      chains: [
        { citations: [first, second], description: lead.chainDescription },
      ],
    },
  ]);
});

test("swapping ratings and dropping a sibling preserve the CI decision and issue identity", async () => {
  const identities = [];
  for (const firstScan of [true, false]) {
    await using tmp = await scopedTemporaryDirectory(
      "codex-security-siblings-",
    );
    const review = await standardDraft(tmp.path);
    const invoice = {
      ...review.distinct,
      locations: [{ path: "invoices.py", startLine: 6 }],
      provenance: { source: "local_plugin", lead: { ruleId: "ALERT" } },
    };
    const low = { ...invoice, severity: { level: "low" as const } };
    const avatar = {
      ...low,
      locations: [{ path: "avatars.py", startLine: 6 }],
    };
    await appendLeadFindings(
      review,
      firstScan ? [avatar, low, invoice] : [invoice, low],
    );
    const { findings } = (await review.seal()).findings;
    const kept = findings.at(-1)!;
    expect(kept.locations).toEqual(invoice.locations);
    expect(atOrAboveSeverity("high")(kept)).toBe(true);
    expect(kept.provenance["corroboratingLeads"]).toMatchObject([
      { severity: firstScan ? invoice.severity : low.severity },
    ]);
    if (firstScan) expect(kept.identity).not.toEqual(findings[1]!.identity);
    identities.push(kept.identity);
  }
  expect(identities[0]).toEqual(identities[1]);
});

test("an incomplete review with no submissions is distinguishable in saved results", async () => {
  await using tmp = await scopedTemporaryDirectory(
    "codex-security-incomplete-leads-",
  );
  const review = await standardDraft(tmp.path);
  const leadReview = {
    status: "incomplete" as const,
    reason: "Reviewer disconnected",
    dependencies: { installed: 12, matched: 3, resolved: 2 },
  };
  await appendLeadFindings({ ...review, leadReview }, []);
  const sealed = await review.seal();
  expect(sealed.manifest.scan["extensions"]).toEqual({
    retained: true,
    leadReview,
  });
  expect(sealed.findings.findings).toEqual([review.standard]);
  expect(await readFile(join(review.scanDir, "report.md"), "utf8")).toContain(
    leadReview.reason,
  );
  const source = { directory: review.scanDir };
  const html = join(tmp.path, "report.html");
  const sarif = join(tmp.path, "report.sarif");
  await exportArtifact({ source, format: "html", output: html });
  await exportArtifact({ source, format: "sarif", output: sarif });
  const { runs } = JSON.parse(await readFile(sarif, "utf8"));
  expect(await readFile(html, "utf8")).toContain(leadReview.reason);
  expect(runs[0].invocations[0]).toMatchObject({
    executionSuccessful: true,
    toolExecutionNotifications: expect.arrayContaining([
      {
        level: "warning",
        message: { text: expect.stringContaining(leadReview.reason) },
      },
    ]),
  });
});

test("a malformed or stale draft cannot send excluded findings to lead comparison", async () => {
  await using tmp = await scopedTemporaryDirectory("codex-security-scope-");
  const review = await standardDraft(tmp.path, { exclude: "src" });
  const path = join(review.scanDir, "scan-manifest.json");
  const manifest = await readJson<{
    scan: { scope: { excludePaths: unknown } };
  }>(path);
  const compare = mock(async () => match());
  for (const exclusions of ["src", []]) {
    manifest.scan.scope.excludePaths = exclusions;
    await writeJson(path, manifest);
    expect(await appendLeadFindings(review, [review.distinct], compare)).toBe(
      false,
    );
  }
  expect(compare).not.toHaveBeenCalled();
});

test("a scoped caller survives when the original draft only cited an excluded library", async () => {
  await using tmp = await scopedTemporaryDirectory("codex-security-scope-");
  const review = await standardDraft(tmp.path, {
    scope: "app",
    customValidation: true,
  });
  const caller = {
    ...review.finding,
    locations: [
      { path: "app/upload.py", startLine: 4 },
      ...review.finding.locations,
    ],
  };
  await appendLeadFindings(review, [caller]);
  const workbench = mock(review.workbench);
  const status = {
    ...review,
    workbench,
    leadReview: { status: "completed" as const },
  };
  const snapshot = await appendLeadFindings(
    { ...status, forChainReview: true },
    [],
  );
  expect(snapshot).toMatchObject([{ locations: caller.locations }]);
  await appendLeadFindings(status, []);
  expect(
    workbench.mock.calls.filter(([args]) => args[0] === "check-finding-scope"),
  ).toHaveLength(1);

  // Custom validation runs before final scope filtering. Both provisional
  // surfaces must still have a candidate, even with the same semantic anchor.
  const { findings } = await readJson<FindingsDocument>(
    join(review.scanDir, "findings.json"),
  );
  const { surfaces } = await readReviewState(review.scanDir);
  expect(findings[0]).toEqual(review.standard);
  expect(
    findings.flatMap((row) => row.extensions?.["customValidationSurfaceIds"]),
  ).toEqual(surfaces.map((surface) => surface.id));
  const sealed = await review.seal();
  expect(sealed.findings.findings.map((row) => row.locations)).toEqual([
    caller.locations,
  ]);
});

test("an unsupported match keeps the candidate for custom validation on its own surface", async () => {
  await using tmp = await scopedTemporaryDirectory("codex-security-surfaces-");
  const review = await standardDraft(tmp.path, { customValidation: true });
  await appendLeadFindings(review, [review.distinct], async () =>
    match("unknown"),
  );
  expect(review.warn).toHaveBeenCalledTimes(1);
  const { findings } = await readJson<FindingsDocument>(
    join(review.scanDir, "findings.json"),
  );
  const { surfaces } = await readReviewState(review.scanDir);
  expect(findings[0]).toEqual(review.standard);
  expect(surfaces[0]).toEqual(review.reviewState.surfaces[0]);
  expect(surfaces[1]).toMatchObject({
    label: review.distinct.title,
    disposition: "reported",
  });
  expect(findings[1]!.extensions?.["customValidationSurfaceIds"]).toEqual([
    surfaces[1]!.id,
  ]);
});

test("re-exported chains link only cited advisories and retain OSV aliases", async () => {
  await using tmp = await scopedTemporaryDirectory("sarif-reimport-");
  const cve = "CVE-2099-1234";
  const ghsa = "GHSA-2345-6789-2345";
  const pysec = "PYSEC-2099-1";
  const original = { ruleId: cve, report: "alerts.sarif", run: 0, result: 0 };
  const path = join(tmp.path, original.report);
  function advisory(id: string, alias: string) {
    return {
      ruleId: id,
      message: { text: "Affected release" },
      properties: { advisories: [{ id, aliases: [alias] }] },
    };
  }
  async function supply(results: unknown[]) {
    await writeJson(path, {
      version: "2.1.0",
      runs: [{ tool: { driver: { name: "OSV" } }, results }],
    });
    return readReport(path);
  }
  async function readReport(file: string) {
    const scan = await prepareScanLeads({ leadSources: [file] }, tmp.path);
    const [report] = scan!.supplied.values();
    return [basename(file), report!] as const;
  }
  const alerts = await supply([advisory(cve, pysec), advisory(pysec, ghsa)]);
  const next = { ...original, ruleId: "CVE-2099-5678" };
  const bare = await supply(
    [next.ruleId, pysec, cve].map((ruleId) => ({
      ruleId,
      message: { text: ruleId },
    })),
  );

  const ref = {
    ...original,
    report: "results.sarif",
    ruleId: "cve-2099-99999",
  };
  async function save(name: string, lead?: object) {
    const root = join(tmp.path, name);
    await mkdir(root);
    const review = await standardDraft(root, { ruleId: ref.ruleId });
    if (lead)
      await appendLeadFindings(review, [
        { ...review.finding, provenance: { source: "local_plugin", lead } },
      ]);
    await review.seal();
    const exported = await readReport(
      join(review.scanDir, "exports/results.sarif"),
    );
    const result = JSON.parse(exported[1].content.toString()).runs[0]
      .results[0];
    return {
      resolve: indexLeadReports(new Map([bare, exported])).resolveChain,
      markdown: await readFile(join(review.scanDir, "report.md"), "utf8"),
      result,
    };
  }

  const alias = { ...original, result: 1, ruleId: pysec };
  const { resolveChain } = indexLeadReports(new Map([alerts]));
  const both = [cve, next.ruleId],
    known = [...both, ghsa, pysec];
  for (const [name, lead, cveIds, advisoryIds] of [
    ["application", undefined, [next.ruleId], [next.ruleId]],
    ["dependency", citeChain(resolveChain([original])), both, known],
    ["alias", citeChain(resolveChain([alias])), [next.ruleId], known],
  ] as const) {
    const prior = await save(name, lead);
    const chain = citeChain(
      prior.resolve([ref, next]),
      "The extracted file reaches the next handler.",
    );
    const current = await save(name + "-reexport", chain);
    const views: string[] = [current.markdown, current.result.message.text];
    for (const view of views) {
      const row = view.split("\n").find((line) => /linked CVEs/iu.test(line));
      const ids = row?.match(/CVE-\d+-\d+/giu) ?? [];
      expect(Array.from(ids)).toEqual([...cveIds]);
    }
    expect(current.result.properties.leads).toMatchObject([
      { ...ref, cveIds },
      next,
    ]);
    expect(current.resolve([ref])[0]!.citation).toMatchObject({
      cveIds: name === "dependency" ? [] : [next.ruleId],
      advisoryIds,
    });

    // Neither reader has the OSV feed that established the aliases.
    for (const { resolve } of [prior, current]) {
      const check = () => resolve([alias, ref]);
      if (lead) {
        expect(check).toThrow("same advisory");
        // The saved finding is the only witness that two bare alerts are aliases.
        const direct = { ...original, result: 2 };
        expect(() => resolve([alias, direct])).toThrow("same advisory");
        expect(resolve([direct, next])).toHaveLength(2);
      } else expect(check).not.toThrow();
    }
  }
});
