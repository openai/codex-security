import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const demo = fileURLToPath(new URL("./demo.mjs", import.meta.url));

for (const tool of ["replay_export", "check_activity"]) {
  test(`${tool} binds evidence to pinned source and leaves an applicable diff for review`, (t) => {
    const root = mkdtempSync(join(tmpdir(), "splunk-test-"));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const output = execFileSync(
      process.execPath,
      [demo, "CVE-2019-10744", ...(tool === "check_activity" ? ["--mcp"] : [])],
      {
        env: { ...process.env, TMPDIR: root, TEMP: root, TMP: root },
        encoding: "utf8",
      },
    );
    const dir = join(
      root,
      readdirSync(root).find((x) => x.startsWith("splunk-case-")),
    );
    const repo = join(dir, "orders-api");
    const read = (name) => JSON.parse(readFileSync(join(dir, name), "utf8"));
    const git = (...args) =>
      execFileSync("git", args, { cwd: repo, encoding: "utf8" }).trim();
    const e = read("evidence.json");
    const report = read("report.json");
    const v = report.vulnerabilities[0];
    assert.equal(v.result.review.status, "not_reviewed");
    assert.equal(v.result.verdict, "potentially_exploitable");
    assert.equal(e.target.revision, git("rev-parse", "HEAD"));
    assert.equal(v.findings[0].place.artifact, e.target.digest);
    assert.equal(v.findings[0].place.revision, e.target.revision);
    assert.match(
      readFileSync(join(dir, "report.html"), "utf8"),
      /CVE-2019-10744/,
    );
    const citations = v.findings[0].decidingEvidence;
    assert.ok(
      citations.some(
        (c) => c.path === "app.cjs" && c.commit === e.target.revision,
      ),
    );
    const receipt = Object.values(v.analyses[0].evidence.receipts).find(
      (r) => r.server === "splunk-fixture",
    );
    assert.equal(receipt.tool, tool);
    assert.deepEqual(receipt.result, e);
    assert.ok(citations.some((c) => c.receiptId === receipt.receiptId));
    assert.match(output, /Expedite/);
    assert.equal(git("status", "--porcelain"), "");
    const hunt = () =>
      execFileSync(
        process.execPath,
        [
          fileURLToPath(new URL("./hunt.mjs", import.meta.url)),
          e.cve,
          "--repo",
          repo,
          "--inventory",
          join(dir, "inventory.json"),
          "--export",
          join(dir, "export.json"),
        ],
        {
          encoding: "utf8",
          stdio: "pipe",
          env: { ...process.env, TMPDIR: root, TEMP: root, TMP: root },
        },
      );
    if (tool === "replay_export") assert.match(hunt(), /Activity: reached/);
    git("apply", "../proposal.diff");
    if (tool === "replay_export") assert.throws(hunt, /clean checkout/);
    assert.equal(read("orders-api/package.json").dependencies.lodash, "4.18.1");
    assert.match(
      readFileSync(join(repo, "settings.test.cjs"), "utf8"),
      /Object.prototype/,
    );
  });
}
