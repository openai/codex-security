import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import {
  createCheckout,
  fixtureInputs,
} from "../../plugins/codex-security/skills/check-for-activity/scripts/sample.mjs";
import { runSearch } from "../../plugins/codex-security/skills/check-for-activity/scripts/search.mjs";
import { correlate } from "./evidence.mjs";

const [mode, dir] = process.argv.slice(2);
if (!dir || !["init", "test"].includes(mode))
  throw new Error("Use init or test and a private lab directory.");
const base = realpathSync(dir);
const inputs = join(base, "inputs");
const etc = join(base, "splunk/etc");
const profile = {
  origin: "https://127.0.0.1:18089",
  index: "activity",
  sourcetype: "activity:events",
};
const write = (path, data) =>
  writeFileSync(path, data, { flag: "wx", mode: 0o600 });
const read = (path) => readFileSync(join(inputs, path), "utf8");
const password = () => "Aa1!" + randomBytes(24).toString("hex");
const roles = {
  lab_full: { filter: "", rows: 5, missing: [] },
  lab_edge: { filter: "source=waf", rows: 3, missing: ["handler"] },
  lab_handler: { filter: "source=handler", rows: 2, missing: ["waf"] },
};
if (
  spawnSync("git", ["rev-parse", "--git-dir"], { cwd: base }).status !== 128 ||
  statSync(base).mode & 0o077
)
  throw new Error("Use a private directory outside Git worktrees.");

function init() {
  if (
    process.platform !== "linux" ||
    process.getuid() === 0 ||
    !/^[A-Za-z0-9_.\/-]+$/.test(base) ||
    existsSync(join(etc, "passwd")) ||
    existsSync(join(etc, "splunk-launch.conf")) ||
    !readFileSync(join(etc, "splunk.version"), "utf8").includes(
      "VERSION=9.4.2\n",
    )
  )
    throw new Error(
      "Use a fresh Enterprise 9.4.2 extraction in a private Linux directory as an unprivileged user.",
    );
  mkdirSync(inputs, { mode: 0o700 });
  const { inventory, response } = fixtureInputs({
    scenario: "reached",
    revision: createCheckout(join(inputs, "repo")),
  });
  write(join(inputs, "inventory.json"), JSON.stringify(inventory, null, 2));
  write(join(inputs, "profile.json"), JSON.stringify(profile, null, 2));

  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-nodes",
      "-newkey",
      "rsa:2048",
      "-days",
      "2",
      "-subj",
      "/CN=localhost",
      "-addext",
      "subjectAltName=IP:127.0.0.1,DNS:localhost",
      "-keyout",
      "key.pem",
      "-out",
      "cert.pem",
    ],
    { cwd: inputs, stdio: "ignore" },
  );
  write(join(inputs, "server.pem"), read("cert.pem") + read("key.pem"));
  const admin = password();
  write(join(inputs, "admin.secret"), admin);
  const conf = (name, data) =>
    write(join(etc, "system/local", name + ".conf"), data + "\n");
  conf("user-seed", `[user_info]\nUSERNAME = admin\nPASSWORD = ${admin}`);
  write(
    join(etc, "splunk-launch.conf"),
    "\nSPLUNK_BINDIP=127.0.0.1\nSPLUNK_SERVER_NAME=Splunkd\nPYTHONHTTPSVERIFY=1\n",
  );
  conf("web", "[settings]\nstartwebserver = 0\nmgmtHostPort = 127.0.0.1:18089");
  conf(
    "server",
    `[sslConfig]\nenableSplunkdSSL = true\nserverCert = ${inputs}/server.pem\nsslRootCAPath = ${inputs}/cert.pem\nsslVerifyServerCert = true\n[kvstore]\nport = 18191`,
  );
  const telemetry =
    "[general]\nsendAnonymizedUsage = false\nsendAnonymizedWebAnalytics = false\nsendLicenseUsage = false\nsendSupportUsage = false";
  conf("telemetry", telemetry);
  const app = join(etc, "apps/splunk_instrumentation/local");
  mkdirSync(app, { recursive: true });
  write(join(app, "telemetry.conf"), telemetry + "\n");
  conf(
    "authorize",
    "[tokens_auth]\ndisabled = false\n" +
      Object.entries(roles)
        .map(
          ([name, { filter }]) => `[role_${name}]
search = enabled
srchIndexesAllowed = activity
srchIndexesDefault = activity
${filter ? "srchFilter = " + filter : ""}
`,
        )
        .join("\n"),
  );
  conf(
    "indexes",
    `[activity]
homePath = $SPLUNK_DB/activity/db
coldPath = $SPLUNK_DB/activity/colddb
thawedPath = $SPLUNK_DB/activity/thaweddb`,
  );
  conf(
    "props",
    `[activity:events]
SHOULD_LINEMERGE = false
TIME_PREFIX = ^\\{"event_time":"
TIME_FORMAT = %Y-%m-%dT%H:%M:%SZ
TZ = UTC
KV_MODE = json`,
  );
  conf(
    "inputs",
    ["waf", "handler"]
      .map((channel) => {
        const file = join(inputs, channel + ".jsonl");
        const lines = response.results
          .filter((r) => r.source === channel)
          .map(({ _time, source, ...rest }) =>
            JSON.stringify({
              event_time: _time,
              signal_source: source,
              ...rest,
            }),
          );
        write(file, lines.join("\n") + "\n");
        return `[monitor://${file}]
index = activity
sourcetype = activity:events
source = ${channel}
disabled = false`;
      })
      .join("\n"),
  );
  console.log(`Prepared ${base}. Start Splunk manually if authorized.`);
}

async function tokenFor(role) {
  const file = join(inputs, role + ".token");
  if (existsSync(file)) return read(role + ".token");
  async function post(path, fields) {
    const response = await fetch(
      profile.origin + "/services/" + path + "?output_mode=json",
      {
        method: "POST",
        redirect: "error",
        signal: AbortSignal.timeout(20000),
        headers: {
          Authorization:
            "Basic " +
            Buffer.from("admin:" + read("admin.secret")).toString("base64"),
        },
        body: new URLSearchParams(fields),
      },
    );
    if (!response.ok)
      throw new Error(`${path} returned HTTP ${response.status}`);
    return response.json();
  }
  if (!readFileSync(join(etc, "passwd"), "utf8").includes(":" + role + ":"))
    await post("authentication/users", {
      name: role,
      roles: role,
      password: password(),
    });
  const result = await post("authorization/tokens", {
    name: role,
    audience: "activity-lab",
    expires_on: "+1h",
  });
  const token = result.entry[0].content.token;
  write(file, token);
  return token;
}

async function test() {
  if (
    process.env.NODE_EXTRA_CA_CERTS !== join(inputs, "cert.pem") ||
    process.env.NODE_TLS_REJECT_UNAUTHORIZED === "0"
  )
    throw new Error(
      "Set NODE_EXTRA_CA_CERTS to inputs/cert.pem and enable TLS verification.",
    );
  const inventory = JSON.parse(read("inventory.json"));
  for (const [role, { rows, missing }] of Object.entries(roles)) {
    const token = await tokenFor(role);
    let response = await runSearch(profile, inventory.scope, token);
    // A fresh index can be searchable before all five records are visible.
    for (
      let i = 0;
      role === "lab_full" &&
      response.complete &&
      response.results.length < rows &&
      i < 6;
      i++
    ) {
      console.error(
        `Only ${response.results.length} of ${rows} records visible. Waiting for indexing.`,
      );
      await sleep(10000);
      response = await runSearch(profile, inventory.scope, token);
    }
    writeFileSync(
      join(inputs, role + ".json"),
      JSON.stringify({ ...response, synthetic: true }, null, 2),
      { mode: 0o600 },
    );
    const evidence = correlate(inventory, response);
    console.log(
      JSON.stringify({
        role,
        job: response.job,
        rows: response.results.length,
        coverage: evidence.search.coverage,
        missing: evidence.search.missing,
        activity: evidence.activity,
        counts: evidence.counts,
        warnings: response.warnings,
      }),
    );
    assert.equal(response.complete, true);
    assert.deepEqual(response.warnings, []);
    assert.equal(response.results.length, rows);
    assert.deepEqual(evidence.search.missing, missing);
    assert.equal(
      evidence.search.coverage,
      role === "lab_full" ? "complete" : "partial",
    );
    assert.equal(
      evidence.activity,
      role === "lab_full" ? "reached" : "unknown",
    );
    assert.equal(evidence.outcome, "unknown");
  }
}

if (mode === "init") init();
else await test();
