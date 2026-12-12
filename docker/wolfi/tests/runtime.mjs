// Read from stdin in a fresh isolated container by smoke.sh.
import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { accessSync, constants, mkdtempSync, readFileSync,
  realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { once } from "node:events";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { getCACertificates } from "node:tls";
import { promisify } from "node:util";

const run = (cmd, args, opts = {}) => execFileSync(cmd, args, {
  encoding: "utf8", stdio: ["pipe", "pipe", "pipe"], timeout: 180_000,
  maxBuffer: 16 * 1024 * 1024, ...opts
}).trim();
const read = (file) => JSON.parse(readFileSync(file, "utf8"));
const entrypoint = "/usr/local/bin/codex-security-entrypoint";
const cli = (...args) => JSON.parse(run(entrypoint, [...args, "--json"]));

assert.equal(process.getuid(), 10001);
assert.equal(process.getgid(), 10001);
assert.equal(process.cwd(), "/state");
assert.equal(process.env.HOME, "/state");
assert.equal(process.env.CODEX_HOME, "/state");
assert.equal(process.env.CODEX_SECURITY_STATE_DIR, "/output/.codex-security-state");
assert.equal(process.env.GIT_TERMINAL_PROMPT, "0");
assert.equal(process.env.SSL_CERT_FILE, "/etc/ssl/certs/ca-certificates.crt");
accessSync("/input", constants.R_OK | constants.X_OK);
for (const p of ["/state", "/output"]) accessSync(p, constants.W_OK | constants.X_OK);
for (const path of ["/usr/bin/flock", "/usr/bin/stat"]) accessSync(path, constants.X_OK);
assert.ok(getCACertificates("system").length);
const db = new DatabaseSync(":memory:");
assert.equal(db.prepare("SELECT 1 AS value").get().value, 1);
db.close();
console.log("PASS non-root account, state directories, Node SQLite and CA trust");

const info = cli("info");
const launcher = realpathSync(run("/bin/sh", ["-c", "command -v codex-security"]));
const pkg = dirname(dirname(launcher));
const manifest = read(join(pkg, "package.json"));
assert.equal(manifest.name, "@openai/codex-security");
assert.equal(info.cliVersion, manifest.version);
assert.equal(info.codexVersion, manifest.dependencies["@openai/codex"]);
const { resolveCodexCommand } = await import(pathToFileURL(join(pkg, "dist/index.js")));
const { command: codex } = resolveCodexCommand({});
assert.equal(run(codex, ["--version"]), `codex-cli ${info.codexVersion}`);
const plugin = join(pkg, "_bundled_plugin");
const mcp = read(join(plugin, ".mcp.json")).mcpServers["codex-security"];
const initialized = JSON.parse(run(join(plugin, mcp.command), mcp.args, { cwd: plugin,
  input: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {
    protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "offline-image-test", version: "1" }
  } }) + "\n" }));
assert.equal(initialized.result.serverInfo.name, "codex-security");
console.log(`PASS native Codex ${info.codexVersion} and MCP startup on linux/${process.arch}; Node ${process.version}`);

// Let the entrypoint configure the real Git process, then request credentials without a network call.
const bin = mkdtempSync("/tmp/git-test-");
symlinkSync("/usr/bin/git", join(bin, "codex-security"));
const env = {...process.env, PATH: bin + ":" + process.env.PATH, CODEX_SECURITY_GIT_HOST: "enterprise.example", GH_TOKEN: "fixture-only"};
const url = run(entrypoint, ["ls-remote", "--get-url", "git@enterprise.example:org/repo"], {env});
assert.equal(url, "https://enterprise.example/org/repo");
const credentials = run(entrypoint, ["credential", "fill"], {env, input: "url=" + url + "\n\n"});
assert.match(credentials, /^username=x-access-token$/m);
assert.match(credentials, /^password=fixture-only$/m);
assert.equal(run("/usr/local/bin/codex-security-git-credential", ["get"], {env, input: "protocol=https\nhost=github.com\n\n"}), "");
console.log("PASS Git credential helper is limited to its configured host");

process.umask(0o077);
const repo = mkdtempSync("/input/codex-smoke-");
const scanDir = join(mkdtempSync("/output/codex-smoke-"), "scan");
const source = join(repo, "hello.mjs");
const original = 'console.log("offline fixture")\n';
writeFileSync(source, original);
const git = (...args) => run("git", ["-C", repo, ...args]);
git("init", "-q"); git("add", "hello.mjs");
git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture");
// A working stat applet alone does not guarantee the evidence needed to
// bind repository history. Check the exact probes on this scan's filesystem.
const gitDir = join(repo, ".git");
const stat = (...args) => run("/usr/bin/stat", [...args, "--", gitDir], {env:{LC_ALL:"C", TZ:"UTC0"}});
assert.match(stat("--format=%f %i %W %w"), /^[a-f0-9]+ \d+ [1-9]\d* [^.]+\.\d{9} \+0000$/);
assert.match(stat("--file-system", "--format=%i"), /^[a-f0-9]{1,16}$/);
// /input is a writable, disposable tmpfs in this test. Use the exact same
// child in both cases to distinguish Codex confinement from a Docker mount.
const probe = ["--input-type=module", "-e", `
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, writeSync } from "node:fs";
assert.equal(readFileSync("hello.mjs", "utf8"), process.argv[1]);
try {
  writeFileSync("hello.mjs", "changed");
  writeSync(1, "writable");
} catch (error) {
  writeSync(1, error.code);
}`, original];
assert.equal(run(process.execPath, probe, {cwd: repo}), "writable");
assert.equal(readFileSync(source, "utf8"), "changed");
writeFileSync(source, original);
const why = run(codex, ["sandbox", "--permission-profile", ":read-only", "--", process.execPath, ...probe], {cwd: repo});
assert.equal(readFileSync(source, "utf8"), original);
assert.match(why, /^(EROFS|EACCES|EPERM)$/);
assert.equal(git("status", "--porcelain"), "");
console.log(`PASS read-only sandbox: the child read hello.mjs and its write failed with ${why}; the same child wrote it outside, and the checkout is clean`);

// This turn goes through the installed native model client and its shell tool.
// The only server is this loopback Responses fixture.
const nonce = randomUUID();
const draft = `node --input-type=module - <<'JS'
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
assert.equal(readFileSync(join(process.env.CODEX_SECURITY_REPOSITORY, "hello.mjs"), "utf8"), ${JSON.stringify(original)});
const docs = {"scan-manifest.json":{"scan":{"target":{"kind":process.env.CODEX_SECURITY_TARGET_KIND},
        "scope":{"summary":"Synthetic offline smoke test: ${nonce}"}}}, "findings.json":{"findings":[]},
        "coverage.json":{"inventoryStrategy":"repository","surfaces":[],"explicitExclusions":[],"deferred":[]}};
for (const [name, data] of Object.entries(docs)) {
  writeFileSync(join(process.env.CODEX_SECURITY_SCAN_DIR, name), JSON.stringify(data), {flag:"wx"});
}
console.log("fixture-draft-written");
JS`;
let requests = 0;
let fixtureError;
const server = createServer(async (req, res) => {
  try {
    assert.equal(req.method, "POST");
    assert.equal(req.url, "/openai/v1/responses");
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const request = JSON.parse(Buffer.concat(chunks));
    requests++;
    let item;
    if (requests === 1) {
      item = {type: "function_call", call_id: "draft", name: "exec_command",
        arguments: JSON.stringify({cmd: draft})};
    } else {
      assert.equal(requests, 2);
      assert(request.input.some(i => i.type === "function_call_output" && i.call_id === "draft" &&
        JSON.stringify(i.output).includes("fixture-draft-written")));
      item = {type: "message", role: "assistant", id: "reply", content: [{type: "output_text", text: nonce}]};
    }
    const response = {id: `r${requests}`, usage: {input_tokens: 1, output_tokens: 1, total_tokens: 2}};
    const events = [{type:"response.created",response}, {type:"response.output_item.done",item},
      {type:"response.completed",response}];
    res.writeHead(200, {"Content-Type": "text/event-stream"});
    res.end(events.map(e => `data: ${JSON.stringify(e)}\n\n`).join(""));
  } catch (error) {
    fixtureError = error;
    res.writeHead(400).end("invalid fixture request");
  }
});
server.listen(0, "127.0.0.1");
await once(server, "listening");
try {
  const base = `http://127.0.0.1:${server.address().port}/openai/v1`;
  await promisify(execFile)(entrypoint,
    ["scan", repo, "--mode", "standard", "--headless", "--output-dir", scanDir, "--provider", "amazon-bedrock", "--model", "openai.gpt-5.6-luna",
     "--codex", `model_providers.amazon-bedrock.base_url="${base}"`, "--codex", 'model_providers.amazon-bedrock.aws.region="us-west-2"'],
    {env:{...process.env, AWS_ACCESS_KEY_ID:"offline-test", AWS_SECRET_ACCESS_KEY:"offline-test-only",
      AWS_REGION:"us-west-2", AWS_EC2_METADATA_DISABLED:"true", NO_PROXY:"127.0.0.1,localhost"},timeout:75_000});
  assert.ifError(fixtureError);
  assert.equal(requests, 2);
  const scan = read(join(scanDir, "scan-manifest.json")).scan;
  assert(scan.status === "completed" && scan.scope.summary.includes(nonce));
  assert(scan.artifacts.some(a => a.path === "findings.json"));
  for (const artifact of scan.artifacts) {
    const sha256 = createHash("sha256").update(readFileSync(join(scanDir, artifact.path))).digest("hex");
    assert.equal(sha256, artifact.sha256, artifact.path);
  }
  assert.deepEqual(read(join(scanDir, "findings.json")).findings, []);
  assert.equal(read(join(scanDir, "exports/results.sarif")).version, "2.1.0");
  assert.ok(scan.id);
  assert.deepEqual(cli("scans", "list", repo).scans.map(s => s.scanId), [scan.id]);
  assert.equal(git("status", "--porcelain"), "");
  console.log("PASS loopback scan: native shell tool, sealed artifact hashes, SARIF, SQLite history, unchanged source");
} finally {
  server.closeAllConnections();
  server.close();
}
