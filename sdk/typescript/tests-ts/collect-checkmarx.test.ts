import { once } from "node:events";
import { afterAll, afterEach, beforeAll, expect, test } from "bun:test";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { constants } from "node:os";
import { basename, dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { zipSync, strToU8 } from "fflate";
import { readCheckmarxFindings } from "../src/checkmarx-findings.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";

const windows = process.platform === "win32";
const node = Bun.which("node")!;
const helper = join(PLUGIN_ROOT, "mcp", "helpers.mjs");
const entry = windows
  ? [node, helper, "collect-checkmarx"]
  : [
      join(PLUGIN_ROOT, "scripts", "launch_codex_security_mcp"),
      "--helper",
      "collect-checkmarx",
    ];
// Run the same packaged collector without loading the full helper dispatcher for
// report and path matrices. Keep the real launcher for credentials, argv and signals.
const collector = [
  node,
  "--input-type=module",
  "-e",
  `const mod = await import(process.argv[1]);
process.exitCode = await (mod.default ?? mod).collectCheckmarxCommand(process.argv.slice(2));`,
  pathToFileURL(join(PLUGIN_ROOT, "mcp", "collect-checkmarx.mjs")).href,
];
const uuid = "abcdef12-0000-4000-8000-123456789abc";
const json = JSON.stringify({ scanID: uuid, totalCount: 0, results: null });
const xml =
  '<CxXMLResults ScanId="1234" ProjectId="2" ProjectName="Projet 東京" TeamFullPathOnReportDate="CXSERVER\\Masse Team"/>';
const className = "com.checkmarx.flow.CxFlowApplication";
const roots = createTemporaryDirectoriesSync(true),
  binaries = createTemporaryDirectoriesSync(true);
afterEach(roots.cleanup);
afterAll(binaries.cleanup);
let binary: string;

// A native process exercises launcher admission, exact argv, credentials,
// cancellation and private files through the packaged helper.
beforeAll(() => {
  const bin = binaries.create("vendor ");
  const script = join(bin, "vendor.js");
  binary = join(bin, windows ? "vendor.exe" : "vendor");
  writeFileSync(
    script,
    `
import {readFileSync,symlinkSync,writeFileSync} from 'node:fs';
import {spawn} from 'node:child_process';
const config=JSON.parse(readFileSync('../../../plan.json','utf8'));
const profile=process.env.CX_CONFIG_FILE_PATH;
const args=process.argv.slice(2);
const path=args[0]==='results'?'cx_result.json':'checkmarx-results.xml';
writeFileSync('../../../invocation.json',JSON.stringify({
  args, env:process.env, cwd:process.cwd(), argv0:process.argv0,
  login:profile?.endsWith('env-auth.yaml')?readFileSync(profile,'utf8'):undefined
}));
console.log('vendor message');
writeFileSync("log.txt",config.link ? config.data : "temporary");
if (config.link) symlinkSync("log.txt",path);
else if(config.data!==null) writeFileSync(path,config.data,config.encoding);
if(config.ignored)process.kill(process.ppid,config.ignored);
if(config.cancel){
  // Keep a descendant with the stderr pipe open until killed by the collector.
  spawn('/bin/sleep',['15'],{stdio:'inherit'}).unref();
  process.kill(process.ppid,config.cancel);
  if(!config.exit) setInterval(()=>{},1000);
}
process.exitCode=config.code??0;
`,
  );
  execFileSync(
    process.execPath,
    ["build", "--compile", script, "--outfile", binary],
    { cwd: bin },
  );
});

function makeJar(path: string, version = "1.6.37", start = className) {
  writeFileSync(
    path,
    zipSync({
      "META-INF/MANIFEST.MF": strToU8(
        "Manifest-Version: 1.0\r\nStart-Class: " + start + "\r\n\r\n",
      ),
      "META-INF/build-info.properties": strToU8(
        "build.group=com.checkmarx\nbuild.version=" + version + "\n",
      ),
    }),
  );
}

function fixture(command = entry) {
  const root = roots.create("collector ");
  const temp = join(root, "exports 東京"),
    source = join(root, "source");
  mkdirSync(temp);
  mkdirSync(source);
  const config = join(root, "profile,west,qa.yml"),
    jar = join(root, "Cx Flow.jar");
  writeFileSync(config, "{}");
  makeJar(jar);
  const one = ["one", uuid.toUpperCase(), "--cx", binary];
  const sast = [
    "cxsast",
    "1234",
    "--team",
    "/CxServer/Masse Team/",
    "--project",
    "Projet 東京",
    "--jar",
    jar,
    "--config",
    config,
    "--java",
    binary,
  ];
  const env: NodeJS.ProcessEnv = {
    CODEX_MCP_NODE_PATH: node,
    SystemRoot: process.env["SystemRoot"],
    HOME: root,
    USERPROFILE: root,
    TMPDIR: temp,
    CX_CONFIG_FILE_PATH: config,
    PATH: source,
  };
  const opts = { cwd: source, env, encoding: "utf8", timeout: 12_000 } as const;
  const invoke = join(root, "invocation.json");
  function plan(values: object) {
    writeFileSync(join(root, "plan.json"), JSON.stringify(values));
  }
  plan({ data: json });
  function run(args: string[], prefix: string[] = []) {
    const [exe, ...params] = [...prefix, ...command, ...args];
    const result = spawnSync(exe!, params, opts);
    if (result.error) throw result.error;
    return result;
  }
  function fail(args: string[], message: string, status = 1) {
    const { status: actual, stdout, stderr } = run(args);
    expect(actual, stderr).toBe(status);
    expect(stdout).toBe("");
    expect(stderr).toContain(message);
    expect(readdirSync(temp)).toEqual([]);
  }
  function reject(args: string[], message: string, status = 1) {
    fail(args, message, status);
    expect(existsSync(invoke)).toBe(false);
  }
  function ok(args: string[], data = json, encoding: BufferEncoding = "utf8") {
    plan({ data, encoding });
    const result = run(args);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stderr).toContain("vendor message");
    const path = result.stdout.slice(0, -1);
    expect(result.stdout.endsWith("\n")).toBe(true);
    expect(readFileSync(path, encoding)).toBe(data);
    expect(dirname(dirname(path))).toBe(temp);
    expect(readdirSync(dirname(path))).toEqual([basename(path)]);
    if (!windows) {
      expect(statSync(path).mode & 0o777).toBe(0o600);
      expect(statSync(dirname(path)).mode & 0o777).toBe(0o700);
    }
    const call = JSON.parse(readFileSync(invoke, "utf8"));
    expect(dirname(call.cwd)).toBe(dirname(path));
    for (const key of ["TMPDIR", "TEMP", "TMP"])
      expect(call.env[key]).toBe(call.cwd);
    return { path, ...call };
  }
  return {
    root,
    temp,
    source,
    config,
    jar,
    env,
    one,
    sast,
    plan,
    run,
    fail,
    reject,
    ok,
    opts,
  };
}

const read = (path: string) =>
  readCheckmarxFindings(path, "https://github.com/example/project", "local");

test("the packaged collector accepts an explicit source root", async () => {
  const { one, ok, source } = fixture([node, helper, "collect-checkmarx"]);
  const { path } = ok(["--source-root", source, ...one]);
  expect((await read(path)).report?.["scanId"]).toBe(uuid);
});

test("collects each selected One export in a fresh directory with a pinned launcher name", () => {
  const { one, root, env, config, ok } = fixture();
  if (!windows) {
    one[3] = join(root, "selected cx");
    symlinkSync(binary, one[3]);
  }
  env["LD_LIBRARY_PATH"] = root;
  const a = ok(one, "\ufeff" + json),
    b = ok(one);
  expect(a.path).not.toBe(b.path);
  expect(a.args).toEqual([
    "results",
    "show",
    "--config-file-path",
    config,
    "--scan-id",
    one[1],
    "--report-format",
    "json",
    "--output-path",
    a.cwd,
    "--output-name",
    "cx_result",
  ]);
  if (!windows) expect(a.argv0).toBe(one[3]);
  expect(a.env["LD_LIBRARY_PATH"]).toBeUndefined();
  expect(a.env["PATH"]).not.toBe(env["PATH"]);
});

test("keeps each One credential with its selected profile", () => {
  const { env, one, ok, config, root } = fixture();
  const oauth = {
    CX_CLIENT_ID: "test",
    CX_CLIENT_SECRET: "fixture",
    CX_BASE_URI: "https://service.invalid",
    CX_TENANT: "tenant",
    CX_BASE_AUTH_URI: "https://login.invalid",
  };
  const key = { CX_APIKEY: "test-key" };
  Object.assign(env, oauth, key, {
    HTTP_PROXY: "unused",
    CX_HTTP_PROXY: "unused",
    CX_KEYRING_MODE: "required",
  });
  function selected(path: string | undefined, credentials: object) {
    const result = ok(one);
    expect(result.env.HTTP_PROXY).toBeUndefined();
    const settings = Object.fromEntries(
      Object.entries(result.env).filter(([name]) => name.startsWith("CX_")),
    );
    expect(settings).toEqual({
      CX_CONFIG_FILE_PATH: path ?? join(result.cwd, "env-auth.yaml"),
      CX_KEYRING_MODE: path ? "required" : "disabled",
      ...credentials,
    });
    if (!path) expect(result.login).toBe("{}\n");
  }
  selected(config, {});
  delete env["CX_CONFIG_FILE_PATH"];
  selected(undefined, key);
  delete env["CX_APIKEY"];
  selected(undefined, oauth);
  delete env["CX_CLIENT_ID"];
  selected(join(root, ".checkmarx", "checkmarxcli.yaml"), {});
});

test.each([false, true])(
  "CxFlow uses the selected scan and profile (env credentials %p)",
  (use) => {
    const { sast, env, jar, config, ok } = fixture();
    const credentials = {
      CHECKMARX_USERNAME: "test",
      CHECKMARX_PASSWORD: "fixture",
      CHECKMARX_CLIENT_SECRET: "test-secret",
    };
    Object.assign(env, credentials, {
      JAVA_TOOL_OPTIONS: "unexpected",
      SPRING_MAIN_SOURCES: "unexpected",
      CHECKMARX_BASE_URL: "unexpected",
    });
    if (use) sast.push("--use-env-credentials");
    const result = ok(sast, xml, use ? "utf16le" : "utf8");
    const { cwd } = result;
    expect(result.args).toEqual([
      "-Djava.io.tmpdir=" + cwd,
      "-DLOG_PATH=" + cwd,
      "-Dfile.encoding=UTF-8",
      "-jar",
      jar,
      "--spring.config.location=" +
        pathToFileURL(config).href.replaceAll(",", "%2C"),
      "--logging.config=classpath:logback-spring.xml",
      "--logging.file.path=" + cwd,
      "--logging.file.name=" + join(cwd, "cx-flow.log"),
      "--logging.logback.rollingpolicy.file-name-pattern=" +
        join(cwd, "cx-flow.%d{yyyy-MM-dd}.%i.gz"),
      "--project",
      "--scanId=1234",
      "--cx-team=/CxServer/Masse Team",
      "--cx-project=Projet 東京",
      "--app=Projet 東京",
      "--bug-tracker=CxXml",
      "--cx-flow.bug-tracker-impl=CxXml",
      "--cx-flow.enabled-vulnerability-scanners=sast",
      "--cx-flow.preserve-project-name=true",
      "--cx-flow.mail.notification=false",
      "--cx-flow.filter-script=",
      "--disable-break-build",
      "--checkmarx.cx-branch=false",
      "--checkmarx.preserve-xml=true",
      "--cx-xml.data-folder=" + cwd,
      "--cx-xml.file-name-format=checkmarx-results.xml",
    ]);
    for (const [key, value] of Object.entries(credentials))
      expect(result.env[key]).toBe(use ? value : undefined);
    for (const key of [
      "JAVA_TOOL_OPTIONS",
      "SPRING_MAIN_SOURCES",
      "CHECKMARX_BASE_URL",
      "CX_CONFIG_FILE_PATH",
    ])
      expect(result.env[key]).toBeUndefined();
    if (!windows)
      expect(result.env.LC_CTYPE).toBe(
        process.platform === "darwin" ? "UTF-8" : "C.UTF-8",
      );
  },
);

test.each([
  { data: json.replace("abcdef12", "abcdef13") },
  { data: '{"scanID":"wrong"}' },
  { data: '{"partial":' },
  { data: null },
  { data: json, code: 8 },
  { link: true, data: json },
])("removes an invalid One export %j", (output) => {
  const { one, plan, fail } = fixture(collector);
  plan(output);
  fail(one, "vendor message");
});

test.each([
  ["1234", "5678"],
  ["Projet", "Other"],
  ["Masse", "Other"],
  ["Masse", "Maße"],
  ["TeamFullPathOnReportDate", "unrelated"],
  ["/>", ""],
  ["ProjectId", "missing"],
])("removes invalid CxSAST XML after replacing %s with %s", (from, to) => {
  const { sast, plan, fail } = fixture(collector);
  plan({ data: xml.replace(from, to) });
  fail(sast, "vendor message");
});

test("requires an explicitly selected product and scope before invocation", () => {
  const { one, sast, reject } = fixture();
  for (const bad of [uuid + "\n", uuid.replaceAll("-", ""), "?limit=1"])
    reject(["one", bad, ...one.slice(2)], "scan UUID", 2);
  for (const [key, value] of [
    ["--team", ""],
    ["--team", " / \\ \t/"],
    ["--project", "\t "],
  ] as const) {
    const args = [...sast];
    args[args.indexOf(key) + 1] = value;
    reject(args, "team path and project", 2);
  }
  reject(["cxsast", "0", ...sast.slice(2)], "positive", 2);
});

test("preserves exact CxSAST IDs while normalizing their decimal spelling", () => {
  const { sast, reject, ok } = fixture();
  sast[1] = "1__2";
  reject(sast, "positive", 2);
  sast[1] = " +009_007199254740993 ";
  const id = "9007199254740993";
  expect(ok(sast, xml.replace("1234", id)).args).toContain("--scanId=" + id);
});

test("requires CxFlow release metadata for selected-scan support", () => {
  const { sast, jar, reject } = fixture(collector);
  for (const [version, start] of [
    ["1.6.36", className],
    ["unknown", className],
    ["1.7.14", "other.Application"],
  ]) {
    makeJar(jar, version, start);
    reject(sast, "scoped CxSAST XML export");
  }
  writeFileSync(jar, "not an archive");
  reject(sast, "release metadata");
});

const outside = "outside the source checkout";
function link(dir: string, target: string) {
  symlinkSync(target, dir, windows ? "junction" : "dir");
}

test("protects vendor inputs inside enclosing checkouts, nested repositories and aliases", () => {
  const { root, source, one, sast, reject } = fixture(collector);
  const nested = join(source, "nested");
  mkdirSync(nested);
  mkdirSync(join(source, ".git"));
  writeFileSync(join(source, ".git", "HEAD"), "");
  writeFileSync(join(nested, ".git"), "gitdir: elsewhere");
  const alias = join(root, "SOURCE");
  if (!existsSync(alias)) link(alias, source);
  for (const dir of [source, alias]) {
    for (const name of ["--cx", "--java", "--jar", "--config"]) {
      const args = ["--source-root", nested, ...(name === "--cx" ? one : sast)];
      args[args.indexOf(name) + 1] = join(dir, "vendor");
      reject(args, outside);
    }
  }
});

test("profile, temp and tool paths cannot lead through the checkout even if the final files are installed", () => {
  const { source, env, one, reject, root, config } = fixture();
  const args = ["--source-root", source, ...one];
  const inside = join(source, "active");
  const route = join(root, "chosen");
  link(inside, root);
  link(route, inside);
  reject(["--source-root", "\\project", ...one], "absolute source");
  reject([...one.slice(0, 3), "\\vendor.exe"], "absolute path");
  env["CX_CONFIG_FILE_PATH"] = "\\project\\profile";
  reject(args, outside);
  for (const dir of [route, source]) {
    env["CX_CONFIG_FILE_PATH"] = join(dir, basename(config));
    reject(args, outside);
  }
  env["CX_CONFIG_FILE_PATH"] = config;
  for (const dir of [route, source]) {
    env["TMPDIR"] = dir;
    reject(args, outside);
  }
  expect(readdirSync(source)).toEqual(["active"]);
});

test("implicit source protects a checkout marked by linked metadata", () => {
  const { one, env, source, root, ok, run } = fixture();
  env["CX_CONFIG_FILE_PATH"] = join(source, "profile");
  ok(one);
  link(join(source, ".git"), root);
  const result = run(one);
  expect(result.status).toBe(1);
  expect(result.stderr).toContain(outside);
});

test("refuses script launchers before a checkout startup hook can run", () => {
  const { root, source, env, one, reject } = fixture();
  const marker = join(root, "ran");
  const hook = join(source, "hook");
  env["BASH_ENV"] = hook;
  writeFileSync(hook, 'touch "' + marker + '"');
  const script = "#!/usr/bin/env bash\nexit 19";
  const damaged = '\x7fELF\nprintf executed > "' + marker + '"\n';
  const files = windows
    ? { "tool.cmd": script, "tool.BAT": script, "tool.exe": script }
    : { tool: script, damaged };
  for (const [name, image] of Object.entries(files)) {
    one[3] = join(root, name);
    writeFileSync(one[3], image, { mode: 0o755 });
    reject(one, "native");
  }
  expect(existsSync(marker)).toBe(false);
});

test.skipIf(windows).each(["SIGTERM", "SIGHUP", "SIGINT"] as const)(
  "reaps the vendor process group after %s",
  (signal) => {
    const { one, plan, fail } = fixture();
    plan({ cancel: signal, exit: signal === "SIGINT", data: json });
    fail(one, "vendor message", 128 + constants.signals[signal]);
  },
);

test.skipIf(windows)(
  "removes the capture when the stdout reader closes",
  async () => {
    const { one, opts, temp } = fixture();
    const child = spawn(node, [helper, "collect-checkmarx", ...one], opts);
    child.stdout.destroy();
    const [code] = await once(child, "close");
    expect(code).toBe(1);
    expect(readdirSync(temp)).toEqual([]);
  },
);

test.skipIf(!windows)(
  "Windows creates private captures under a broadly readable parent",
  () => {
    const { temp, root, one, ok } = fixture();
    const icacls = join(process.env["SystemRoot"]!, "System32", "icacls.exe");
    execFileSync(icacls, [temp, "/grant", "*S-1-1-0:(OI)(CI)R"]);
    const control = join(temp, "public");
    writeFileSync(control, "control");
    function dacl(path: string) {
      const file = join(root, "acl.txt");
      execFileSync(icacls, [path, "/save", file, "/q"]);
      return readFileSync(file, "utf16le").trim().split("\n").at(-1)!;
    }
    expect(dacl(control)).toContain(";;;WD)");
    const { path } = ok(one);
    expect(dacl(dirname(path))).toStartWith("D:P");
    expect(dacl(path)).not.toContain(";;;WD)");
  },
);

test.each([
  ["UTF8", "Projet 東京", "Projet 東京", "utf8"],
  ["ASCII", "Projet", "Projet", "ascii"],
  ["ISO-8859-1", "café", "café", "latin1"],
  ["ISO-8859-2", "Pr\xb1d", "Prąd", "latin1"],
  ["windows-1250", "Pr\xb9d", "Prąd", "latin1"],
  ["windows-1252", "Prix \x80", "Prix €", "latin1"],
] as const)(
  "imports the same project from a collected %s report",
  async (label, rawName, projectName, encoding) => {
    const { sast, ok } = fixture(collector);
    sast[sast.indexOf("--project") + 1] = projectName;
    // Place the encoding attribute in the second chunk of the streamed read.
    const header =
      '<?xml version="1.0"' +
      " ".repeat(64 * 1024) +
      'encoding="' +
      label +
      '"?>';
    const { path } = ok(
      sast,
      header + xml.replace("Projet 東京", rawName),
      encoding,
    );
    expect((await read(path)).report?.["projectName"]).toBe(projectName);
  },
);

test("binds XML declarations to exact characters and byte order", () => {
  const { sast, plan, fail, ok } = fixture(collector);
  const declared = (label: string) =>
    '<?xml version="1.0" encoding="' + label + '"?>' + xml;
  plan({ data: declared("ASCII") });
  fail(sast, "ASCII");
  plan({ data: "\ufeff" + declared("windows-1252") });
  fail(sast, "encoding");
  plan({ data: declared("UTF-16") });
  fail(sast, "encoding");
  plan({ data: declared("UTF-16BE"), encoding: "utf16le" });
  fail(sast, "encoding");
  const latin = declared("ISO-8859-1").replace("Projet 東京", "\x80");
  sast[sast.indexOf("--project") + 1] = "€";
  plan({ data: latin, encoding: "latin1" });
  fail(sast, "scan and project");
  sast[sast.indexOf("--project") + 1] = "\x80";
  ok(sast, latin, "latin1");
});

test.skipIf(windows)(
  "launches only the selected Node without startup hooks or debug output",
  () => {
    const { one, source, env, run } = fixture();
    const hook = join(source, "hook.js");
    writeFileSync(hook, "throw Error('injected')");
    Object.assign(env, {
      NODE_OPTIONS: '--require="' + hook + '"',
      NODE_V8_COVERAGE: source,
      NODE_COMPILE_CACHE: source,
      NODE_DEBUG: "child_process",
      OPENSSL_CONF: hook,
    });
    const result = run(one);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stderr).not.toContain("CHILD_PROCESS");
    expect(readdirSync(source)).toEqual(["hook.js"]);
    const decoy = join(source, "node");
    writeFileSync(decoy, "#!/bin/sh\necho decoy > probed\n", { mode: 0o755 });
    env["CODEX_BROWSER_USE_NODE_PATH"] = decoy;
    for (const path of [undefined, "", join(source, "missing"), "node"]) {
      if (path === undefined) delete env["CODEX_MCP_NODE_PATH"];
      else env["CODEX_MCP_NODE_PATH"] = path;
      const attempt = run(one);
      expect(attempt.status).not.toBe(0);
      expect(attempt.stdout).toBe("");
      expect(existsSync(join(source, "probed"))).toBe(false);
    }
  },
);

test.skipIf(windows).each(["SIGINT", "SIGHUP"])(
  "preserves an inherited ignored %s",
  (ignored) => {
    const { one, run, plan } = fixture();
    plan({ data: json, ignored });
    const result = run(one, [
      "/bin/sh",
      "-c",
      'trap "" INT HUP; exec "$@"',
      "_",
    ]);
    expect(result.status, result.stderr).toBe(0);
    expect(readFileSync(result.stdout.trim(), "utf8")).toBe(json);
  },
);
