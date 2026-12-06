import { isAscii } from "node:buffer";
import { reportEncoding } from "../../checkmarx-encoding";
import { parseArgs } from "node:util";
import { hasRequiredFindingText } from "../../contract-values";
import { writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { buffer } from "node:stream/consumers";
import { pathToFileURL } from "node:url";
import { crc32 } from "node:zlib";
import { SaxesParser } from "saxes";
import { openPromise } from "yauzl";
import {
  environmentValue,
  fsPath,
  readChunks,
  readFile,
} from "../helper-files";
import { append, windows } from "../inventory-paths";
import { encodePosixPath } from "../posix-path";
import { decodeUtf8 } from "../utf8";
import { absolute, installedFile, launcher, sourceBoundary } from "./paths";

interface CxSast {
  scanId: string;
  java: string;
  jar: string;
  config: string;
  project: string;
  team: string;
  credentials?: boolean;
}

type Boundary = ReturnType<typeof sourceBoundary>;
type Environment = Record<string, string>;

function inherit(env: Environment, names: string[]) {
  for (const name of names) {
    const value = environmentValue(name);
    if (value !== undefined) env[name] = value;
  }
}

function oneProfile(work: string, blocked: Boundary, env: Environment) {
  inherit(env, [
    "HOME",
    "USER",
    "LOGNAME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "SystemRoot",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
  ]);
  const configured = environmentValue("CX_CONFIG_FILE_PATH");
  const oauth = [
    "CX_CLIENT_ID",
    "CX_CLIENT_SECRET",
    "CX_BASE_URI",
    "CX_TENANT",
  ];
  const apiKey = process.env.CX_APIKEY;
  if (!configured && (apiKey || oauth.every((name) => process.env[name]))) {
    // Isolate the vendor's path-keyed credential store from a saved login.
    const path = join(work, "env-auth.yaml");
    writeFileSync(fsPath(path), "{}\n");
    env.CX_KEYRING_MODE = "disabled";
    const credentials = apiKey ? ["CX_APIKEY"] : [...oauth, "CX_BASE_AUTH_URI"];
    inherit(
      env,
      credentials.filter((name) => process.env[name]),
    );
    return path;
  }
  const home = env[windows ? "USERPROFILE" : "HOME"] ?? homedir();
  const profile =
    configured || append(home, join(".checkmarx", "checkmarxcli.yaml"));
  if (!absolute(profile) || blocked(profile))
    throw new Error(
      "Set CX_CONFIG_FILE_PATH to a trusted absolute path outside the source checkout. The collector runs Checkmarx One from a private directory.",
    );
  inherit(env, ["CX_KEYRING_MODE"]);
  return profile;
}

function one(cx: string, scanId: string, blocked: Boundary) {
  const command = launcher(cx, blocked);
  return {
    command,
    name: "cx_result.json",
    args(work: string, env: Environment) {
      env.CX_CONFIG_FILE_PATH = oneProfile(work, blocked, env);
      return [
        "results",
        "show",
        "--config-file-path",
        env.CX_CONFIG_FILE_PATH,
        "--scan-id",
        scanId,
        "--report-format",
        "json",
        "--output-path",
        work,
        "--output-name",
        "cx_result",
      ];
    },
    verify(path: string) {
      const id = JSON.parse(
        decodeUtf8(readFile(path)).replace(/^\ufeff/u, ""),
      )?.scanID;
      if (typeof id !== "string" || id.toLowerCase() !== scanId.toLowerCase())
        throw new Error(
          "The Checkmarx One report does not match the requested scan ID.",
        );
    },
  };
}

const manifest = "META-INF/MANIFEST.MF";
const metadata = "META-INF/build-info.properties";
const advice =
  "Use a released CxFlow 1.6.37 or later, or supply a scoped CxSAST XML export.";
async function releaseInfo(jar: string) {
  const docs = new Map<string, string>();
  const archive = await openPromise(fsPath(jar) as string, {
    autoClose: false,
    strictFileNames: true,
  });
  try {
    for await (const entry of archive.eachEntry()) {
      if (entry.fileName !== manifest && entry.fileName !== metadata) continue;
      const bytes = await buffer(await archive.openReadStreamPromise(entry));
      if (crc32(bytes) !== entry.crc32)
        throw new Error("Bad checksum for " + entry.fileName);
      docs.set(entry.fileName, decodeUtf8(bytes));
    }
    if (docs.size !== 2) throw new Error("Missing manifest or build info");
    return docs;
  } finally {
    archive.close();
  }
}

async function verifyVersion(jar: string) {
  const docs = await releaseInfo(jar).catch((error: Error) => {
    throw new Error(
      "Could not read the CxFlow release metadata: " +
        error.message +
        ". " +
        advice,
    );
  });
  const main = docs
    .get(manifest)!
    .split(/\r?\n\r?\n/u, 1)[0]
    .match(/^Start-Class:[\t ]*([^\r\n]*)/im)?.[1];
  const props = new Map<string, string>();
  for (const row of docs.get(metadata)!.split(/\r\n?|\n/u)) {
    const i = row.indexOf("=");
    if (i >= 0) props.set(row.slice(0, i), row.slice(i + 1));
  }
  if (
    main !== "com.checkmarx.flow.CxFlowApplication" ||
    props.get("build.group") !== "com.checkmarx"
  )
    throw new Error(
      "The selected JAR does not identify itself as CxFlow. " + advice,
    );
  // Earlier versions accept --scanId but silently retrieve the latest scan.
  const version = props.get("build.version") || "(unknown)";
  const [major, minor, patch] = version.split(".").map(Number);
  if (
    !/^\d+\.\d+\.\d+$/u.test(version) ||
    major < 1 ||
    (major === 1 && (minor < 6 || (minor === 6 && patch < 37)))
  )
    throw new Error("Unsupported CxFlow version " + version + ". " + advice);
}

function teamPath(value: string) {
  return value
    .replaceAll("\\", "/")
    .replace(/^\/+|\/+$/gu, "")
    .replace(/[A-Z]/gu, (c) => c.toLowerCase());
}

function verifyReport(path: string, options: CxSast) {
  const parser = new SaxesParser({ xmlns: false });
  parser.on("opentag", ({ name, attributes }) => {
    if (name !== "CxXMLResults" || !attributes.ProjectId)
      throw new Error("Expected a CxSAST XML scan report.");
    if (
      attributes.ScanId !== options.scanId ||
      attributes.ProjectName !== options.project
    )
      throw new Error(
        "The CxSAST report does not match the requested scan and project.",
      );
    const actual = attributes.TeamFullPathOnReportDate;
    if (!actual || teamPath(actual) !== teamPath(options.team))
      throw new Error("The CxSAST report does not match the requested team.");
    parser.off("opentag");
  });
  let encoding: string | undefined, decoder: TextDecoder | undefined;
  parser.on("xmldecl", ({ encoding: label }) => {
    const declared = label?.toLowerCase();
    if (
      !declared ||
      declared === encoding ||
      (declared === "utf-16" && encoding?.startsWith(declared))
    )
      return;
    throw new Error(
      "The CxSAST XML encoding is unsupported or does not match the report bytes.",
    );
  });
  for (const bytes of readChunks(path)) {
    if (!encoding) {
      encoding = reportEncoding(bytes);
      const legacy =
        /^<\?xml\s[^?]*encoding\s*=\s*['"](iso-8859-1|us-ascii)['"]/i.exec(
          bytes.toString("latin1"),
        );
      if (legacy) encoding = legacy[1].toLowerCase();
      else decoder = new TextDecoder(encoding, { fatal: true });
    }
    if (encoding === "us-ascii" && !isAscii(bytes))
      throw new Error("Invalid ASCII in CxSAST report.");
    // WHATWG TextDecoder maps ISO-8859-1 to Windows-1252.
    parser.write(
      decoder
        ? decoder.decode(bytes, { stream: true })
        : bytes.toString("latin1"),
    );
  }
  parser.write(decoder?.decode() ?? "").close();
}

function configUri(path: string) {
  // Spring splits multiple configuration locations on literal commas.
  if (windows)
    return pathToFileURL(path)
      .href.replaceAll(",", "%2C")
      .replaceAll(";", "%3B");
  return (
    "file://" +
    encodePosixPath(path)
      .toString("latin1")
      .replace(
        /[^a-zA-Z0-9._~/-]/gu,
        (c) =>
          "%" + c.charCodeAt(0).toString(16).padStart(2, "0").toUpperCase(),
      )
  );
}

async function cxSast(options: CxSast, blocked: Boundary) {
  const command = launcher(options.java, blocked);
  const jar = installedFile(options.jar, blocked);
  const config = installedFile(options.config, blocked);
  await verifyVersion(jar);
  const name = "checkmarx-results.xml";
  return {
    command,
    name,
    args(work: string, env: Environment) {
      if (options.credentials)
        inherit(env, [
          "CHECKMARX_USERNAME",
          "CHECKMARX_PASSWORD",
          "CHECKMARX_CLIENT_SECRET",
        ]);
      if (windows) inherit(env, ["SystemRoot"]);
      else env.LC_CTYPE = process.platform === "darwin" ? "UTF-8" : "C.UTF-8";
      return [
        "-Djava.io.tmpdir=" + work,
        "-DLOG_PATH=" + work,
        "-Dfile.encoding=UTF-8",
        "-jar",
        jar,
        "--spring.config.location=" + configUri(config),
        "--logging.config=classpath:logback-spring.xml",
        "--logging.file.path=" + work,
        "--logging.file.name=" + join(work, "cx-flow.log"),
        "--logging.logback.rollingpolicy.file-name-pattern=" +
          join(work, "cx-flow.%d{yyyy-MM-dd}.%i.gz"),
        "--project",
        "--scanId=" + options.scanId,
        "--cx-team=" + options.team.replace(/[\\/]+$/u, ""),
        "--cx-project=" + options.project,
        "--app=" + options.project,
        "--bug-tracker=CxXml",
        "--cx-flow.bug-tracker-impl=CxXml",
        "--cx-flow.enabled-vulnerability-scanners=sast",
        "--cx-flow.preserve-project-name=true",
        "--cx-flow.mail.notification=false",
        "--cx-flow.filter-script=",
        "--disable-break-build",
        "--checkmarx.cx-branch=false",
        "--checkmarx.preserve-xml=true",
        "--cx-xml.data-folder=" + work,
        "--cx-xml.file-name-format=" + name,
      ];
    },
    verify: (path: string) => verifyReport(path, options),
  };
}

export const usage = `Collect a selected existing scan using installed Checkmarx tools.

Usage: collect-checkmarx [--source-root <directory>] one <scan-uuid> --cx <executable>
       collect-checkmarx [--source-root <directory>] cxsast <scan-id> --java <executable> --jar <cxflow.jar> --config <profile> --team <team> --project <project> [--use-env-credentials]`;

export function request(args: string[]) {
  const str = { type: "string" } as const;
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      help: { type: "boolean", short: "h" },
      "source-root": str,
      cx: str,
      java: str,
      jar: str,
      config: str,
      team: str,
      project: str,
      "use-env-credentials": { type: "boolean" },
    },
  });
  if (values.help) return;
  const { "source-root": source, cx, ...sast } = values;
  const [product, scanId] = positionals;
  if (positionals.length !== 2) throw new Error(usage);
  if (product === "one" && cx !== undefined && !Object.keys(sast).length) {
    if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(scanId))
      throw new Error("Select a Checkmarx One scan UUID in hyphenated form.");
    return { source, prepare: (blocked: Boundary) => one(cx, scanId, blocked) };
  }
  if (product !== "cxsast" || cx !== undefined) throw new Error(usage);
  const { team, project, java, config, jar } = sast;
  if (
    team === undefined ||
    project === undefined ||
    java === undefined ||
    jar === undefined ||
    config === undefined
  )
    throw new Error(usage);
  const digits = scanId.trim().replace(/(?<=\d)_(?=\d)/gu, "");
  if (!/^\+?\d+$/u.test(digits) || BigInt(digits) === 0n)
    throw new Error("Select an existing positive CxSAST scan ID.");
  if (
    !hasRequiredFindingText(team.replace(/[\\/]/gu, "")) ||
    !hasRequiredFindingText(project)
  )
    throw new Error("Select a nonblank CxSAST team path and project.");
  const id = BigInt(digits).toString();
  const credentials = values["use-env-credentials"];
  return {
    source,
    prepare: (blocked: Boundary) =>
      cxSast(
        { java, jar, config, project, team, credentials, scanId: id },
        blocked,
      ),
  };
}
