import { homedir, userInfo } from "node:os";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import * as fs from "node:fs";
import { basename, dirname, isAbsolute, join } from "node:path";
import {
  environmentValue,
  fsPath,
  normalizePath,
  resolvedPathText,
} from "../helper-files";
import { ancestors, append, directory, windows } from "../inventory-paths";
import { campaignPathResolver, nativeImageMagic } from "../inventory-git";

function entry(path: string) {
  return fs.lstatSync(fsPath(path), { bigint: true, throwIfNoEntry: false });
}

export function absolute(path: string) {
  return windows
    ? /^(?:[a-z]:[\\/]|[\\/]{2}[^\\/]+[\\/][^\\/]+)/iu.test(path)
    : isAbsolute(path);
}

function sourceDirectory(target?: string) {
  if (target !== undefined && (!absolute(target) || !directory(target)))
    throw new Error("Select an existing absolute source directory.");
  const cwd = resolvedPathText(target ?? ".");
  for (const parent of [...ancestors(cwd)].reverse()) {
    const marker = join(parent, ".git");
    let info = entry(marker);
    if (info?.isDirectory()) info = entry(join(marker, "HEAD"));
    if (info?.isFile() || info?.isSymbolicLink()) return parent;
  }
  if (target !== undefined) return cwd;
}

export function sourceBoundary(target?: string) {
  const root = sourceDirectory(target);
  if (!root) return () => false;
  const identity = fs.statSync(fsPath(root), { bigint: true });
  const isSource = (path: string) => {
    if (path === root) return true;
    const current = entry(path);
    return current?.dev === identity.dev && current.ino === identity.ino;
  };
  // Reject traversal through the checkout before inspecting a link it owns.
  return (path: string) =>
    campaignPathResolver(isSource, process.cwd(), true)(path) === null;
}
export type Boundary = ReturnType<typeof sourceBoundary>;

export function installedFile(value: string, blocked: Boundary) {
  const path = normalizePath(value);
  if (absolute(path) && blocked(path))
    throw new Error("use an installed file outside the source checkout");
  if (
    !absolute(path) ||
    !fs.statSync(fsPath(path), { throwIfNoEntry: false })?.isFile()
  )
    throw new Error("expected an absolute path to an existing file");
  // Keep the basename: a native multicall executable may dispatch on argv[0].
  return join(resolvedPathText(dirname(path)), basename(path));
}

function nativeImage(path: string) {
  const fd = fs.openSync(fsPath(path), "r");
  const header = Buffer.alloc(64);
  try {
    if (fs.readSync(fd, header, 0, 64, 0) !== 64) return false;
    if (windows) {
      const pe = header.readUInt32LE(60);
      return (
        header.readUInt16BE() === 0x4d5a &&
        fs.readSync(fd, header, 0, 4, pe) === 4 &&
        header.readUInt32BE() === 0x50450000
      );
    }
    // A NUL before any newline prevents the text fallback in older Bash.
    const zero = header.indexOf(0);
    return (
      nativeImageMagic.has(header.readUInt32BE()) &&
      zero >= 0 &&
      !header.subarray(0, zero).includes(10)
    );
  } finally {
    fs.closeSync(fd);
  }
}

export function launcher(path: string, blocked: Boundary) {
  const selected = installedFile(path, blocked);
  if (
    windows &&
    (!/\.(exe|com)$/iu.test(selected) ||
      /\.(bat|cmd)$/iu.test(resolvedPathText(selected)))
  )
    throw new Error("use a native Windows executable (.exe or .com)");
  if (!nativeImage(selected))
    throw new Error("use the installed native executable for cx or java");
  fs.accessSync(fsPath(selected), fs.constants.X_OK);
  return selected;
}

// Node's mkdir mode cannot set a Windows ACL. Supply the protected DACL
// at creation and read it back before storing any vendor data on the volume.
const createPrivate = `
$ErrorActionPreference = 'Stop'
$dir = $env:CAPTURE_PATH
$security = [System.Security.AccessControl.DirectorySecurity]::new()
$access = [System.Security.AccessControl.AccessControlSections]::Access
$security.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)')
$folder = [IO.Directory]::CreateDirectory($dir, $security)
try {
  $actual = $folder.GetAccessControl($access).GetSecurityDescriptorSddlForm($access)
  if (($actual -replace '^D:PAI', 'D:P') -ne $security.GetSecurityDescriptorSddlForm($access)) {
    throw 'Select a temporary directory on a Windows volume that supports ACLs.'
  }
} catch {
  $folder.Delete()
  throw
}
`;

// libuv injects missing Windows account variables and PATH from the host.
export const windowsEnvironment: Record<string, string> = windows
  ? Object.fromEntries(
      "PATH HOMEDRIVE HOMEPATH LOGONSERVER SYSTEMDRIVE USERDOMAIN USERNAME USERPROFILE WINDIR"
        .split(" ")
        .map((name) => [name, ""]),
    )
  : {};

function privateDirectory(path: string, blocked: Boundary) {
  if (!windows) return fs.mkdirSync(fsPath(path), { mode: 0o700 });
  const system = process.env.SystemRoot!;
  const shell = launcher(
    join(system, "System32/WindowsPowerShell/v1.0/powershell.exe"),
    blocked,
  );
  // PowerShell 5.1 resolves Documents and LocalAppData during startup.
  // Use the OS account directory independently of the vendor profile.
  const profile = userInfo().homedir;
  execFileSync(
    shell,
    ["-NoProfile", "-NonInteractive", "-Command", createPrivate],
    {
      windowsHide: true,
      cwd: dirname(shell),
      env: {
        ...windowsEnvironment,
        SystemRoot: system,
        WINDIR: system,
        USERPROFILE: profile,
        LOCALAPPDATA: join(profile, "AppData", "Local"),
        PSModulePath: join(dirname(shell), "Modules"),
        PSModuleAnalysisCachePath: "NUL",
        CAPTURE_PATH: path,
      },
    },
  );
}

export function createCapture(blocked: Boundary) {
  const candidates = ["TMPDIR", "TEMP", "TMP"].map(environmentValue);
  if (windows) {
    candidates.push(
      join(
        process.env.LOCALAPPDATA ?? join(homedir(), "AppData", "Local"),
        "Temp",
      ),
      join(process.env.SystemRoot!, "Temp"),
      "C:\\Temp",
      "C:\\Tmp",
      "\\Temp",
      "\\Tmp",
    );
  } else candidates.push("/tmp", "/var/tmp", "/usr/tmp");
  candidates.push(".");
  let last;
  for (const candidate of candidates) {
    if (!candidate) continue;
    const temp = isAbsolute(candidate)
      ? candidate
      : append(resolvedPathText("."), candidate);
    if (blocked(temp))
      throw new Error(
        "Select a temporary directory outside the source checkout (TMPDIR or TEMP).",
      );
    try {
      const path = join(
        resolvedPathText(temp),
        "checkmarx-report-" + randomUUID(),
      );
      privateDirectory(path, blocked);
      return path;
    } catch (error) {
      last = error;
    }
  }
  throw new Error(
    "No usable temporary directory outside the source checkout: " +
      String(last),
  );
}
