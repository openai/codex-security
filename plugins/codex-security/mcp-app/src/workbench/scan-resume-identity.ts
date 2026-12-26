import { execFileSync } from "node:child_process";
import { mkdirSync, readdirSync, rmdirSync } from "node:fs";
import { userInfo } from "node:os";
import { isDeepStrictEqual } from "node:util";
import { join, sep, toNamespacedPath } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { parseJson, stringifyJson } from "../helpers/json";
import { openScanReadRoot } from "../scan-read-root";

const retained = ".codex-security-resume";
const replaced =
  "Cannot resume: the original Windows output directory was replaced.";

type Identity = { dev: bigint; ino: bigint };
export type ResumeRegistration = {
  scanId: string;
  repository: string;
  original: Identity;
};

function identity({ dev, ino }: Identity) {
  if (!ino)
    throw new Error("The resume directory has no stable file identity.");
  return [BigInt.asUintN(64, dev), BigInt.asUintN(64, ino)];
}

function directoryIdentity(path: string) {
  const root = openScanReadRoot(path);
  try {
    return identity(root.verify());
  } finally {
    root.close();
  }
}

// libuv changed the Windows stat volume from 64 to 32 bits. Like the
// released workbench, read FILE_ID_INFO from a handle, never accept a
// truncated saved identity. Pass paths as data and batch all three reads.
const fileIds = `
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Import-Module "$PSHOME/Modules/Microsoft.PowerShell.Utility/Microsoft.PowerShell.Utility.psd1"
Add-Type @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class DirectoryIds {
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
  static extern SafeFileHandle CreateFile(string path, int access, int share, IntPtr security, int creation, int flags, IntPtr template);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int kind, [Out] byte[] info, int length);
  public static string Read(string path) {
    using (var file = CreateFile(path, 0, 3, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) {
      var info = new byte[24];
      if (file.IsInvalid || !GetFileInformationByHandleEx(file, 18, info, info.Length))
        throw new System.ComponentModel.Win32Exception();
      return Convert.ToBase64String(info);
    }
  }
}
'@
foreach ($path in (ConvertFrom-Json $env:SCAN_DIRECTORIES)) { [DirectoryIds]::Read($path) }
`;

function identities(paths: string[]) {
  const before = paths.map(directoryIdentity);
  if (sep !== "\\" || !paths.length) return before;
  const cwd = join(process.env.SystemRoot!, "System32/WindowsPowerShell/v1.0");
  // PowerShell 5.1 resolves Documents and LocalAppData at startup.
  const profile = userInfo().homedir;
  const result = execFileSync(
    join(cwd, "powershell.exe"),
    [
      "-NoProfile",
      "-NonInteractive",
      "-EncodedCommand",
      Buffer.from(fileIds, "utf16le").toString("base64"),
    ],
    {
      cwd,
      windowsHide: true,
      encoding: "utf8",
      env: {
        SystemRoot: process.env.SystemRoot,
        PATH: join(process.env.SystemRoot!, "System32"),
        WINDIR: process.env.SystemRoot,
        USERPROFILE: profile,
        LOCALAPPDATA: join(profile, "AppData", "Local"),
        PSModuleAnalysisCachePath: "NUL",
        TEMP: process.env.TEMP,
        TMP: process.env.TMP,
        PSModulePath: join(cwd, "Modules"),
        SCAN_DIRECTORIES: JSON.stringify(paths.map(toNamespacedPath)),
      },
    },
  )
    .trim()
    .split(/\s+/u);
  return paths.map((path, i) => {
    const bytes = Buffer.from(result[i], "base64");
    const volume = bytes.readBigUInt64LE();
    const file = bytes.readBigUInt64LE(8);
    // Compare libuv devices only with libuv devices. The serial from
    // FILE_ID_INFO can differ even in the low bits. Bind the handle by inode.
    if (
      file !== before[i][1] ||
      !isDeepStrictEqual(before[i], directoryIdentity(path))
    )
      throw new Error("Scan directory changed while opening.");
    return [volume, file + (bytes.readBigUInt64LE(16) << 64n)];
  });
}

// Legacy registrations store native IDs as JSON integers. Keep the complete
// decimal spelling even when an ID cannot be represented by a JS number.
function matches(saved: unknown, actual: bigint[]) {
  const ids = typeof saved === "string" ? parseJson(saved) : null;
  return (
    Array.isArray(ids) &&
    ids.length === actual.length &&
    ids.every(
      (id: unknown, index) =>
        (typeof id === "bigint" ||
          (typeof id === "number" && Number.isSafeInteger(id))) &&
        BigInt(id) === actual[index],
    )
  );
}

export function verifyResumeIdentity(
  scan: Record<string, unknown>,
  repository: string,
  dir: string,
) {
  const target = scan.windows_resume_target_identity;
  const output = scan.windows_resume_output_identity;
  const ids = identities([
    ...(target == null ? [] : [repository]),
    ...(output == null ? [] : [dir, join(dir, retained)]),
  ]);
  if (target != null && !matches(target, ids.shift()!))
    throw new Error(
      "Cannot resume: the original checkout is missing or was replaced.",
    );
  if (output != null) {
    if (!matches(output, ids.flat())) throw new Error(replaced);
  } else if (!readdirSync(dir).some((name) => name !== retained)) {
    throw new Error(
      "Cannot resume this empty Windows output because its original directory identity was not saved. Start a new scan with 'codex-security scans rerun " +
        scan.id +
        "'.",
    );
  }
}

// Retain an independent directory identity before the first checkpoint.
// Remove only the child created here if registration fails to commit.
export function registerResumeIdentity(
  db: DatabaseSync,
  dir: string,
  { scanId, repository, original }: ResumeRegistration,
) {
  const root = openScanReadRoot(dir);
  const child = join(dir, retained);
  const parent = identity(root.verify());
  let guard: bigint[] | undefined;
  const rollback = () => {
    if (
      guard &&
      isDeepStrictEqual(parent, directoryIdentity(dir)) &&
      isDeepStrictEqual(guard, directoryIdentity(child))
    ) {
      rmdirSync(child);
    }
  };
  try {
    root.verify();
    mkdirSync(child, { mode: 0o700 });
    guard = directoryIdentity(child);
    const [target, ...output] = identities([repository, dir, child]);
    if (!isDeepStrictEqual(identity(original), directoryIdentity(repository)))
      throw new Error(
        "The selected scan target changed while the scan was starting. Try again.",
      );
    root.verify();
    if (!isDeepStrictEqual(guard, directoryIdentity(child)))
      throw new Error(replaced);
    db.prepare(
      "UPDATE scans SET windows_resume_output_identity=?,windows_resume_target_identity=? WHERE id=?",
    ).run(stringifyJson(output.flat(), 0), stringifyJson(target, 0), scanId);
    return rollback;
  } catch (error) {
    rollback();
    throw error;
  } finally {
    root.close();
  }
}
