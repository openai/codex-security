import { execFile, execFileSync } from "node:child_process";
import {
  type BigIntStats,
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  writeFileSync,
} from "node:fs";
import { userInfo } from "node:os";
import { join, parse, relative, sep, toNamespacedPath } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

export const INVENTORY_FILENAME = "repositories.csv";

function identity(dir: BigIntStats) {
  return `${dir.dev}:${dir.ino}`;
}

export async function createInventory(
  { path: anchor, entry }: { path: string; entry: BigIntStats },
  outputDir: string,
  csv: string,
  signal?: AbortSignal,
) {
  signal?.throwIfAborted();
  // Start in a neutral directory without runtime hooks. Keep the CSV off argv.
  const run = promisify(execFile)(
    process.execPath,
    [fileURLToPath(import.meta.url), "create-inventory"],
    {
      cwd: parse(process.execPath).root,
      env:
        process.platform === "win32"
          ? {
              SystemRoot: process.env["SystemRoot"],
              TEMP: process.env["TEMP"],
              TMP: process.env["TMP"],
            }
          : {},
      windowsHide: true,
      // Keep the Windows cwd lock until the child PowerShell stream is closed.
      signal: process.platform === "win32" ? undefined : signal,
    },
  );
  // A failed launch can leave stdin unset. Await run for the original error
  // even if the pipe is absent or the writer closes it early.
  run.child.stdin?.on("error", () => {});
  run.child.stdin?.end(
    JSON.stringify({ anchor, expected: identity(entry), outputDir, csv }),
  );
  const { stdout } = await run;
  signal?.throwIfAborted();
  if (stdout !== "created") {
    const { message, code } = JSON.parse(stdout) as {
      message: string;
      code?: string;
    };
    throw Object.assign(new Error(message), { code });
  }
}

// Node has no mkdirat/openat. Only the writer changes cwd: POSIX resolves
// relative names against that directory even after a rename, and Windows
// holds the working directory open without delete sharing.
function writeInventory() {
  const { anchor, expected, outputDir, csv } = JSON.parse(
    readFileSync(0, "utf8"),
  ) as {
    anchor: string;
    expected: string;
    outputDir: string;
    csv: string;
  };
  const directory = (path: string) => lstatSync(path, { bigint: true });
  const changed = () =>
    new Error(
      `Scan output directory changed during confirmation: ${outputDir}`,
    );
  process.chdir(anchor);
  if (identity(directory(".")) !== expected) throw changed();
  if (anchor !== outputDir) {
    for (const name of relative(anchor, outputDir).split(sep)) {
      mkdirSync(name, { mode: 0o700 });
      const created = directory(name);
      if (
        !created.isDirectory() ||
        (process.geteuid &&
          (created.uid !== BigInt(process.geteuid()) ||
            (created.mode & 0o077n) !== 0n))
      )
        throw changed();
      process.chdir(name);
      if (identity(directory(".")) !== identity(created)) throw changed();
    }
  }

  const verify = () => {
    if (
      relative(outputDir, realpathSync.native(".")) !== "" ||
      identity(directory(".")) !== identity(directory(outputDir))
    )
      throw changed();
  };
  verify();
  if (process.platform === "win32") writeWindowsInventory(outputDir, csv);
  else writeFileSync(INVENTORY_FILENAME, csv, { flag: "wx", mode: 0o600 });
  verify();
}

// Windows ignores 0600. Create the file with its protected ACL and check
// it through the opened stream before sending any inventory bytes.
function writeWindowsInventory(directory: string, csv: string) {
  const system = process.env["SystemRoot"]!;
  const shell = join(system, "System32", "WindowsPowerShell", "v1.0");
  const profile = userInfo().homedir;
  const path = join(directory, INVENTORY_FILENAME);
  const script = `
    $ErrorActionPreference = 'Stop'
    Import-Module "$PSHOME/Modules/Microsoft.PowerShell.Utility/Microsoft.PowerShell.Utility.psd1"
    Add-Type @'
using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;
using System.Text;
public static class InventoryFile {
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
  static extern uint GetFinalPathNameByHandle(SafeFileHandle file, StringBuilder path, int size, uint flags);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool SetFileInformationByHandle(SafeFileHandle file, int kind, ref byte info, int size);
  public static bool AtPath(SafeFileHandle file, string expected) {
    var path = new StringBuilder(expected.Length + 1);
    uint length = GetFinalPathNameByHandle(file, path, path.Capacity, 0);
    return length == expected.Length && path.ToString() == expected;
  }
  public static void Discard(SafeFileHandle file) {
    byte delete = 1; // FileDispositionInfo
    if (!SetFileInformationByHandle(file, 4, ref delete, 1))
      throw new System.ComponentModel.Win32Exception();
  }
}
'@
    $security = [Security.AccessControl.FileSecurity]::new()
    $security.SetSecurityDescriptorSddlForm('D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)')
    $file = [IO.FileStream]::new($env:INVENTORY, 'CreateNew', [Security.AccessControl.FileSystemRights]::FullControl, 'None', 4096, 'None', $security)
    try {
      # Detect even an in-place reparse point. Never reopen a path for cleanup.
      if (![InventoryFile]::AtPath($file.SafeFileHandle, $env:EXPECTED_INVENTORY)) {
        throw 'Scan output directory changed during inventory creation.'
      }
      $section = [Security.AccessControl.AccessControlSections]::Access
      $actual = $file.GetAccessControl().GetSecurityDescriptorSddlForm($section)
      if (($actual -replace '^D:PAI', 'D:P') -ne $security.GetSecurityDescriptorSddlForm($section)) {
        throw 'The scan output must support private files.'
      }
      [Console]::OpenStandardInput().CopyTo($file)
      if ($file.Length -ne [long]$env:INVENTORY_BYTES) { throw 'Incomplete inventory.' }
    } catch {
      [InventoryFile]::Discard($file.SafeFileHandle)
      throw
    } finally { $file.Dispose() }
  `;
  execFileSync(
    join(shell, "powershell.exe"),
    [
      "-NoProfile",
      "-NonInteractive",
      "-EncodedCommand",
      Buffer.from(script, "utf16le").toString("base64"),
    ],
    {
      cwd: shell,
      windowsHide: true,
      input: csv,
      env: {
        SystemRoot: system,
        WINDIR: system,
        PATH: join(system, "System32"),
        USERPROFILE: profile,
        LOCALAPPDATA: join(profile, "AppData", "Local"),
        TEMP: process.env["TEMP"],
        TMP: process.env["TMP"],
        PSModulePath: join(shell, "Modules"),
        PSModuleAnalysisCachePath: "NUL",
        INVENTORY: path,
        EXPECTED_INVENTORY: toNamespacedPath(path),
        INVENTORY_BYTES: String(Buffer.byteLength(csv)),
      },
    },
  );
}

if (import.meta.main && process.argv[2] === "create-inventory") {
  try {
    writeInventory();
    process.stdout.write("created");
  } catch (error) {
    const { message, code } = error as NodeJS.ErrnoException;
    process.stdout.write(JSON.stringify({ message, code }));
  }
}
