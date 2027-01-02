import { execFile } from "node:child_process";
import { join } from "node:path";
import { promisify } from "node:util";
import { privateLaunchRoot } from "../../src/launch-profile-files.js";

export function windowsCredentialDenials() {
  if (process.platform !== "win32") return {};
  const root = privateLaunchRoot().replace(/[*?[\]{}]/gu, "[$&]");
  return { [join(root, "windows-denials", "*", "*")]: "deny" };
}

const exec = promisify(execFile);
const system = join(process.env["SystemRoot"] ?? "C:\\Windows", "System32");
const powershell = join(system, "WindowsPowerShell", "v1.0");

export async function icacls(path: string, ...args: string[]): Promise<void> {
  await exec(join(system, "icacls.exe"), [path, ...args], {
    windowsHide: true,
  });
}

export async function runPowerShell(
  script: string,
  environment: NodeJS.ProcessEnv,
) {
  const { stdout } = await exec(
    join(powershell, "powershell.exe"),
    [
      "-NoLogo",
      "-NoProfile",
      "-NonInteractive",
      "-EncodedCommand",
      Buffer.from(script, "utf16le").toString("base64"),
    ],
    {
      windowsHide: true,
      env: {
        ...Object.fromEntries(
          Object.entries({ ...process.env, ...environment }).filter(
            ([name]) => name.toUpperCase() !== "PSMODULEPATH",
          ),
        ),
        PSModulePath: join(powershell, "Modules"),
      },
    },
  );
  return stdout.trim();
}

function inspectAcl(path: string, expression: string): Promise<string> {
  return runPowerShell(
    `$ErrorActionPreference = 'Stop'; $acl = Microsoft.PowerShell.Security\\Get-Acl -LiteralPath $env:CODEX_SECURITY_TEST_ACL_PATH; ${expression}`,
    { CODEX_SECURITY_TEST_ACL_PATH: path },
  );
}

export function aclDescriptor(path: string): Promise<string> {
  return inspectAcl(path, "$acl.Sddl");
}

export function accessRules(path: string): Promise<string> {
  return inspectAcl(
    path,
    "[pscustomobject]@{ protected = $acl.AreAccessRulesProtected; entries = @($acl.Access | Select-Object FileSystemRights, AccessControlType, IdentityReference, IsInherited, InheritanceFlags, PropagationFlags) } | ConvertTo-Json -Depth 4 -Compress",
  );
}
