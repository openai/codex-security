import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  chmod,
  link,
  lstat,
  mkdir,
  open,
  realpath,
  rmdir,
  unlink,
} from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { promisify } from "node:util";
import { z } from "zod";
import { CodexSecurityError } from "./errors.js";
import {
  type HostedScannerHttpOptions,
  scannerEnvironmentValue,
} from "./hosted-scanner-http.js";
import {
  requireModelSafeOutputDir,
  requireSecureCredentialHome,
  requireSecureOutputAncestry,
} from "./runtime.js";
import { nullIfMissingFile } from "./targets.js";

// Windows ignores mkdir's mode. Create the staging directory with a protected
// ACL so the hard-linked report never inherits a shared parent's read access.
async function createPrivateWindowsDirectory(path: string) {
  const root = process.env["SystemRoot"] ?? "C:\\Windows";
  const shell = join(root, "System32", "WindowsPowerShell", "v1.0");
  const script = `
    $ErrorActionPreference = 'Stop'
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;$sid)")
    $dir = [IO.Directory]::CreateDirectory($env:EXPORT_DIRECTORY, $acl)
    if (!$dir.GetAccessControl().AreAccessRulesProtected) {
      throw 'The export directory does not support private permissions.'
    }
  `;
  await promisify(execFile)(
    join(shell, "powershell.exe"),
    [
      "-NoLogo",
      "-NoProfile",
      "-NonInteractive",
      "-EncodedCommand",
      Buffer.from(script, "utf16le").toString("base64"),
    ],
    {
      env: {
        SystemRoot: root,
        PSModulePath: join(shell, "Modules"),
        EXPORT_DIRECTORY: path,
      },
    },
  );
}

const id = z
  .string()
  .max(100)
  .regex(/^[1-9][0-9]*$/u);
const display = (limit: number) =>
  z
    .string()
    .refine(
      (value) =>
        value.trim().length > 0 &&
        !value.includes("\0") &&
        [...value].length <= limit,
    );
const timestamp = z.iso
  .datetime({ offset: true })
  .max(128)
  .refine((value) => Date.parse(value) >= 0)
  .nullish();
const severity = z.object({
  attributes: z.object({ rating: display(64) }).optional(),
});
const scope = z.object({
  id,
  attributes: z.object({ asset_type: display(128) }).optional(),
});
const detail = z.object({
  id,
  type: z.literal("report"),
  attributes: z.object({
    title: display(512),
    state: display(128),
    created_at: timestamp,
    submitted_at: timestamp,
    last_activity_at: timestamp,
    cve_ids: z
      .array(
        z
          .string()
          .max(512)
          .regex(/^CVE-[0-9]{4}-[0-9]{4,}$/u),
      )
      .max(100)
      .nullish(),
  }),
  relationships: z.object({
    program: z.object({ data: z.object({ id, type: z.literal("program") }) }),
    severity: z.object({ data: severity.nullish() }).optional(),
    structured_scope: z.object({ data: scope.nullish() }).optional(),
  }),
});
const reportResponse = z.object({ data: detail });

function project(raw: unknown, program: string, report: string) {
  const parsed = reportResponse.safeParse(raw);
  if (!parsed.success)
    throw new CodexSecurityError(
      `Report ${report} is missing required fields or contains an invalid field.`,
    );
  const { id, attributes, relationships } = parsed.data.data;
  if (id !== report || relationships.program.data.id !== program)
    throw new CodexSecurityError(
      `Report ${report} did not match the selected report and program.`,
    );
  const target = relationships.structured_scope?.data;
  return {
    program_id: program,
    id,
    title: attributes.title,
    state: attributes.state,
    severity_rating: relationships.severity?.data?.attributes?.rating,
    created_at: attributes.created_at ?? undefined,
    submitted_at: attributes.submitted_at ?? undefined,
    last_activity_at: attributes.last_activity_at ?? undefined,
    cve_ids: attributes.cve_ids?.length
      ? [...new Set(attributes.cve_ids)].sort()
      : undefined,
    scope: target?.attributes
      ? { id: target.id, asset_type: target.attributes.asset_type }
      : undefined,
  };
}

async function readReport(
  report: string,
  authorization: string,
  request: HostedScannerHttpOptions["fetch"] = fetch,
): Promise<unknown> {
  const response = await request(
    new URL(`https://api.hackerone.com/v1/reports/${report}`),
    {
      method: "GET",
      redirect: "error",
      cache: "no-store",
      signal: AbortSignal.timeout(30_000),
      headers: { Accept: "application/json", Authorization: authorization },
    },
  );
  if (!response.ok || !response.body) {
    await response.body?.cancel();
    throw new CodexSecurityError(
      `HackerOne could not read report ${report} (HTTP ${response.status}).`,
    );
  }
  const bytes = await response.arrayBuffer();
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new CodexSecurityError(
      `Report ${report} did not contain a JSON response.`,
    );
  }
}

export async function exportHackerOneReports(options: {
  programId: string;
  reportIds: string;
  output: string;
  captureTicket?: string;
  environment: NodeJS.ProcessEnv;
  fetch?: HostedScannerHttpOptions["fetch"];
}) {
  const { environment, programId, output } = options;
  const ids = options.reportIds.split(",").map((item) => item.trim());
  if (
    !id.safeParse(programId).success ||
    !z.array(id).min(1).max(100).safeParse(ids).success ||
    new Set(ids).size !== ids.length
  )
    throw new CodexSecurityError(
      "Select one program ID and 1–100 distinct decimal report IDs.",
    );
  const username = scannerEnvironmentValue(
    environment,
    "HACKERONE_API_USERNAME",
  );
  const token = scannerEnvironmentValue(environment, "HACKERONE_API_TOKEN");
  if (!username?.trim() || username.includes(":") || !token?.trim())
    throw new CodexSecurityError(
      "Set HACKERONE_API_USERNAME and HACKERONE_API_TOKEN to the authorized token identifier and value.",
    );

  const capture = options.captureTicket?.trim();
  if (capture !== undefined && (!capture || /\s/u.test(capture)))
    throw new CodexSecurityError(
      "The capture file must contain one signed capture ticket.",
    );
  requireModelSafeOutputDir(output);
  const parent = await realpath(dirname(output));
  const destination = join(parent, basename(output));
  await requireSecureOutputAncestry(destination);
  // Avoid fetching private data for an occupied path. The final link is exclusive even in a race.
  if (await lstat(destination).catch(nullIfMissingFile))
    throw Object.assign(
      new CodexSecurityError(
        `Export destination already exists: ${destination}`,
      ),
      { code: "EEXIST" },
    );
  const authorization =
    "Basic " + Buffer.from(`${username}:${token}`).toString("base64");
  const reports = [];
  for (const report of ids.sort()) {
    const response = await readReport(report, authorization, options.fetch);
    reports.push(project(response, programId, report));
  }
  const projection = {
    format: "hackerone.reports_json.v1",
    program_id: programId,
    reports,
  };
  const contents = capture ? { capture, projection } : projection;
  const warning = await writePrivateExport(destination, contents);
  return {
    reports: reports.length,
    output,
    ...(warning ? { warnings: [warning] } : {}),
  };
}

async function writePrivateExport(destination: string, contents: unknown) {
  const staging = join(dirname(destination), `.hackerone-${randomUUID()}`);
  if (process.platform === "win32")
    await createPrivateWindowsDirectory(staging);
  else await mkdir(staging, { mode: 0o700 });
  const temp = join(staging, "reports.json");
  let createdFile = false;
  let warning: string | undefined;
  try {
    if (process.platform !== "win32" && (process.umask() & 0o700) !== 0)
      await chmod(staging, 0o700);
    // Check the staging directory and its ancestors before it receives any report bytes.
    await requireSecureCredentialHome(staging);
    const file = await open(temp, "wx", 0o600);
    createdFile = true;
    try {
      if (process.platform !== "win32") await file.chmod(0o600);
      await file.writeFile(JSON.stringify(contents) + "\n");
    } finally {
      await file.close();
    }
    await link(temp, destination);
  } finally {
    try {
      if (createdFile) await unlink(temp);
      await rmdir(staging);
    } catch {
      // Preserve the original write error, or the successful exclusive link.
      warning = `Could not remove temporary export at ${staging}.`;
    }
  }
  return warning;
}
