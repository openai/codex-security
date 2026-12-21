import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { link, lstat, open, rmdir, unlink } from "node:fs/promises";
import { dirname, join } from "node:path";
import { promisify } from "node:util";
import { z } from "zod";
import { exportCheckoutRoot, resolveExportFile } from "./artifact-export.js";
import { CodexSecurityError, errorMessage } from "./errors.js";
import {
  type HostedScannerHttpOptions,
  scannerEnvironmentValue,
} from "./hosted-scanner-http.js";
import { readUtf8InputFile } from "./prompt-files.js";
import {
  createIsolatedHome,
  requireModelSafeOutputDir,
  requireSecureCredentialHome,
  requireSecureOutputAncestry,
  resolveInputPath,
  resolveParentTraversal,
  validateDirectoryLinks,
} from "./runtime.js";
import { nullIfMissingFile } from "./targets.js";
import { isWithin } from "./trusted-executable.js";
import { parseJson } from "./value.js";

// Windows ignores mkdir's mode. Create the staging directory with a protected
// ACL so the hard-linked report never inherits a shared parent's read access.
async function createStagingDirectory(parent: string) {
  if (process.platform !== "win32") return createIsolatedHome(parent);
  const path = join(parent, `.hackerone-${randomUUID()}`);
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
  await requireSecureCredentialHome(path);
  return path;
}

const id = z.string().regex(/^[1-9][0-9]{0,99}$/u);
const display = (limit: number) =>
  z
    .string()
    .refine(
      (value) =>
        /\S/u.test(value) &&
        !value.includes("\0") &&
        [...value].length <= limit,
    );
const timestamp = z.iso
  .datetime({ offset: true })
  .max(128)
  .refine((value) => Date.parse(value) >= 0)
  .nullish();
const severity = z.object({
  type: z.literal("severity"),
  attributes: z.object({ rating: display(64) }).optional(),
});
const scope = z.object({
  type: z.literal("structured-scope"),
  id,
  attributes: z.object({ asset_type: display(128) }).optional(),
});
const cve = z
  .string()
  .max(512)
  .regex(/^CVE-[0-9]{4}-[0-9]{4,}$/u);
const detail = z.object({
  id,
  type: z.literal("report"),
  attributes: z.object({
    title: display(512),
    state: display(128),
    created_at: timestamp,
    submitted_at: timestamp,
    last_activity_at: timestamp,
    cve_ids: z.array(cve).max(100).nullish(),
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
  signal: AbortSignal | undefined,
  request: HostedScannerHttpOptions["fetch"] = fetch,
): Promise<unknown> {
  const timeout = AbortSignal.timeout(30_000);
  const response = await request(
    new URL(`https://api.hackerone.com/v1/reports/${report}`),
    {
      method: "GET",
      redirect: "error",
      cache: "no-store",
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
      headers: { Accept: "application/json", Authorization: authorization },
    },
  );
  if (!response.ok || !response.body) {
    await response.body?.cancel();
    const retry = response.headers.get("retry-after");
    throw new Error(
      `HTTP ${response.status}${retry ? ` (Retry-After: ${retry})` : ""}`,
    );
  }
  const bytes = await response.arrayBuffer();
  return parseJson(() =>
    new TextDecoder("utf-8", { fatal: true }).decode(bytes),
  );
}

export async function exportHackerOneReports(options: {
  programId: string;
  reportIds: string;
  output: string;
  capture?: string;
  currentDirectory?: string;
  environment: NodeJS.ProcessEnv;
  fetch?: HostedScannerHttpOptions["fetch"];
  signal?: AbortSignal;
}) {
  const { environment, programId, signal } = options;
  const dir = options.currentDirectory ?? process.cwd();
  if (options.output === "-")
    throw new CodexSecurityError("Choose a file for --output.");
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

  const root = await exportCheckoutRoot(dir, signal);
  let capture;
  if (options.capture !== undefined) {
    const path = resolveInputPath(options.capture, dir, environment);
    capture = (await readUtf8InputFile(path, [dir, root])).trim();
    if (!/^\S+$/u.test(capture))
      throw new CodexSecurityError(
        "The capture file must contain one signed capture ticket.",
      );
  }
  const requested = resolveInputPath(options.output, dir, environment);
  // Inspect link targets before resolving ".." can hide a checkout-owned link.
  await validateDirectoryLinks(requested, (link) => {
    if (isWithin(root, link))
      throw new CodexSecurityError(
        "The export output path cannot traverse a repository symlink.",
      );
  });
  const output = await resolveParentTraversal(requested);
  requireModelSafeOutputDir(output);
  const destination = await resolveExportFile(output, root);
  await requireSecureOutputAncestry(destination);
  const parent = dirname(destination);
  const selected = await lstat(parent, { bigint: true });
  // Avoid fetching private data for an occupied path. The final link is exclusive even in a race.
  if (await lstat(destination).catch(nullIfMissingFile)) {
    const error = new CodexSecurityError(
      `Export destination already exists: ${destination}`,
    );
    throw Object.assign(error, { code: "EEXIST" });
  }
  const authorization =
    "Basic " + Buffer.from(`${username}:${token}`).toString("base64");
  const reports = [];
  for (const report of ids.sort()) {
    signal?.throwIfAborted();
    const response = await readReport(
      report,
      authorization,
      signal,
      options.fetch,
    ).catch((cause) => {
      throw new CodexSecurityError(
        `HackerOne could not read report ${report}: ${errorMessage(cause)}`,
        { cause },
      );
    });
    signal?.throwIfAborted();
    reports.push(project(response, programId, report));
  }
  const projection = {
    format: "hackerone.reports_json.v1",
    program_id: programId,
    reports,
  };
  const contents = capture ? { capture, projection } : projection;
  // A checkout update during the requests can replace the selected directory.
  const current = await lstat(parent, { bigint: true });
  if (
    !current.isDirectory() ||
    current.dev !== selected.dev ||
    current.ino !== selected.ino
  )
    throw new CodexSecurityError(
      "Export directory changed while reading reports.",
    );
  const warning = await writePrivateExport(destination, contents, signal);
  return {
    reports: reports.length,
    output,
    ...(warning ? { warnings: [warning] } : {}),
  };
}

async function writePrivateExport(
  destination: string,
  contents: unknown,
  signal?: AbortSignal,
) {
  const staging = await createStagingDirectory(dirname(destination));
  const temp = join(staging, "reports.json");
  let createdFile = false;
  let warning: string | undefined;
  try {
    const file = await open(temp, "wx", 0o600);
    createdFile = true;
    try {
      if (process.platform !== "win32") await file.chmod(0o600);
      await file.writeFile(JSON.stringify(contents) + "\n");
    } finally {
      await file.close();
    }
    signal?.throwIfAborted();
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
