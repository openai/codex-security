import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { Client, defaultURL } from "./client.ts";

/** This binding is configured by the operator, never by board or ticket data.
 * For other origins use explicit credentials and never invoke a login helper. */
export async function authorClient(signal?: AbortSignal) {
  const url = (process.env.KANBAN_URL || defaultURL).replace(/\/$/, "");
  const { KANBAN_EMPLOYEE_ORIGIN: origin, KANBAN_EMPLOYEE_SCOPE: scope } =
    process.env;
  if (!origin || url !== origin)
    return new Client(url, process.env.KANBAN_TOKEN);
  if (
    !scope ||
    new URL(origin).origin !== origin ||
    !origin.startsWith("https://")
  )
    throw new Error(
      "Employee authentication needs a configured HTTPS origin and scope",
    );
  const { stdout } = await promisify(execFile)(
    "az",
    [
      "account",
      "get-access-token",
      "--scope",
      scope,
      "--query",
      "accessToken",
      "-o",
      "tsv",
      "--only-show-errors",
    ],
    { signal, env: { ...process.env, AZURE_LOGGING_ENABLE_LOG_FILE: "false" } },
  );
  if (!stdout.trim())
    throw new Error(
      "No employee token returned. Sign in to the configured identity provider.",
    );
  return new Client(origin + "/api/devbox", stdout.trim());
}
