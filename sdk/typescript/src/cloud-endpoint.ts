import { isIP } from "node:net";
import { CodexSecurityError } from "./errors.js";

export const DEFAULT_CLOUD_BASE_URL =
  "https://chatgpt.com/backend-api/aardvark";

const CLOUD_APP_PATH =
  "/mcp-app/connector_openai_defense_factory/open_defense_factory";

/** Custom deployments can serve their UI separately from the authenticated API. */
export function cloudFindingsUrl(
  environment: NodeJS.ProcessEnv,
  repositoryId: string,
): string | undefined {
  const configured = environment["CODEX_SECURITY_CLOUD_WEB_URL"];
  const api = new URL(cloudBaseUrl(environment));
  const hosted = api.href === DEFAULT_CLOUD_BASE_URL;
  if (configured === undefined && !hosted) return undefined;
  let url: URL;
  try {
    url = new URL(configured?.trim() ?? `${api.origin}${CLOUD_APP_PATH}`);
  } catch {
    throw new CodexSecurityError(
      "CODEX_SECURITY_CLOUD_WEB_URL must be an absolute HTTP(S) Cloud app URL.",
    );
  }
  if (
    !["https:", "http:"].includes(url.protocol) ||
    url.username ||
    url.password
  )
    throw new CodexSecurityError(
      "CODEX_SECURITY_CLOUD_WEB_URL must be an HTTP(S) Cloud app URL without credentials.",
    );
  url.hash = `/repositories/${encodeURIComponent(repositoryId)}/findings`;
  return url.href;
}

function parseCloudApiUrl(value: string, variable: string): string {
  const url = URL.parse(value.trim());
  if (!url) {
    throw new CodexSecurityError(
      `${variable} must be an absolute HTTP(S) Cloud API URL.`,
    );
  }
  if (
    !["https:", "http:"].includes(url.protocol) ||
    url.username ||
    url.password ||
    url.href.includes("#")
  )
    throw new CodexSecurityError(
      `${variable} must be an HTTP(S) Cloud API URL without credentials or a fragment.`,
    );
  if (
    url.protocol === "http:" &&
    url.hostname !== "localhost" &&
    url.hostname !== "[::1]" &&
    !(isIP(url.hostname) === 4 && url.hostname.startsWith("127."))
  )
    throw new CodexSecurityError(
      `${variable} requires HTTPS for remote Cloud APIs; HTTP is supported only for loopback development.`,
    );
  return url.href;
}

/** Resolve the deployment once so discovery, writes, and retries share a host. */
export function cloudBaseUrl(environment: NodeJS.ProcessEnv): string {
  const configured = environment["CODEX_SECURITY_CLOUD_BASE_URL"];
  if (configured === undefined) return DEFAULT_CLOUD_BASE_URL;
  const base = parseCloudApiUrl(configured, "CODEX_SECURITY_CLOUD_BASE_URL");
  if (base.includes("?"))
    throw new CodexSecurityError(
      "CODEX_SECURITY_CLOUD_BASE_URL must be a Cloud API base URL without a query.",
    );
  return base.replace(/\/+$/u, "");
}

/** Native scan publishing; the legacy publish URL must satisfy the same transport rules. */
export function cloudPublishUrl(environment: NodeJS.ProcessEnv): string {
  const configured = environment["CODEX_SECURITY_CLOUD_PUBLISH_URL"]?.trim();
  if (configured)
    return parseCloudApiUrl(configured, "CODEX_SECURITY_CLOUD_PUBLISH_URL");
  return `${cloudBaseUrl(environment)}/cli/findings`;
}
