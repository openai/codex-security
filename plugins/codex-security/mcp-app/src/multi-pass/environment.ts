import { execFile } from "node:child_process";
import { parse, sep } from "node:path";
import { promisify } from "node:util";
import { executablePathForSpawn } from "../executable-path.ts";

export const XAI_ADAPTER_TOKEN_ENV = "CODEX_SECURITY_XAI_ADAPTER_TOKEN";

/** These credentials are consumed by the host, never by child processes. */
const hostCredentials = new Set([
  "CODEX_SECURITY_EMBEDDINGS_API_KEY",
  "HACKERONE_API_USERNAME",
  "HACKERONE_API_TOKEN",
  "TENZAI_SERVICE_ACCOUNT_TOKEN",
]);

export function isHostCredential(name: string): boolean {
  return hostCredentials.has(name.toUpperCase());
}

// Offline Git and authenticated fetches must agree on credential names.
export const awsCredentialKeys: ReadonlySet<string> = new Set([
  "AWS_ACCESS_KEY_ID",
  "AWS_SECRET_ACCESS_KEY",
  "AWS_SESSION_TOKEN",
  "AWS_SECURITY_TOKEN",
  "AWS_SHARED_CREDENTIALS_FILE",
  "AWS_WEB_IDENTITY_TOKEN_FILE",
  "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
  "AWS_CONTAINER_CREDENTIALS_FULL_URI",
  "AWS_CONTAINER_AUTHORIZATION_TOKEN",
  "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
]);
export const githubTokenKeys: ReadonlySet<string> = new Set([
  "GH_TOKEN",
  "GITHUB_TOKEN",
  "GH_ENTERPRISE_TOKEN",
  "GITHUB_ENTERPRISE_TOKEN",
]);

/** Build a Codex environment without host integration credentials. */
export function definedEnvironment(
  environment: Readonly<NodeJS.ProcessEnv>,
): Record<string, string> {
  return withoutCredentials(environment, hostCredentials);
}

function withoutCredentials(
  environment: Readonly<NodeJS.ProcessEnv>,
  excluded: ReadonlySet<string>,
) {
  return Object.fromEntries(
    Object.entries(environment).filter(
      (entry): entry is [string, string] =>
        entry[1] !== undefined && !excluded.has(entry[0].toUpperCase()),
    ),
  );
}

const LOCAL_TOOL_CREDENTIALS = new Set([
  ...hostCredentials,
  "OPENAI_API_KEY",
  "CODEX_API_KEY",
  "OPENROUTER_API_KEY",
  "FIREWORKS_API_KEY",
  "AWS_BEARER_TOKEN_BEDROCK",
  "MINIMAX_API_KEY",
  "OPPER_API_KEY",
  "GATEWAY_API_KEY",
  "API_ROUTE_API_KEY",
  "STANDARD_COMPUTE_API_KEY",
  "XAI_API_KEY",
  XAI_ADAPTER_TOKEN_ENV,
  "MARTLLM_API_KEY",
  "MORSE_API_KEY",
  // Existing installations may still export the retired provider's key.
  "CHEAPER_INFERENCE_API_KEY",
  "HF_TOKEN",
  ...awsCredentialKeys,
  "GOOGLE_APPLICATION_CREDENTIALS",
  ...githubTokenKeys,
  "LINEAR_API_KEY",
  "LINEAR_ACCESS_TOKEN",
  "CODEX_SECURITY_LINEAR_API_KEY",
  "CODEX_SECURITY_LINEAR_ACCESS_TOKEN",
  "CX_APIKEY",
  "CX_CLIENT_SECRET",
  "CHECKMARX_PASSWORD",
  "CHECKMARX_CLIENT_SECRET",
]);

/** Offline helpers and local Git do not need provider or integration credentials. */
export function localToolEnvironment(environment: Readonly<NodeJS.ProcessEnv>) {
  return withoutCredentials(environment, LOCAL_TOOL_CREDENTIALS);
}

// Only Git reads the caller's config. Do not copy unrelated settings such as
// http.extraHeader, filters or hooks into a private checkout or helper.
export async function safeDirectory(
  repository: string,
  git: string,
  environment: NodeJS.ProcessEnv,
  signal?: AbortSignal,
) {
  const checkout = repository.replaceAll(sep, "/");
  // Git interprets a trailing /* as a grant for every checkout below it.
  if (checkout.endsWith("/*")) return "";
  const env = localToolEnvironment(environment);
  for (const key of Object.keys(env))
    if (/^GIT_(?!CONFIG_)/iu.test(key)) delete env[key];
  const { stdout } = await promisify(execFile)(
    executablePathForSpawn(git),
    ["config", "--show-scope", "-z", "--path", "--get-all", "safe.directory"],
    {
      // Avoid repository-specific includes and resolve ~/ while HOME is available.
      cwd: parse(process.cwd()).root,
      env: { ...env, GIT_ALLOW_PROTOCOL: "", GIT_NO_LAZY_FETCH: "1" },
      signal,
      // Keep undecodable paths byte-for-byte for the comparison below.
      encoding: "latin1",
      maxBuffer: Infinity,
    },
  ).catch((error) => {
    if (error.code === 1) return { stdout: "" }; // No entries.
    throw error;
  });
  const fields = stdout.split("\0");
  const expected = Buffer.from(checkout).toString("latin1");
  // Only grants after the last empty entry are effective.
  for (let i = fields.length - 3; i >= 0; i -= 2) {
    if (!["system", "global", "command"].includes(fields[i]!)) continue;
    const path = fields[i + 1]!.replaceAll(sep, "/");
    if (!path) break;
    if (path === expected || path === expected + "/") return checkout;
  }
  return "";
}
