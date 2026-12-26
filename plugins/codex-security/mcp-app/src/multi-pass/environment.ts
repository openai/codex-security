/** These credentials are consumed by the host, never by child processes. */
export function isHostCredential(name: string): boolean {
  const key = name.toUpperCase();
  return (
    key === "CODEX_SECURITY_EMBEDDINGS_API_KEY" ||
    key === "HACKERONE_API_USERNAME" ||
    key === "HACKERONE_API_TOKEN" ||
    key === "TENZAI_SERVICE_ACCOUNT_TOKEN"
  );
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
  return Object.fromEntries(
    Object.entries(environment).filter(
      (entry): entry is [string, string] =>
        entry[1] !== undefined && !isHostCredential(entry[0]),
    ),
  );
}

const MODEL_CREDENTIAL_VARIABLES = new Set([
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
  "MARTLLM_API_KEY",
  "MORSE_API_KEY",
  // Existing installations may still export the retired provider's key.
  "CHEAPER_INFERENCE_API_KEY",
  "HF_TOKEN",
]);

/** Local helpers and repository Git commands do not need model access. */
export function localToolEnvironment(environment: Readonly<NodeJS.ProcessEnv>) {
  const child = definedEnvironment(environment);
  for (const name of Object.keys(child)) {
    if (MODEL_CREDENTIAL_VARIABLES.has(name.toUpperCase())) delete child[name];
  }
  return child;
}
