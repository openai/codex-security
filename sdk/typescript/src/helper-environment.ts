// Generated from the plugin mcp-app/src/helper-environment.ts. Run pnpm build.
const MODEL_CREDENTIAL_VARIABLES = new Set([
  "AWS_BEARER_TOKEN_BEDROCK",
  "STANDARD_COMPUTE_API_KEY",
  "OPENAI_API_KEY",
  "CODEX_API_KEY",
  "OPENROUTER_API_KEY",
  "FIREWORKS_API_KEY",
  // Existing installations may still export the retired provider's key.
  "CHEAPER_INFERENCE_API_KEY",
  "HF_TOKEN",
  "MINIMAX_API_KEY",
  "OPPER_API_KEY",
  "XAI_API_KEY",
  "MARTLLM_API_KEY",
  "MORSE_API_KEY",
  "GATEWAY_API_KEY",
]);

/** Local helpers and Git filters inspecting a scan target do not authenticate model requests. */
export function withoutModelCredentials(
  environment: Readonly<NodeJS.ProcessEnv> = process.env,
  declared: string[] = [],
): NodeJS.ProcessEnv {
  const keys = declared.length
    ? new Set([
        ...MODEL_CREDENTIAL_VARIABLES,
        ...declared.map((name) => name.toUpperCase()),
      ])
    : MODEL_CREDENTIAL_VARIABLES;
  return Object.fromEntries(
    Object.entries(environment).filter(
      ([name]) => !keys.has(name.toUpperCase()),
    ),
  );
}
