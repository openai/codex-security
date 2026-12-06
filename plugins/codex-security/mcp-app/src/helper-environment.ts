// Match the SDK's withoutModelCredentials for the standalone plugin.
const MODEL_CREDENTIAL_VARIABLES = new Set([
  "AWS_BEARER_TOKEN_BEDROCK",
  "STANDARD_COMPUTE_API_KEY",
  "OPENAI_API_KEY",
  "CODEX_API_KEY",
  "OPENROUTER_API_KEY",
  "FIREWORKS_API_KEY",
  "CHEAPER_INFERENCE_API_KEY",
  "HF_TOKEN",
  "MINIMAX_API_KEY",
  "OPPER_API_KEY",
  "XAI_API_KEY",
  "MARTLLM_API_KEY",
  "MORSE_API_KEY",
  "GATEWAY_API_KEY",
]);

/** Keep native model credentials out of local helper processes. */
export function helperEnvironment(env = process.env): NodeJS.ProcessEnv {
  return Object.fromEntries(
    Object.entries(env).filter(
      ([name]) => !MODEL_CREDENTIAL_VARIABLES.has(name.toUpperCase()),
    ),
  );
}
