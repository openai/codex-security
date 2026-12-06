// Only the host's Tenzai HTTP client authenticates with this token.
export const TENZAI_TOKEN_ENV = "TENZAI_SERVICE_ACCOUNT_TOKEN";

export function withoutTenzaiToken<T extends Readonly<NodeJS.ProcessEnv>>(
  source: T,
): T {
  const environment = { ...source };
  for (const name of Object.keys(environment)) {
    if (name.toUpperCase() === TENZAI_TOKEN_ENV) delete environment[name];
  }
  return environment;
}
