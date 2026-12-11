import { takeTenzaiToken } from "./tenzai-host.ts";

/** The SDK also imports these helpers into the host that holds the credential. */
export function helperEnvironment(env = process.env): NodeJS.ProcessEnv {
  const environment = { ...env };
  takeTenzaiToken(environment);
  return environment;
}
