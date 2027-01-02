import { environmentEntry } from "./auth.js";
import { errorMessage } from "./errors.js";
import { CLI_NAME } from "./version.js";

/** Read one scheme's proxy and the bypass list from the environment. */
export function environmentProxy(
  environment: NodeJS.ProcessEnv,
  name: "HTTP_PROXY" | "HTTPS_PROXY",
) {
  const setting = (key: string) =>
    environmentEntry(environment, key) ??
    environmentEntry(environment, key.toLowerCase()) ??
    "";
  const proxy = setting(name) || setting("ALL_PROXY");
  const bypass = setting("NO_PROXY");
  return {
    uri:
      proxy && !proxy.includes("://")
        ? `http://${proxy}`
        : proxy.replace(/^socks5h:/i, "socks5:"),
    noProxy: bypass.split(/[,\s]/).includes("*") ? "*" : bypass,
  };
}

/** Node's fetch ignores proxy variables unless NODE_USE_ENV_PROXY is set. */
export async function useEnvironmentProxy(environment: NodeJS.ProcessEnv) {
  if (environment["NODE_USE_ENV_PROXY"] === "1") return;
  const { uri, noProxy } = environmentProxy(environment, "HTTPS_PROXY");
  if (!uri) return;
  const { EnvHttpProxyAgent, setGlobalDispatcher } =
    await import("undici/index.js");
  try {
    setGlobalDispatcher(
      new EnvHttpProxyAgent({ httpProxy: "", httpsProxy: uri, noProxy }),
    );
  } catch (error) {
    // Offline commands still work with a proxy that only other tools support.
    process.stderr.write(
      `${CLI_NAME}: Ignoring the proxy from HTTPS_PROXY or ALL_PROXY: ${errorMessage(error)}\n`,
    );
  }
}
