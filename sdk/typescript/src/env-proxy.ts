import { globalAgent } from "node:http";
import { isIP } from "node:net";
import { asRecord } from "./record.js";
import { environmentEntry } from "./auth.js";
import { errorMessage } from "./errors.js";
import { CLI_NAME } from "./version.js";

function setting(environment: NodeJS.ProcessEnv, key: string) {
  return (
    environmentEntry(environment, key) ??
    environmentEntry(environment, key.toLowerCase()) ??
    ""
  );
}

function proxyUrl(environment: NodeJS.ProcessEnv, secure: boolean) {
  return (
    setting(environment, secure ? "HTTPS_PROXY" : "HTTP_PROXY") ||
    setting(environment, "ALL_PROXY")
  );
}

export async function environmentProxy(
  environment: NodeJS.ProcessEnv,
  secure: boolean,
  trust?: { ca: string[] },
) {
  const { EnvHttpProxyAgent, Pool, buildConnector } =
    await import("undici/index.js");
  const proxy = proxyUrl(environment, secure);
  const uri =
    proxy && !proxy.includes("://")
      ? `http://${proxy}`
      : proxy.replace(/^socks5h:/i, "socks5:");
  const noProxy = setting(environment, "NO_PROXY");
  // Empty values keep Undici from inheriting another scan's process settings.
  return new EnvHttpProxyAgent({
    httpProxy: secure ? "" : uri,
    httpsProxy: secure ? uri : "",
    noProxy,
    ...(trust && { connect: trust, requestTls: trust }),
    // Setting proxyTls also enables TLS on plain SOCKS proxies.
    clientFactory(origin, options) {
      if (origin.protocol !== "https:") return new Pool(origin, options);
      const connect = buildConnector(trust ?? {});
      return new Pool(origin, {
        connect(options, callback) {
          // Undici forces the proxy host into SNI. Keep the IP for SAN verification only.
          if (isIP(options.hostname)) delete options.servername;
          connect(options, callback);
        },
      });
    },
  });
}

export async function useEnvironmentProxy() {
  if (!proxyUrl(process.env, true)) return;
  // Node sets proxyEnv for both NODE_USE_ENV_PROXY and --use-env-proxy
  // (including NODE_OPTIONS). Keep its HTTP and HTTPS routing together.
  if ("options" in globalAgent && asRecord(globalAgent.options)?.["proxyEnv"])
    return;
  const { setGlobalDispatcher } = await import("undici/index.js");
  try {
    setGlobalDispatcher(await environmentProxy(process.env, true));
  } catch (error) {
    // Offline commands still work with a proxy that only other tools support.
    process.stderr.write(
      `${CLI_NAME}: Ignoring the proxy from HTTPS_PROXY or ALL_PROXY: ${errorMessage(error)}\n`,
    );
  }
}
