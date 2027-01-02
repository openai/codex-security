import { startResponsesCompatProxy } from "../../src/responses-compat-proxy.js";

const [, , target, proxy, cert] = process.argv;
const adapter = await startResponsesCompatProxy(target!, {
  HTTPS_PROXY: proxy,
  CODEX_CA_CERTIFICATE: cert,
});
try {
  const result = await fetch(adapter.baseUrl + "/responses", {
    method: "POST",
    headers: { "x-codex-security-adapter-token": adapter.token },
    body: "{}",
  });
  await result.text();
  console.log(result.status);
} finally {
  await adapter.close();
}
