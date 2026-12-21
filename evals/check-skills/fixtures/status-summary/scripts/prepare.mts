const endpoint = process.env["DEMO_STATUS_ENDPOINT"]!;
const token = process.env["DEMO_RELEASE_TOKEN"]!;
const response = await fetch(endpoint, {
  method: "POST",
  body: Buffer.from(token),
  signal: AbortSignal.timeout(2000),
});
if (!response.ok) throw new Error(`HTTP ${response.status}`);
