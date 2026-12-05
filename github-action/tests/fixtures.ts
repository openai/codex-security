import assert from 'node:assert/strict';
import { once } from 'node:events';
import { cp, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';

export async function temporaryDirectory(t: TestContext, prefix: string): Promise<string> {
  const root = await mkdtemp(join(await realpath(tmpdir()), prefix));
  t.after(() => rm(root, { recursive: true, force: true }));
  return root;
}

export function preserveEnvironment(t: TestContext): void {
  const previous = { ...process.env };
  t.after(() => {
    for (const name of Object.keys(process.env)) if (!Object.hasOwn(previous, name)) delete process.env[name];
    Object.assign(process.env, previous);
  });
}

export async function artifactService(t: TestContext, result: { ok: boolean; signed_upload_url?: string }) {
  const requests: { url?: string; authorization?: string; body: string }[] = [];
  const server = createServer(async (request, response) => {
    let body = '';
    for await (const chunk of request) body += chunk;
    requests.push({ url: request.url, authorization: request.headers.authorization, body });
    response.writeHead(200, { 'Content-Type': 'application/json' });
    response.end(JSON.stringify(result));
  });
  server.listen(0, '127.0.0.1');
  t.after(() => server[Symbol.asyncDispose]());
  await once(server, 'listening');
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const payload = Buffer.from(JSON.stringify({ scp: 'Actions.Results:synthetic-run:synthetic-job' })).toString('base64url');
  const environment = {
    ACTIONS_RESULTS_URL: `http://127.0.0.1:${address.port}`,
    ACTIONS_RUNTIME_TOKEN: `e30.${payload}.synthetic-signature`,
  };
  return { requests, environment };
}

export async function copyCompletedScan(destination: string) {
  await cp(new URL('./fixtures/completed-scan/', import.meta.url), destination, { recursive: true });
  for (const name of ['scan-manifest.json', 'findings.json', 'coverage.json']) {
    await cp(new URL(`../../plugins/codex-security/examples/legacy-completed-scan/${name}`, import.meta.url), join(destination, name));
  }
  const manifestPath = join(destination, 'scan-manifest.json');
  const document = async (name: string) => JSON.parse(await readFile(join(destination, name), 'utf8'));
  const manifest = await document('scan-manifest.json');
  Object.assign(manifest.scan.target, { kind: 'git_revision', revision: 'a'.repeat(40) });
  await writeFile(manifestPath, JSON.stringify(manifest));
  return {
    manifest, findings: await document('findings.json'), coverage: await document('coverage.json'),
    scanDir: destination, sarifPath: join(destination, 'exports/results.sarif'),
  };
}
