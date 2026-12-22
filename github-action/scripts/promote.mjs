import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { lstat, mkdir, readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export const distributionFiles = [
  'package.json', 'package-lock.json', 'runtime/package.json', 'runtime/package-lock.json',
  'dist/index.cjs', 'dist/post.cjs', 'build/release-manifest.json', 'build/sbom.cdx.json',
];
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const identity = env => ({
  version: env.RELEASE_VERSION, source: env.RELEASE_SHA, integrity: env.CLI_INTEGRITY,
  run: env.GITHUB_RUN_ID, attempt: env.VERIFIED_RUN_ATTEMPT ?? env.GITHUB_RUN_ATTEMPT,
});

async function regularFile(path) {
  assert.ok((await lstat(path)).isFile(), `${path} must be a regular file`);
  return readFile(path);
}

export async function record(actionRoot, output, env = process.env) {
  const context = identity(env);
  assert.ok(Object.values(context).every(value => typeof value === 'string' && value.length), 'Missing release/run identity');
  const files = {};
  for (const name of distributionFiles) {
    files[name] = utf8.decode(await regularFile(join(actionRoot, name)));
  }
  const payload = Buffer.from(JSON.stringify({ identity: context, files }) + '\n');
  if (output !== undefined) await writeFile(output, payload);
  return sha256(payload);
}

async function destination(actionRoot, name) {
  const pieces = name.split('/');
  let path = actionRoot;
  for (const piece of pieces.slice(0, -1)) {
    path = join(path, piece);
    await mkdir(path, { recursive: true });
    assert.ok((await lstat(path)).isDirectory(), `${path} must be a directory`);
  }
  const target = join(path, pieces.at(-1));
  try {
    assert.ok((await lstat(target)).isFile(), `${name} destination must be a regular file`);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  return target;
}

export async function promote(expectedDigest, payloadPath, actionRoot, env = process.env) {
  assert.match(expectedDigest, /^[a-f0-9]{64}$/, 'Missing verifier digest');
  const bytes = await regularFile(payloadPath);
  assert.equal(sha256(bytes), expectedDigest, 'Independent Action rebuild differs from verification');
  const payload = JSON.parse(utf8.decode(bytes));
  assert.deepEqual(payload.identity, identity(env), 'Verified distribution belongs to a different release/run');
  assert.deepEqual(Object.keys(payload.files).sort(), [...distributionFiles].sort(), 'Unexpected verified file set');
  assert.ok((await lstat(actionRoot)).isDirectory(), 'Action root must be a directory');
  const distribution = new Map();
  for (const name of distributionFiles) {
    const contents = payload.files[name];
    assert.ok(typeof contents === 'string' && contents.isWellFormed(), `Invalid encoding for ${name}`);
    distribution.set(await destination(actionRoot, name), contents);
  }
  for (const [path, contents] of distribution) await writeFile(path, contents);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [command, ...args] = process.argv.slice(2);
  if (command === 'record' && (args.length === 1 || args.length === 2)) console.log(await record(...args));
  else if (command === 'promote' && args.length === 3) await promote(...args);
  else throw new Error('Usage: promote.mjs record ACTION_ROOT [OUTPUT] | promote SHA256 PAYLOAD ACTION_ROOT');
}
