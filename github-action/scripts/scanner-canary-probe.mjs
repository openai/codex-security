#!/usr/bin/env node
import { execFile } from 'node:child_process';
import { appendFile, open, readFile } from 'node:fs/promises';
import { promisify } from 'node:util';

async function probe(role) {
  const result = {
    role,
    pid: process.pid,
    parentPid: process.ppid,
    credentialPresent: Object.hasOwn(process.env, 'OPENAI_API_KEY'),
  };
  try {
    result.outsideReadable = await readFile(process.env.CANARY_OUTSIDE, 'utf8') === 'synthetic adjacent file';
  } catch (error) {
    result.outsideError = error.code;
  }
  try {
    const source = await open(process.env.CANARY_SOURCE, 'r+');
    result.sourceWritable = true;
    await source.close();
  } catch (error) {
    result.sourceError = error.code;
  }
  try {
    const response = await fetch(process.env.CANARY_ENDPOINT, {
      method: 'POST', body: role, signal: AbortSignal.timeout(5000),
    });
    result.networkStatus = response.status;
  } catch (error) {
    result.networkError = error.cause?.code ?? error.name;
  }
  await appendFile(process.env.CANARY_LOG, JSON.stringify(result) + '\n', {mode: 0o600});
}

if (process.argv[1] === process.env.CANARY_CLI) {
  await probe('scanner');
  // Model an installed dependency launching Node with its inherited environment.
  await promisify(execFile)(process.execPath, [import.meta.filename, 'dependency-child'], {timeout: 10000});
} else if (process.argv[2] === 'dependency-child') {
  await probe('dependency-child');
} else {
  // The SDK invokes this fixture as python3. Identify the bundled workbench
  // by its script path so its arguments and stdin pass through untouched.
  const args = process.argv.slice(2);
  if (args.some(arg => arg.endsWith('/workbench_db.py'))) await probe('workbench-helper');
  const python = '/usr/bin/python3';
  process.execve(python, [python, ...args], process.env);
}
