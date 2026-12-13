#!/usr/bin/env node
import childProcess, { execFile } from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import { appendFile, open, readFile } from 'node:fs/promises';
import { promisify } from 'node:util';

function errorCode(error) {
  return error.cause?.code ?? error.code ?? error.name;
}

async function openSource() {
  const handle = await open(process.env.CANARY_SOURCE, 'r+');
  await handle.close();
  return 'writable';
}

async function probe(role) {
  const result = {
    role,
    pid: process.pid,
    parentPid: process.ppid,
    credentialNames: Object.keys(process.env).filter(name => process.env[name].includes('synthetic-canary-key')),
    outside: await readFile(process.env.CANARY_OUTSIDE, 'utf8').catch(errorCode),
    source: await openSource().catch(errorCode),
    network: await fetch(`${process.env.CANARY_ENDPOINT}/${role}`, {
      signal: AbortSignal.timeout(5000),
    }).then(response => response.status, errorCode),
  };
  await appendFile(process.env.CANARY_LOG, JSON.stringify(result) + '\n', {mode: 0o600});
}

if (process.argv[1] === process.env.CANARY_CLI) {
  await probe('scanner');
  // Model an installed dependency launching Node with its inherited environment.
  await promisify(execFile)(process.execPath, [import.meta.filename, 'dependency-child'], {timeout: 10000});
  // Preload this probe inside bundled Node helpers. Keep the scanner's
  // chosen executable, child environment, stdin and helper arguments intact.
  const { spawn } = childProcess;
  childProcess.spawn = (command, args, options) => {
    if (command === process.execPath && Array.isArray(args) &&
        args.find(arg => !arg.startsWith('-'))?.endsWith('/mcp/helpers.mjs')) {
      return spawn(command, ['--import', import.meta.url, ...args], options);
    }
    return spawn(command, args, options);
  };
  syncBuiltinESMExports();
} else if (process.argv[1]?.endsWith('/mcp/helpers.mjs')) {
  await probe('workbench-helper');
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
