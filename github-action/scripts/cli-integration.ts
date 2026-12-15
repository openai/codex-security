// Exercise the locked CLI or an installed release candidate with synthetic local requests only.
import assert from 'node:assert/strict';
import { execFile, execFileSync, spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { copyFile, mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { createServer, type IncomingHttpHeaders } from 'node:http';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { parse as parseYaml } from 'yaml';
import { parseInputs, scanArguments } from '../src/inputs.ts';
import { analyzeResults } from '../src/results.ts';
import { captureRunnerPath, checkPython, checkSandbox, resolveTool, runtimeEnvironment, scanCredentials, SandboxUnavailableError, writeRuntimeLauncher } from '../src/runtime.ts';
import { initGitFixture } from '../tests/fixtures.ts';
import runtimeManifest from '../runtime/package.json' with { type: 'json' };

const [candidatePackage, candidateVersion] = process.argv.slice(2);
assert.ok(process.argv.length === 2 || process.argv.length === 4,
  'Expected no arguments, or an installed CLI package directory and version');
const cliPackage = candidatePackage === undefined
  ? resolve(import.meta.dirname, '../runtime/node_modules/@openai/codex-security')
  : resolve(candidatePackage);
const installed = JSON.parse(await readFile(join(cliPackage, 'package.json'), 'utf8'));
assert.equal(installed.name, '@openai/codex-security');
assert.equal(installed.version, candidateVersion ?? runtimeManifest.dependencies['@openai/codex-security']);
const cli = join(cliPackage, 'bin/codex-security.mjs');
const root = await mkdtemp(join(await realpath(tmpdir()), 'codex-action-cli-test-'));
try {
  const repository = join(root, 'repository');
  const home = join(root, 'home');
  // Preserve the runner-selected virtualenv through Action preflight and the
  // pinned CLI's resolver, which otherwise canonicalizes explicit Python paths.
  const python = await resolveTool('python3');
  const venv = join(root, 'venv');
  execFileSync(python, ['-m', 'venv', '--without-pip', venv], {stdio:['ignore','pipe','pipe']});
  const venvPython = join(venv, 'bin', 'python3');
  const runnerPath = captureRunnerPath(['venv/bin', '', process.env.PATH ?? '/usr/bin:/bin'].join(delimiter), root);
  assert.equal(await resolveTool('python3', runnerPath), venvPython);
  const libraryPath = (process.env.LD_LIBRARY_PATH === undefined ? '' : process.env.LD_LIBRARY_PATH + ':') + join(root, "loader 'quoted' $literal");
  await mkdir(join(root, 'bin'));
  await mkdir(join(root, 'tmp'));
  const pythonLauncher = join(root, 'bin', 'python3');
  await writeRuntimeLauncher(pythonLauncher, venvPython, 'LD_LIBRARY_PATH', libraryPath);
  const nodeLauncher = join(root, 'bin', 'node');
  await writeRuntimeLauncher(nodeLauncher, process.execPath, 'RUNNER_TRACKING_ID', 'synthetic-cli-job');
  function runtimePaths(home: string) {
    return {root, home, codexHome: join(home, '.codex'), stateDirectory: join(home, 'state'),
      runnerPath, runnerTrackingId: 'synthetic-cli-job', runnerLibraryPath: libraryPath};
  }
  const runtime = runtimePaths(home);
  const env = runtimeEnvironment(runtime);
  const stripped = {...env, LD_LIBRARY_PATH: undefined};
  await mkdir(runtime.codexHome, {recursive: true, mode: 0o700});
  const git = await initGitFixture(repository);
  await writeFile(join(repository, 'example.ts'), 'export const example = 1;\n');
  git('add', '.');
  git('commit', '-m', 'Base');
  const diffBase = git('rev-parse', 'HEAD');

  // Exercise literal paths and keep a high-severity mock finding in the selected scope.
  const literalFiles = ['--help', 'src/[slug]/page.tsx', 'src/star*file.ts', 'src/question?file.ts',
    '~/example.ts', 'module:handler.ts', ' leading.ts', 'trailing.ts ', '  ', 'mock/path-traversal.ts'];
  const decoys = ['src/s/page.tsx', 'src/starOtherfile.ts', 'src/questionXfile.ts', 'leading.ts', 'trailing.ts'];
  for (const file of [...literalFiles, ...decoys]) {
    await mkdir(join(repository, dirname(file)), {recursive: true});
    await writeFile(join(repository, file), 'export const synthetic = 1;\n');
  }
  git('add', '.');
  git('commit', '-m', 'Literal paths');
  const diffHead = git('rev-parse', 'HEAD');
  const scopes = ['--help', 'src/[slug]', ...literalFiles.slice(2)];
  const paths = scopes.join('\n');

  type Values = Record<string, string>;
  function scan(values: Values, output: string) {
    const inputs = parseInputs(name => values[name] ?? '', repository);
    const target = inputs.scope === 'diff' ? {repository, diffBase, diffHead} : {repository};
    return scanArguments(inputs, target, output);
  }
  function run(args: string[], exitCode = 0, environment: NodeJS.ProcessEnv = env) {
    const child = spawnSync(process.execPath, [cli, ...args], {
      cwd: repository, env: environment, encoding: 'utf8', timeout: 120_000, maxBuffer: 8 * 1024 * 1024,
    });
    if (child.error) throw child.error;
    assert.equal(child.status, exitCode, child.stderr + child.stdout);
    return child.stdout;
  }

  // Native SARIF and a manual export must both survive publication preparation.
  for (const [policy, exitCode] of [['none', 0], ['high', 1]] as const) {
    const resultsDirectory = join(root, policy);
    const values: Values = {'fail-on-severity': policy};
    if (policy === 'high') Object.assign(values, {paths, 'cyber-access-program': 'standard'});
    const stdout = run([...scan(values, resultsDirectory), '--mock'], exitCode);
    const report = JSON.parse(stdout);
    assert.equal(report.turn.mock, true);
    assert.equal(report.sarifPath, join(resultsDirectory, 'exports/results.sarif'));
    if (policy === 'high') {
      assert.deepEqual(report.manifest.scan.scope.includePaths, scopes);
      await rm(report.sarifPath);
      run(['export', resultsDirectory, '--export-format', 'sarif', '--source-root', repository, '--output', report.sarifPath]);
    }
    const result = await analyzeResults({stdout, resultsDirectory, exitCode, publishable: true, scannedSha: diffHead});
    assert.equal(result.scanStatus, 'completed', result.errors.join('\n'));
    assert.equal(result.policyStatus, policy === 'none' ? 'passed' : 'failed');
    assert.equal(result.reportStatus, 'ready');
    assert.equal(result.sarifUploadReady, true);
    const sarif = JSON.parse(await readFile(result.paths.sarifPath, 'utf8'));
    const findings = report.findings.findings;
    const ids = findings.map((f: any) => [f.occurrenceId, f.ruleId]);
    assert.ok(ids.length && ids.flat().every((id: unknown) => typeof id === 'string' && id.length));
    assert.deepEqual(sarif.runs.flatMap((run: any) => run.results.map((r: any) =>
      [r.properties?.occurrenceId, r.ruleId])).sort(), ids.sort());
    assert.ok(sarif.runs.every((run: any) => run.automationDetails === undefined));
    assert.deepEqual(result.findings.map(f => [f.title, f.severity]), findings.map((f: any) => [f.title, f.severity.level]));
    assert.equal(result.estimatedCost, 0);
    assert.equal(result.estimatedCostRange?.min, 0);
    assert.equal(result.estimatedCostRange?.max, 0);
    assert.deepEqual(result.usage, {input_tokens: 0, cached_input_tokens: 0, output_tokens: 0});
  }

  function dryRun(values: Values, environment?: NodeJS.ProcessEnv) {
    const args = scan({...values, 'fail-on-severity': 'none', 'dry-run': 'true'}, join(root, 'preflight'));
    const result = JSON.parse(run(args, 0, environment));
    assert.equal(result.dryRun, true);
    return result;
  }
  async function example(name: string, overrides: Values, environment?: NodeJS.ProcessEnv) {
    const file = resolve(import.meta.dirname, '../examples', name + '.yml');
    const workflow = parseYaml(await readFile(file, 'utf8'));
    const values = workflow.jobs.security.steps.find((s: {id?: string}) => s.id === 'security').with;
    const production = parseInputs(key => values[key] ?? '', repository);
    assert.equal(production.dryRun, false);
    const result = dryRun({...values, ...overrides}, environment);
    assert.equal(result.maxCostUsd, production.maxCost);
    assert.equal(result.model, production.model);
    assert.equal(result.reasoningEffort, production.effort);
    return result;
  }
  const diff = await example('pull-request', {'cyber-access-program': 'daybreak_red'});
  assert.equal(diff.mode, 'standard');
  assert.equal(diff.target.base, diffBase);
  assert.equal(diff.target.head, diffHead);
  git('commit', '--allow-empty', '-m', 'Checkout advances past requested diff');
  const stale = scan({scope: 'diff', 'dry-run': 'true'}, join(root, 'stale'));
  const {message} = JSON.parse(run(stale, 2));
  assert.ok(message.includes(diffHead) && message.includes(git('rev-parse', 'HEAD')), message);
  for (const [provider, mode] of [['amazon-bedrock', 'deep'], ['openrouter', 'standard'], ['fireworks', 'deep']]) {
    const result = dryRun({provider, mode, model: 'synthetic/model', effort: 'medium'});
    assert.equal(result.mode, mode);
    assert.equal(result.model, 'synthetic/model');
    assert.equal(result.reasoningEffort, 'medium');
    assert.equal(result.modelProvider, provider);
    if (provider === 'amazon-bedrock') assert.equal(result.authentication.method, 'aws_credentials');
  }
  const missing = run(scan({provider: 'openrouter', 'dry-run': 'true'}, join(root, 'missing-model')), 2);
  assert.match(missing, /--model is required when using --provider openrouter/);

  // Exercise Action arguments through the installed CLI and native request serializer.
  // A terminal fixture error stops each scan before any model output or tool execution.
  const requests: Array<{headers: IncomingHttpHeaders; body: any}> = [];
  const server = createServer(async (request, response) => {
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(chunk);
    if (request.method === 'POST' && request.url?.endsWith('/responses')) {
      requests.push({headers:request.headers, body:JSON.parse(Buffer.concat(chunks).toString())});
      response.writeHead(400, {'content-type':'application/json'});
      response.end(JSON.stringify({error:{message:'Synthetic attribution fixture', type:'invalid_request_error'}}));
    } else {
      // Tell native WebSocket negotiation to fall back to HTTP.
      response.writeHead(request.url?.endsWith('/responses') ? 426 : 200, {'content-type':'application/json'});
      response.end('{"models":[]}');
    }
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const address = server.address();
    assert.ok(address && typeof address !== 'string');
    const endpoint = `http://127.0.0.1:${address.port}`;
    for (const provider of ['openai', 'amazon-bedrock'] as const) {
      requests.length = 0;
      const paths = runtimePaths(join(root, 'home-' + provider));
      await mkdir(paths.codexHome, {recursive: true, mode: 0o700});
      const credentials = scanCredentials(provider, {
        OPENAI_API_KEY: 'synthetic-openai', CODEX_API_KEY: 'synthetic-fallback',
        AWS_BEARER_TOKEN_BEDROCK: 'synthetic-amazon-bedrock', AWS_REGION: 'us-east-1',
      });
      const args = scan({provider, model: 'gpt-5.6-sol', verbose: 'false'}, join(root, provider));
      for (const override of [
        provider === 'openai' ? `openai_base_url="${endpoint}/v1"`
          : `model_providers.amazon-bedrock.base_url="${endpoint}/v1"`,
        `chatgpt_base_url="${endpoint}"`, 'features.enable_request_compression=false',
        'otel.exporter="none"', 'otel.metrics_exporter="none"', 'otel.trace_exporter="none"',
      ]) args.push('--codex', override);
      const failure = await promisify(execFile)(process.execPath, [cli, ...args], {
        cwd:repository, timeout:120_000, maxBuffer:8 * 1024 * 1024,
        env: {...runtimeEnvironment(paths, credentials),
          HTTP_PROXY: endpoint, HTTPS_PROXY: endpoint, ALL_PROXY: endpoint, NO_PROXY: '127.0.0.1'},
      }).then(() => assert.fail('The synthetic request must fail'), error => error);
      assert.equal(failure.code, 2, failure.stderr);
      assert.equal(requests.length, 1, failure.stderr);
      const request = requests[0];
      assert.equal(request.headers.authorization, 'Bearer synthetic-' + provider);
      for (const metadata of [
        JSON.parse(String(request.headers['x-codex-turn-metadata'])),
        JSON.parse(request.body.client_metadata['x-codex-turn-metadata']),
      ]) {
        assert.equal(metadata.codex_security_integration, 'github_action');
        assert.equal(metadata.codex_security_provider, provider);
        assert.equal(metadata.analytics_enabled, false);
        assert.equal(metadata.thread_source, 'security_scan');
      }
    }
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }

  const shadowBin = join(repository, 'bin');
  await mkdir(shadowBin);
  await writeFile(join(shadowBin, 'bwrap'), '#!/bin/sh\n: > "$0.ran"\nexit 70\n', {mode:0o755});
  const probeEnv = {...env, CODEX_HOME:join(root, 'probe-home')};
  await checkSandbox(process.execPath, cli, {repository, provider:'openrouter', model:'example/model'}, {
    ...probeEnv, PATH:shadowBin + delimiter + env.PATH,
  });
  await assert.rejects(checkSandbox(process.execPath, cli, {repository, provider:'openrouter', model:''}, probeEnv),
    error => error instanceof Error && !(error instanceof SandboxUnavailableError) && /model/i.test(error.message));
  await assert.rejects(readFile(join(shadowBin, 'bwrap.ran')), {code:'ENOENT'});
  await rm(shadowBin, {recursive:true});
  // Use the published MCP launcher and its actual allowlist without a model turn.
  // The synthetic server reports its marker and one actual Node child's marker.
  const mcpConfig = JSON.parse(await readFile(join(cliPackage, '_bundled_plugin/.mcp.json'), 'utf8')).mcpServers['codex-security'];
  const mcpFixture = join(root, 'synthetic-plugin');
  await mkdir(join(mcpFixture, 'scripts'), {recursive:true});
  await mkdir(join(mcpFixture, 'mcp'));
  const mcpLauncher = join(mcpFixture, mcpConfig.command);
  await copyFile(join(cliPackage, '_bundled_plugin', mcpConfig.command), mcpLauncher);
  await writeFile(join(mcpFixture, 'mcp/server.mjs'), `
    import { execFileSync } from 'node:child_process';
    console.log(JSON.stringify({tracking:process.env.RUNNER_TRACKING_ID,
      child:execFileSync(process.execPath, ['-e', 'process.stdout.write(process.env.RUNNER_TRACKING_ID)'], {encoding:'utf8'})}));
  `);
  const mcpEnv = Object.fromEntries([...mcpConfig.env_vars, 'PATH', 'HOME'].map(name => [name, env[name]]));
  assert.equal(mcpEnv.RUNNER_TRACKING_ID, undefined);
  assert.equal(mcpEnv.LD_LIBRARY_PATH, undefined);
  assert.equal(mcpEnv.CODEX_MCP_NODE_PATH, nodeLauncher);
  const mcpResult = JSON.parse(execFileSync(mcpLauncher, mcpConfig.args, {cwd:repository, env:mcpEnv, encoding:'utf8'}));
  assert.deepEqual(mcpResult, {tracking:'synthetic-cli-job', child:'synthetic-cli-job'});
  await checkPython(venvPython, root, env);
  const {resolvePluginPython, resolveCodexCommand} = await import(pathToFileURL(join(cliPackage, 'dist/runtime.js')).href);
  const {command: codex} = resolveCodexCommand(env);
  const selectedPython = await resolvePluginPython({environment: env, protectedRoot: repository});
  assert.equal(selectedPython, pythonLauncher);
  const inspectPython = 'import json,os,sys; print(json.dumps([sys.prefix, os.environ.get("LD_LIBRARY_PATH")]))';
  const pythonDetails = execFileSync(selectedPython, ['-I', '-c', inspectPython], {env: stripped, encoding: 'utf8'});
  assert.deepEqual(JSON.parse(pythonDetails), [venv, libraryPath]);

  const nativeProbe = join(root, 'native-probe');
  const nativeEnv = {...probeEnv, CODEX_CLI_PATH:nativeProbe, PROBE_CODEX:codex};
  const probe = (nodePath = process.execPath) => checkSandbox(nodePath, cli, {repository, provider:'openai', model:''}, nativeEnv);
  await writeFile(nativeProbe, `#!/bin/sh\nexec "$PROBE_CODEX" -c 'model_provider="synthetic-undefined"' "$@"\n`, {mode:0o755});
  await assert.rejects(probe, error => error instanceof Error && !(error instanceof SandboxUnavailableError) && error.message.includes('synthetic-undefined'));
  // Observe both real SDK child boundaries without invoking a sandbox or a model.
  const probeInvocations = join(root, 'probe-invocations.jsonl');
  for (const featuresExit of [0, 19]) {
    await writeFile(probeInvocations, '');
    await writeFile(nativeProbe, `#!${process.execPath}
      const fs = require('node:fs'); const path = require('node:path');
      fs.appendFileSync(${JSON.stringify(probeInvocations)}, JSON.stringify({args:process.argv.slice(2),
        config:fs.readFileSync(path.join(process.env.CODEX_HOME, 'config.toml'), 'utf8')}) + '\\n');
      if (process.argv[2] === 'sandbox') {
        console.error('synthetic sandbox failure sk-example-original'); process.exitCode = 1;
      } else {
        console.log('synthetic configuration stdout'); console.error('synthetic configuration stderr');
        process.exitCode = ${featuresExit};
      }
    `);
    await assert.rejects(probe, error => error instanceof Error
      && (error instanceof SandboxUnavailableError) === (featuresExit === 0)
      && error.message.includes('synthetic sandbox failure sk-example-original')
      && (featuresExit === 0 || (error.message.includes('synthetic configuration stdout')
        && error.message.includes('synthetic configuration stderr') && error.message.includes('exit 19'))));
    const invocations = (await readFile(probeInvocations, 'utf8')).trim().split('\n').map(line => JSON.parse(line));
    assert.deepEqual(invocations.map(call => call.args[0]), ['sandbox', 'features']);
    for (const call of invocations) assert.match(call.config, /\[analytics\]\s+enabled = false/);
  }
  await writeFile(nativeProbe, `#!${process.execPath}\nprocess.on('SIGTERM', () => process.exit(0)); process.kill(process.ppid, 'SIGINT'); setInterval(() => {}, 1000);\n`);
  await assert.rejects(probe(nativeProbe), /sandbox preflight was interrupted/);

  // Exercise filesystem enforcement with the scan and network-disabled Deep
  // worker profiles, using the same pinned Codex and child PATH as the Action.
  const sandboxWorkspace = join(root, 'sandbox-workspace');
  const outsideFile = join(root, 'outside-sandbox-workspace.txt');
  const workspaceFile = join(sandboxWorkspace, 'result.txt');
  await mkdir(sandboxWorkspace);
  await writeFile(outsideFile, 'unchanged');
  for (const [mode, profile] of [
    ['scan', '{filesystem={":root"="read",":workspace_roots"="write"}}'],
    ['worker', '{extends=":read-only",filesystem={":root"="read"},network={enabled=false}}'],
  ] as const) {
    const proof = JSON.parse(execFileSync(codex, [
      'sandbox', '-c', `permissions.integration=${profile}`, '-P', 'integration', '-C', sandboxWorkspace,
      '--', 'node', '--input-type=module', '-e', `
        import assert from 'node:assert/strict';
        import { readFileSync, writeFileSync } from 'node:fs';
        const [source, outside, workspace, mode] = process.argv.slice(1);
        assert.equal(readFileSync(source, 'utf8'), 'export const example = 1;\\n');
        const denied = error => ['EACCES', 'EPERM', 'EROFS'].includes(error.code);
        assert.throws(() => writeFileSync(outside, 'changed'), denied);
        if (mode === 'scan') writeFileSync(workspace, 'scan output');
        else assert.throws(() => writeFileSync(workspace, 'worker output'), denied);
        writeFileSync(1, JSON.stringify({mode, tracking:process.env.RUNNER_TRACKING_ID}));
      `, join(repository, 'example.ts'), outsideFile, workspaceFile, mode,
    ], {cwd:sandboxWorkspace, env:env, encoding:'utf8', timeout:30_000}));
    assert.deepEqual(proof, {mode, tracking:'synthetic-cli-job'});
    assert.equal(await readFile(outsideFile, 'utf8'), 'unchanged');
    assert.equal(await readFile(workspaceFile, 'utf8'), 'scan output');
  }
  const deep = await example('repository', {
    paths, mode: 'deep', 'max-time-hours': '0.25', 'cyber-access-program': 'daybreak_blue',
  }, stripped);
  assert.deepEqual(deep.target.paths, scopes);
  assert.equal(deep.mode, 'deep');
  assert.equal(deep.maxTimeHours, 0.25);
  assert.equal(deep.maxTimeMinutes, 15);

  // Exercise the inventory generator shipped by this CLI with the paths it selected.
  const scopesFile = join(root, 'scopes.json');
  const inventory = join(root, 'source.jsonl');
  await writeFile(scopesFile, JSON.stringify(deep.target.paths));
  const legacy = join(cliPackage, '_bundled_plugin/scripts/generate_rank_input.py');
  const [cmd, script] = existsSync(legacy)
    ? [selectedPython, legacy]
    : [nodeLauncher, join(cliPackage, '_bundled_plugin/mcp/helpers.mjs')];
  execFileSync(cmd, [script, 'make-repo-scope-input', '--repo', repository, '--scopes-file', scopesFile, '--out', inventory],
    {cwd: repository, env: stripped});
  const files = (await readFile(inventory, 'utf8')).trim().split('\n').map(row => JSON.parse(row).path);
  assert.deepEqual(files.sort(), literalFiles.sort());

  // The CLI owns scan validation: an output directory inside the source checkout is forbidden.
  const resultsDirectory = join(repository, 'results');
  const stdout = run([...scan({}, resultsDirectory), '--mock'], 2);
  const cliError = JSON.parse(stdout);
  assert.equal(cliError.status, 'failed');
  const result = await analyzeResults({ stdout, resultsDirectory, exitCode: 2, publishable: true, scannedSha: diffHead });
  assert.equal(result.scanStatus, 'failed');
  assert.equal(result.policyStatus, 'not-evaluated');
  assert.equal(result.sarifUploadReady, false);
  assert.match(cliError.message, /inside .*protected .*root/i);
  assert.equal(existsSync(resultsDirectory), false);
  assert.deepEqual(result.errors, [cliError.message]);
  console.log(`${candidatePackage === undefined ? 'Pinned' : 'Candidate'} CLI ${installed.version}: real JSON results, severity exits, SARIF export, Deep Scan, literal-path and virtualenv preflights, sandbox readiness and filesystem enforcement, MCP runner tracking, request attribution and analytics opt-outs, and failures passed without external model calls.`);
} finally {
  await rm(root, { recursive: true, force: true });
}
