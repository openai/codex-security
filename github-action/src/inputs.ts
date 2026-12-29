import type { Target } from './targets.ts';

export type Inputs = ReturnType<typeof parseInputs>;

export function parseInputs(read: (name: string) => string, workspace: string) {
  const str = (name: string, fallback = '') => read(name).trim() || fallback;
  const choice = <T extends string, D extends T | undefined>(name: string, values: readonly T[], fallback: D): T | D => {
    const value = str(name);
    if (!value) return fallback;
    const match = values.find(option => option === value);
    if (match === undefined) throw new Error(`${name} must be one of: ${values.join(', ')}.`);
    return match;
  };
  const bool = (name: string, fallback: boolean) => choice(name, ['true', 'false'], fallback ? 'true' : 'false') === 'true';
  const num = (name: string, integer: boolean, min = 0, max = Infinity) => {
    const value = str(name);
    if (!value) return undefined;
    const n = Number(value);
    if (!Number.isFinite(n) || (integer && !Number.isSafeInteger(n)) || n < min || n > max) {
      const bounds = min === Number.MIN_VALUE
        ? `a positive number${max < Infinity ? ` no greater than ${max}` : ''}`
        : `${integer ? 'an integer' : 'a number'} between ${min} and ${max}`;
      throw new Error(`${name} must be ${bounds}.`);
    }
    return n;
  };
  const safeRelative = (name: string, value: string) => {
    if (value.startsWith('/') || /^[A-Za-z]:/.test(value) || value.includes('\\') || value.split('/').includes('..') || /[\x00-\x1f\x7f]/.test(value))
      throw new Error(`${name} must contain literal repository-relative paths without '..', backslashes or control characters.`);
    return value;
  };
  // Match the CLI's scope spelling before constructing arguments or checking reports.
  const paths = [...new Set(read('paths').split(/\r?\n/).filter(Boolean).map(v =>
    safeRelative('paths', v).split('/').filter(part => part && part !== '.').join('/') || '.'))];
  const scope = choice('scope', ['repository', 'diff'], 'repository');
  if (scope !== 'repository' && paths.length)
    throw new Error(`paths cannot be combined with scope: ${scope}. Remove paths to scan changes, or use scope: repository to scan selected paths.`);
  const diffBase = str('diff-base') || undefined;
  if (diffBase && scope !== 'diff') throw new Error('diff-base requires scope: diff.');
  const mode = choice('mode', ['standard', 'deep'], 'standard');
  if (mode === 'deep' && scope !== 'repository') throw new Error('mode: deep requires scope: repository.');
  const maxTimeHours = num('max-time-hours', false, Number.MIN_VALUE, 96);
  if (maxTimeHours !== undefined && mode !== 'deep') throw new Error('max-time-hours requires mode: deep.');
  const dryRun = bool('dry-run', false);
  const failOnSeverity = choice('fail-on-severity', ['none','low','medium','high','critical'], 'none');
  if (dryRun && failOnSeverity !== 'none')
    throw new Error('dry-run requires fail-on-severity: none. Configuration validation cannot satisfy a required security review.');
  const provider = choice('provider', ['openai', 'openrouter', 'fireworks', 'amazon-bedrock'], 'openai');
  const model = str('model', provider === 'openai' ? 'gpt-5.6-sol' : '');
  const cyberAccessProgram = choice('cyber-access-program', ['standard', 'daybreak_blue', 'daybreak_red'], undefined);
  return {
    repository: read('repository') || workspace, scope, paths, diffBase, mode, cyberAccessProgram,
    provider, model, effort: str('effort', 'xhigh'),
    maxCost: num('max-cost', false, Number.MIN_VALUE), maxTimeHours, failOnSeverity,
    verbose: bool('verbose', true), dryRun, useRunnerNpmConfig: bool('use-runner-npm-config', false),
    summary: bool('summary', true), annotations: bool('annotations', true),
    uploadArtifacts: bool('upload-artifacts', false), artifactName: str('artifact-name', 'codex-security'), retentionDays: num('retention-days', true, 1, 90) ?? 7,
  };
}

export function scanArguments(inputs: Inputs, target: Pick<Target, 'repository' | 'diffBase' | 'scannedSha'>, resultsDirectory: string): string[] {
  // The pinned CLI checks API-key presence even during local preflight. Its
  // dry-run branch never starts a model session; auto allows keyless preflight
  // with our empty private credential home. Bedrock selects native AWS auth.
  const auth = inputs.dryRun || inputs.provider === 'amazon-bedrock' ? 'auto' : 'api-key';
  const args = ['scan', target.repository, '--auth', auth, '--provider', inputs.provider, '--mode', inputs.mode,
    ...(inputs.model ? [`--model=${inputs.model}`] : []), `--effort=${inputs.effort}`, '--headless',
    '--output-dir', resultsDirectory, '--format', 'json', '--full-output'];
  // Preserve the pinned CLI's sandbox and automatic approval-review defaults.
  // Forcing approval_policy="never" prevents recovery from hosted Linux sandbox errors.
  args.push('--codex', 'analytics.enabled=false',
    '--codex', 'responses_api_metadata.codex_security_integration="github_action"',
    '--codex', `responses_api_metadata.codex_security_provider=${JSON.stringify(inputs.provider)}`);
  // Bind the option value and keep it explicitly relative so the CLI treats
  // leading '-' and '~' as literal repository filenames.
  for (const path of inputs.paths) args.push(`--path=./${path}`);
  if (inputs.cyberAccessProgram) args.push('--cyber-access-program', inputs.cyberAccessProgram);
  if (target.diffBase !== undefined) args.push('--diff', target.diffBase, '--head', target.scannedSha);
  if (inputs.maxCost !== undefined) args.push('--max-cost', String(inputs.maxCost));
  if (inputs.maxTimeHours !== undefined) args.push('--max-time', String(inputs.maxTimeHours * 60));
  if (inputs.failOnSeverity !== 'none') args.push('--fail-on-severity', inputs.failOnSeverity);
  if (inputs.verbose) args.push('--verbose');
  if (inputs.dryRun) args.push('--dry-run');
  return args;
}
