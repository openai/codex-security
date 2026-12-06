import test from 'node:test';
import assert from 'node:assert/strict';
import { parseInputs, scanArguments } from '../src/inputs.ts';

const parse = (values: Record<string, string> = {}) => parseInputs(key => values[key] ?? '', '/checkout');
const argsFor = (values: Record<string, string>) => scanArguments(parse(values), {repository:'/checkout'}, '/results');

test('defaults request a verbose, report-only repository scan', () => {
  const input = parse();
  assert.equal(input.repository, '/checkout');
  assert.equal(input.scope, 'repository');
  assert.equal(input.summary, true);
  assert.equal(input.useRunnerNpmConfig, false);
  assert.equal(input.annotations, true);
  assert.equal(input.uploadArtifacts, false);
  assert.equal(input.artifactName, 'codex-security');
  assert.equal(input.retentionDays, 7);
  const args = argsFor({effort:'  ', 'cyber-access-program':'  '});
  assert.equal(args[args.indexOf('--mode') + 1], 'standard');
  assert.ok(args.includes('--model=gpt-5.6-sol'));
  assert.ok(args.includes('--effort=xhigh'));
  assert.ok(args.includes('--verbose'));
  for (const option of ['--dry-run', '--max-cost', '--max-time', '--fail-on-severity', '--cyber-access-program'])
    assert.ok(!args.includes(option), option);
  assert.ok(!argsFor({verbose:'false'}).includes('--verbose'));
});

test('provider and dry-run select authentication independently', () => {
  for (const [provider, dryRun, auth] of [
    ['openrouter', 'false', 'api-key'],
    ['amazon-bedrock', 'false', 'auto'],
    ['fireworks', 'true', 'auto'],
  ]) {
    const args = argsFor({provider, 'dry-run':dryRun, model:'  '});
    assert.equal(args[args.indexOf('--provider') + 1], provider);
    assert.equal(args[args.indexOf('--auth') + 1], auth);
    assert.equal(args.includes('--dry-run'), dryRun === 'true');
    assert.ok(!args.some(arg => arg.startsWith('--model')), 'Leave missing model validation to the CLI');
  }
  assert.throws(() => parse({provider:'unsupported'}), /provider must be one of/);
});

test('model and effort accept arbitrary strings without introducing CLI options', () => {
  const args = argsFor({model:'--plugin-path=synthetic', effort:'--help'});
  assert.ok(args.includes('--model=--plugin-path=synthetic'));
  assert.ok(args.includes('--effort=--help'));
  assert.ok(!args.includes('--plugin-path=synthetic'));
  assert.ok(!args.includes('--help'));
  assert.ok(argsFor({mode:'deep', effort:'future-effort'}).includes('--effort=future-effort'));
});

test('explicit Cyber access selections reach the CLI in both scan modes', () => {
  for (const mode of ['standard', 'deep']) {
    for (const program of ['standard', 'daybreak_blue', 'daybreak_red']) {
      const args = argsFor({mode, 'cyber-access-program':program});
      assert.equal(args[args.indexOf('--cyber-access-program') + 1], program, mode);
    }
  }
  assert.throws(() => parse({'cyber-access-program':'unsupported'}), /cyber-access-program must be one of/);
});

test('Deep scans convert an explicit discovery budget from hours to minutes', () => {
  const args = argsFor({mode:'deep', 'max-time-hours':'1.5'});
  assert.equal(args[args.indexOf('--mode') + 1], 'deep');
  assert.equal(args[args.indexOf('--max-time') + 1], '90');
  assert.ok(!argsFor({mode:'deep'}).includes('--max-time'));
  assert.throws(() => parse({mode:'thorough'}), /mode must be one of/);
  assert.throws(() => parse({mode:'deep', scope:'diff'}), /mode: deep requires scope: repository/);
  assert.throws(() => parse({'max-time-hours':'1'}), /max-time-hours requires mode: deep/);
  for (const value of ['0', '96.1'])
    assert.throws(() => parse({mode:'deep', 'max-time-hours':value}), /max-time-hours must be/);
  assert.equal(parse({mode:'deep', 'max-time-hours':'96'}).maxTimeHours, 96);
});

test('numeric and boolean inputs enforce their documented types', () => {
  for (const value of ['Infinity','0','10 dollars'])
    assert.throws(() => parse({'max-cost':value}), /max-cost must be/);
  assert.equal(parse({'max-cost':'1e99'}).maxCost, 1e99);
  assert.throws(() => parse({verbose:'TRUE'}), /verbose must be/);
  for (const value of ['0','1.5','91'])
    assert.throws(() => parse({'retention-days':value}), /retention-days must be/);
});

test('path lists preserve literal filenames but reject unsafe locations', () => {
  assert.deepEqual(parse({paths:' leading\r\n  \r\ntrailing \nsrc/[slug]/*?.tsx\n'}).paths,
    [' leading', '  ', 'trailing ', 'src/[slug]/*?.tsx']);
  for (const paths of ['/etc','../other','src/../../other','C:/other','a\\b','\tlab\t','x\u0000','x\u001b'])
    assert.throws(() => parse({paths}), /repository-relative/);
});

test('paths normalize and deduplicate without expanding home directories or becoming options', () => {
  const args = argsFor({paths:'./--help\n--help\n./lib//./my folder/\n./\n.\n./~/example.ts\n~\nmodule:handler.ts'});
  assert.deepEqual(args.filter(arg => arg.startsWith('--path')), [
    '--path=./--help', '--path=./lib/my folder', '--path=./.', '--path=./~/example.ts', '--path=./~', '--path=./module:handler.ts',
  ]);
  assert.ok(!args.includes('--help'));
});

test('cost and severity thresholds reach the CLI, enforcement requires a scan', () => {
  const args = argsFor({'max-cost':'1e-2', 'fail-on-severity':'high'});
  assert.equal(args[args.indexOf('--max-cost') + 1], '0.01');
  assert.equal(args[args.indexOf('--fail-on-severity') + 1], 'high');
  assert.throws(() => parse({'dry-run':'true', 'fail-on-severity':'low'}), /dry-run requires fail-on-severity: none/);
});

test('diff arguments use the verified checkout and resolved comparison revisions', () => {
  assert.throws(() => parse({scope:'diff', paths:'src'}), /cannot be combined/);
  assert.throws(() => parse({scope:'working-tree'}), /scope must be one of/);
  assert.throws(() => parse({'diff-base':'HEAD~1'}), /requires scope: diff/);
  const input = parse({repository:'component', scope:'diff', 'diff-base':'main'});
  assert.equal(input.repository, 'component');
  assert.equal(input.diffBase, 'main');
  const args = scanArguments(input, {repository:'/checkout/component', diffBase:'base-sha', diffHead:'head-sha'}, '/results');
  assert.equal(args[1], '/checkout/component');
  assert.equal(args[args.indexOf('--diff') + 1], 'base-sha');
  assert.equal(args[args.indexOf('--head') + 1], 'head-sha');
});
