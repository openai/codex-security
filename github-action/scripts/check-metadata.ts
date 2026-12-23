import { readFile } from 'node:fs/promises';
import assert from 'node:assert/strict';
import { parse } from 'yaml';
import { parseInputs } from '../src/inputs.ts';
import { OUTPUT_NAMES } from '../src/main.ts';
const metadata = parse(await readFile(new URL('../../action.yml', import.meta.url), 'utf8'));
assert.deepEqual(Object.keys(metadata.outputs).sort(), [...OUTPUT_NAMES].sort(), 'action.yml outputs must match implementation');
assert.equal(metadata.runs.using, 'node24');
assert.equal(metadata.runs.main, 'github-action/dist/index.cjs');
assert.equal(metadata.runs.post, 'github-action/dist/post.cjs');
assert.equal(metadata.runs['post-if'], 'always()');
const inputNames = new Set<string>();
const parseWithMetadata = (overrides: Record<string, string> = {}) => parseInputs(name => {
  inputNames.add(name);
  return overrides[name] ?? String(metadata.inputs[name]?.default ?? '').replace('${{ github.workspace }}', '/checkout');
}, '/checkout');
const defaults = parseWithMetadata();
assert.equal(defaults.failOnSeverity, 'none');
assert.equal(defaults.scope, 'repository');
assert.equal(defaults.uploadArtifacts, false);
assert.equal(defaults.verbose, true);
assert.equal(defaults.provider, 'openai');
assert.equal(defaults.model, 'gpt-5.6-sol');
for (const provider of ['amazon-bedrock', 'openrouter', 'fireworks']) {
  const inputs = parseWithMetadata({provider});
  assert.equal(inputs.model, '', 'Non-OpenAI providers must not inherit an OpenAI model default');
}
assert.equal(parseWithMetadata({mode:'deep', 'cyber-access-program':'standard'}).cyberAccessProgram, 'standard');
assert.deepEqual([...inputNames].sort(), Object.keys(metadata.inputs).sort(), 'action.yml inputs must match the parser');
for (const group of [metadata.inputs, metadata.outputs]) for (const value of Object.values(group) as {description: string}[]) assert.ok(value.description);
const guide = new URL('../README.md', import.meta.url);
const readme = await readFile(guide, 'utf8');
const workflows = Array.from(readme.matchAll(/```yaml\n([\s\S]*?)\n```/g), match => parse(match[1]!)).filter(example => example?.jobs);
assert.equal(workflows.length, 2, 'README must include complete PR and repository workflows');
const bedrock = 'examples/bedrock.yml';
assert.ok(readme.includes(`](${bedrock})`), 'README must link to the complete Bedrock workflow');
workflows.push(parse(await readFile(new URL(bedrock, guide), 'utf8')));
for (const example of workflows) {
  for (const job of Object.values(example.jobs) as {steps: {uses?: string; with?: Record<string,unknown>}[]}[]) {
    for (const step of job.steps) {
      if (step.uses?.startsWith('openai/codex-security@')) {
        for (const key of Object.keys(step.with ?? {})) assert.ok(Object.hasOwn(metadata.inputs, key), `Workflow example uses unknown input ${key}`);
      } else if (step.uses) assert.match(step.uses, /@[a-f0-9]{40}$/, 'Example dependency must use a full commit SHA');
    }
  }
}
console.log('Action metadata and implementation contract agree.');
