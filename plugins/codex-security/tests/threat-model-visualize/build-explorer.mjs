import {execFileSync} from 'node:child_process';
import {writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';

const skill = fileURLToPath(new URL('../../skills/threat-model-visualize/', import.meta.url));

export function buildExplorer(work, {model, assessment}, directory = skill) {
  const input = join(work, 'model.json');
  const source = join(work, 'assessment.md');
  const output = join(work, 'explorer.html');
  writeFileSync(input, JSON.stringify(model));
  writeFileSync(source, assessment);
  const python = process.env.PYTHON || (process.platform === 'win32' ? 'python' : 'python3');
  execFileSync(python, [
    join(directory, 'scripts/build_explorer.py'), input, '--assessment', source, '--output', output,
  ]);
  return output;
}
