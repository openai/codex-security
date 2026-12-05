import {execFileSync} from 'node:child_process';
import {writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';

const python = process.env.PYTHON || (process.platform === 'win32' ? 'python' : 'python3');
const skill = fileURLToPath(new URL('../../skills/threat-model-visualize/', import.meta.url));

export function buildExplorer(work, {model, assessment}, directory = skill) {
  const input = join(work, 'model.json');
  const source = join(work, 'assessment.md');
  const output = join(work, 'explorer.html');
  writeFileSync(input, JSON.stringify(model));
  writeFileSync(source, assessment);
  execFileSync(python, [
    join(directory, 'scripts/build_explorer.py'), input, '--assessment', source, '--output', output,
  ]);
  return output;
}

export function readExplorerScripts(htmlPath) {
  const reader = fileURLToPath(new URL('../explorer_scripts.py', import.meta.url));
  return JSON.parse(execFileSync(python, [reader, htmlPath], {encoding:'utf8'}));
}
