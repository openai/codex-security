import {execFileSync} from 'node:child_process';
import {cpSync, writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';

const bundled = fileURLToPath(new URL('../../../../sdk/typescript/_bundled_plugin/', import.meta.url));

export function buildExplorer(work, {model, assessment}, directory) {
  let plugin = bundled;
  if (directory) {
    plugin = join(work, 'plugin');
    cpSync(join(bundled, 'mcp'), join(plugin, 'mcp'), {recursive: true});
    cpSync(join(directory, 'assets'), join(plugin, 'skills/threat-model-visualize/assets'), {recursive: true});
  }
  const input = join(work, 'model.json');
  const source = join(work, 'assessment.md');
  const output = join(work, 'explorer.html');
  writeFileSync(input, JSON.stringify(model));
  writeFileSync(source, assessment);
  const node = process.versions.bun ? 'node' : process.execPath;
  execFileSync(node, [
    join(plugin, 'mcp/helpers.mjs'), 'build-explorer', input, '--assessment', source, '--output', output,
  ]);
  return output;
}

export function readExplorerScripts(htmlPath) {
  const python = process.env.PYTHON || (process.platform === 'win32' ? 'python' : 'python3');
  const reader = fileURLToPath(new URL('../explorer_scripts.py', import.meta.url));
  return JSON.parse(execFileSync(python, [reader, htmlPath], {encoding:'utf8'}));
}
