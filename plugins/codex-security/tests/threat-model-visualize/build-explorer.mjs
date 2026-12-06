import assert from 'node:assert/strict';
import {execFileSync, spawnSync} from 'node:child_process';
import {cpSync, existsSync, readFileSync, writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';

const bundled = fileURLToPath(new URL('../../../../sdk/typescript/_bundled_plugin/', import.meta.url));

export function scopeFixture(assessment = 'Source evidence') {
  const nodes = ['a','b','c'].map((id,i) => ({id, title:id, x:i*200, y:20, w:100, h:60}));
  const edge = {id:'ab', from:'a', to:'b', points:[[100,50],[200,50]], label:'flow', labelX:150, labelY:40};
  const origin = {basis:'scenario-assumption', description:'Initial actor', evidence:['ev']};
  const sender = {...origin, id:'one', node:'a', kind:'adversary', label:'A', authority:'caller'};
  const second = {...origin, id:'two', node:'c', kind:'compromised-component', label:'C', authority:'helper'};
  const sources = [sender, second];
  const control = {
    id:'scoped', title:'Scoped barrier', kind:'existing', sourceIds:['one'], routeIds:['r'], evidence:['ev'],
    effect:{outcome:'blocks', basis:'declared', step:1, edge:'ab', label:'Denied', reason:'Role denied',
      conditions:'Identity established', residual:'Other callers', marker:{at:.5, x:20, y:120, w:180}},
  };
  const step = {edge:'ab', from:'a', to:'b', title:'Call'};
  const path = {id:'r', label:'Response flow', edges:['ab'], evidence:['ev']};
  const other = {id:'other', label:'Other flow', edges:['ab'], evidence:['ev']};
  const routed = {
    id:'routed', title:'Routed', status:'Hypothesis', sourceMode:'alternatives', sources, focusNodes:[],
    steps:[step], controls:[control], routes:[path,other],
  };
  const unordered = {
    id:'unordered', title:'Related', status:'Hypothesis', sourceMode:'alternatives', steps:[],
    affectedNodes:['a','b'], affectedEdges:['ab'],
    sources:sources.map(source => ({...source, relatedNodes:[source.node], relatedEdges:[]})),
  };
  const evidence = {id:'ev', label:'Source', quote:assessment};
  const model = {title:'Test', brand:'Test', canvas:{width:700, height:400}, nodes, edges:[edge],
    evidence:[evidence], scenarios:[routed,unordered]};
  return {model, assessment, scenario: routed, control, edge, sender, second, path, other, step, evidence};
}

export function addSecondStep(model, scenario) {
  model.edges.push({id:'bc',from:'b',to:'c',points:[[300,50],[400,50]],label:'Later',labelX:350,labelY:40});
  scenario.steps.push({edge:'bc',from:'b',to:'c',title:'Later'});
  scenario.routes.forEach(route=>route.edges.push('bc'));
}

export function explorerInputs(work, {model, assessment}, directory) {
  let plugin = bundled;
  if (directory) {
    plugin = join(work, 'plugin');
    cpSync(join(bundled, 'mcp'), join(plugin, 'mcp'), {recursive: true});
    cpSync(join(directory, 'assets'), join(plugin, 'skills/threat-model-visualize/assets'), {recursive: true});
  }
  const modelPath = join(work, "model's graph.json");
  const assessmentPath = join(work, 'assessment file.md');
  const output = join(work, 'explorer.html');
  const json = '\ufeff' + JSON.stringify(model);
  writeFileSync(modelPath, json);
  writeFileSync(assessmentPath, assessment);
  function run(destination) {
    const node = process.versions.bun ? 'node' : process.execPath;
    const result = spawnSync(node, [
      join(plugin, 'mcp/helpers.mjs'), 'build-explorer', modelPath,
      '--assessment', assessmentPath, '--output', destination,
    ], {cwd: work, encoding: 'utf8'});
    if (result.error) throw result.error;
    assert.equal(readFileSync(modelPath, 'utf8'), json);
    assert.deepEqual(readFileSync(assessmentPath), Buffer.from(assessment));
    return result;
  }
  function build(warnings, destination = output) {
    const {status, stdout, stderr} = run(destination);
    assert.equal(status, 0, stderr);
    assert.equal(stderr, '');
    if (warnings) {
      const summary = `Built ${destination} (${model.nodes.length} nodes, ${model.scenarios.length} scenarios)`;
      assert.deepEqual(stdout.trimEnd().split(/\r?\n/), [summary, ...warnings.map(w => 'Connector warning: ' + w)]);
    }
    return destination;
  }
  function fail(message, destination = output) {
    const contents = () => existsSync(destination) ? readFileSync(destination) : undefined;
    const previous = contents();
    const {status, stdout, stderr} = run(destination);
    assert.equal(status, 2, stderr);
    assert.equal(stdout, '');
    assert.match(stderr, /^Build error: /);
    assert.ok(stderr.includes(message), stderr);
    assert.deepEqual(contents(), previous);
  }
  return {root: work, modelPath, assessmentPath, output, build, fail};
}

export function buildExplorer(work, fixture, directory) {
  return explorerInputs(work, fixture, directory).build();
}

export function readExplorerScripts(htmlPath) {
  const python = process.env.PYTHON || (process.platform === 'win32' ? 'python' : 'python3');
  const reader = fileURLToPath(new URL('../explorer_scripts.py', import.meta.url));
  return JSON.parse(execFileSync(python, [reader, htmlPath], {encoding:'utf8'}));
}
