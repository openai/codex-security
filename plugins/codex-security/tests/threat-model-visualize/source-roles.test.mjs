import test from 'node:test';
import assert from 'node:assert/strict';
import roles from '../../skills/threat-model-visualize/assets/source-roles.js';

const normal = {node:'browser', kind:'authorized-user'};
const attacker = {id:'attacker', node:'browser', kind:'adversary', authority:'Valid session'};
const worker = {id:'worker', node:'worker', kind:'compromised-component', routeIds:['internal']};
const model = {participants:[normal]};

test('only the selected origin changes a node role, within its documented routes', () => {
  const scenario = {
    routes:[{id:'public'}, {id:'internal'}], sourceMode:'alternatives', sources:[attacker,worker],
  };
  const external = roles.resolve(model, scenario, 'public', 'worker');
  assert.deepEqual(external.allSources, [attacker]);
  assert.equal(external.selected.id, 'attacker');
  assert.equal(external.nodes.get('browser').kind, 'adversary');
  assert.equal(external.nodes.has('worker'), false);

  const internal = roles.resolve(model, scenario, 'internal', 'worker');
  assert.deepEqual(internal.allSources, [attacker,worker]);
  assert.deepEqual(internal.sources, [worker]);
  assert.equal(internal.nodes.get('browser').kind, 'authorized-user');
  assert.equal(internal.nodes.get('worker').kind, 'compromised-component');

  const overview = roles.resolve(model, null);
  assert.equal(overview.nodes.get('browser').kind, 'authorized-user');
  assert.equal(overview.nodes.has('worker'), false);
});

test('unmapped actors remain inspectable without painting a listener', () => {
  const source = {...attacker, node:null};
  const result = roles.resolve({}, {sources:[source]});
  assert.deepEqual(result.sources, [source]);
  assert.equal(result.nodes.size, 0);
});

test('source overrides replace each dimension independently, including empty arrays', () => {
  const scenario = {
    affectedNodes:['legacy'], affectedEdges:['shared'], sourceMode:'alternatives',
    sources:[{...attacker, relatedNodes:['helper'], relatedEdges:[]}, {...attacker, id:'b', relatedNodes:[]}],
  };
  const first = roles.resolve(model, scenario);
  assert.deepEqual(first.relatedNodes, ['helper']);
  assert.deepEqual(first.relatedEdges, []);
  const second = roles.resolve(model, scenario, null, 'b');
  assert.deepEqual(second.relatedNodes, []);
  assert.deepEqual(second.relatedEdges, ['shared']);
  assert.deepEqual(scenario.affectedNodes, ['legacy']);
});
