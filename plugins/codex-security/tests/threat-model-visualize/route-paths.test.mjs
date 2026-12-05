import test from 'node:test';
import assert from 'node:assert/strict';
import RoutePaths from '../../skills/threat-model-visualize/assets/route-paths.js';

function graph(edges) {
  return {edges: edges.map(([id, from, to]) => ({id, from, to}))};
}

const model = graph([
  ['transit','caller','relay'], ['request','relay','gateway'], ['forward','gateway','service'],
  ['call','gateway','policy'], ['sessions','policy','cache'], ['reply','policy','gateway'],
  ['via','policy','relay'], ['back','relay','gateway'], ['write','gateway','store'],
  ['bypass','caller','gateway'], ['independent','caller','policy'],
]);
const main = {id:'main', edges:['transit','request','forward']};
const decision = {edge:'request'};
const prerequisite = {edges:['call'], beforeStep:1};

function atDecision(branches, arrival) {
  const scenario = {steps:[decision], routes:[{...main, branches}]};
  return RoutePaths.resolve(model, scenario, 'main', 0, arrival);
}

test('only documented edges are selected, and focus is separate from transit', () => {
  const scenario = {
    steps:[], focusNodes:['gateway'],
    routes:[main, {id:'secondary', edges:['independent','reply','forward']}],
  };
  const selected = RoutePaths.resolve(model, scenario, 'secondary');
  assert.deepEqual(selected.activeNodes, new Set(['caller','policy','gateway','service']));
  assert.deepEqual(selected.activeEdges, new Set(['independent','reply','forward']));
  assert.deepEqual(selected.focusNodes, new Set(['gateway']));
  assert.equal(RoutePaths.resolve(model, {affectedNodes:['caller','gateway']}, null), null);
});

test('a shared dependency stays visible without marking the denied occurrence reached', () => {
  const branches = [
    {edges:['independent','sessions']},
    {edges:['call','sessions'], beforeStep:1},
  ];
  const result = atDecision(branches, false);
  assert.deepEqual(result.activeNodes, new Set(['caller','relay','policy','cache']));
  assert.deepEqual(result.unreachedNodes, new Set(['gateway','service']));
  assert.deepEqual(result.activeEdges, new Set(['transit','request','independent','sessions']));
  assert.deepEqual(result.unreachedEdges, new Set(['call','forward']));
  assert.deepEqual(result.branchStates.map(state => state.active), [true,false]);
});

test('receipt activates the explicit prerequisite and its dependencies but keeps unrelated work blocked', () => {
  const branches = [{edges:['sessions']}, prerequisite, {edges:['write']}];
  const result = atDecision(branches, true);
  assert.deepEqual(result.activeNodes, new Set(['caller','relay','gateway','policy','cache']));
  assert.deepEqual(result.unreachedEdges, new Set(['forward','write']));
  assert.deepEqual(result.branchStates.map(state => state.active), [true,true,false]);
  const denied = atDecision(branches, false);
  assert.deepEqual(denied.unreachedEdges, new Set(['call','sessions','forward','write']));
});

test('a dependent reply can reach the stopped gateway without permitting its next write', () => {
  const partial = {edges:['reply','write']};
  const result = atDecision([partial, prerequisite], true);
  assert.deepEqual(result.branchStates[0], {branch:partial, active:false, reached:1});
  assert.deepEqual(result.activeEdges, new Set(['transit','request','call','reply']));
  assert.deepEqual(result.unreachedNodes, new Set(['service','store']));

  // An independent path to the policy makes the same reply a second delivery.
  const independent = atDecision([prerequisite, partial, {edges:['independent']}], true);
  assert.equal(independent.branchStates[1].active, true);
  assert.ok(independent.activeEdges.has('write'));
  assert.ok(independent.unreachedEdges.has('forward'));
});

test('a reply through a previously visited relay stays dependent across branch boundaries', () => {
  const write = {edges:['write']};
  for (const branches of [
    [write, {edges:['call','via','back'], beforeStep:1}],
    [write, {edges:['via','back']}, prerequisite],
  ]) {
    const result = atDecision(branches, true);
    assert.ok(result.activeEdges.has('back'));
    assert.deepEqual(result.unreachedEdges, new Set(['forward','write']));
    const independent = atDecision([...branches, {edges:['bypass'], beforeStep:1}], true);
    assert.ok(independent.activeEdges.has('write'));
  }
});

test('an explicitly ordered predecision write remains visible after the reply', () => {
  const result = atDecision([{edges:['call','reply','write'], beforeStep:1}], true);
  assert.deepEqual(result.unreachedEdges, new Set(['forward']));
  assert.ok(result.activeNodes.has('store'));
});

test('branches can depend on later entries in the array', () => {
  for (const timing of [{}, {beforeStep:2}, {afterStep:1}]) {
    const scenario = {
      steps:[{edge:'transit'},decision],
      routes:[{...main, branches:[{edges:['write']}, {edges:['bypass'], ...timing}]}],
    };
    const before = JSON.stringify(scenario);
    const reached = RoutePaths.resolve(model, scenario, 'main', 1);
    assert.deepEqual(reached.unreachedEdges, new Set(['forward']));
    assert.ok(reached.activeNodes.has('store'));
    if (timing.beforeStep || timing.afterStep) {
      const earlier = RoutePaths.resolve(model, scenario, 'main', 0);
      assert.equal(earlier.branchStates[0].active, false);
      assert.ok(earlier.unreachedEdges.has('bypass'));
    }
    assert.equal(JSON.stringify(scenario), before);
  }
});

test('prerequisites and later work belong to a particular visit to the gateway', () => {
  const scenario = {
    steps:[decision, {edge:'reply'}, {edge:'forward'}],
    routes:[{
      id:'loop', edges:['transit','request','call','reply','forward'],
      branches:[{edges:['write'], afterStep:2}, {edges:['authorize'], beforeStep:2}],
    }],
  };
  const loop = {edges:[...model.edges, {id:'authorize',from:'gateway',to:'identity'}]};
  const resolve = (stop, arrival) => RoutePaths.resolve(loop, scenario, 'loop', stop, arrival);
  assert.deepEqual(resolve(0,true).activeEdges, new Set(['transit','request']));
  assert.deepEqual(resolve(1,false).activeEdges, new Set(['transit','request','call','reply']));
  assert.deepEqual(resolve(1,true).unreachedEdges, new Set(['forward','write']));
  assert.ok(resolve(2,false).activeEdges.has('write'));
  assert.equal(resolve(-1).unreachedEdges.size, 0);
});

test('afterStep alone cannot activate work on a service that never received the request', () => {
  const extended = {edges:[...model.edges, {id:'lookup',from:'service',to:'database'}]};
  const scenario = {
    steps:[{edge:'transit'},decision],
    routes:[{...main, branches:[{edges:['lookup'], afterStep:1}]}],
  };
  assert.ok(RoutePaths.resolve(extended, scenario, 'main', 1).unreachedEdges.has('lookup'));
  assert.ok(RoutePaths.resolve(extended, scenario, 'main').activeEdges.has('lookup'));
});
