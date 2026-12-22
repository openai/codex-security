import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';
const engine = vm.runInNewContext(readFileSync(new URL('../../skills/threat-model-visualize/assets/control-effects.js', import.meta.url), 'utf8') + '\nControlEffects;');
const control = (id, outcome, step, kind='existing', basis='declared', extra={}) => ({id, kind, effect:{outcome,step,basis,...extra}});
test('existing controls apply by default; proposals require selection and do not mutate source', () => {
 const s={steps:[{},{}],controls:[control('proposal','blocks',1,'proposed','hypothetical'), control('bound','limits',2)]};
 const before=JSON.stringify(s);
 assert.equal(engine.resolve(s).stop,-1);
 assert.equal(engine.resolve(s,{proposal:'proposal'}).stop,0);
 assert.equal(engine.resolve(s).stop,-1);
 assert.equal(JSON.stringify(s),before);
});
test('barriers sort by step, receipt, then existing before proposed', () => {
 const proposal = control('proposal','blocks',2,'proposed','hypothetical');
 const arrival = control('arrival','blocks',2,'existing','declared',{arrival:true});
 const transport = control('transport','blocks',2);
 const earlier = control('earlier','blocks',1,'existing','declared',{arrival:true});
 const winner = (...controls) => engine.resolve({controls},{proposal:'proposal'}).blocker.id;
 assert.equal(winner(arrival, proposal), 'proposal');
 assert.equal(winner(proposal, transport), 'transport');
 assert.equal(winner(arrival, transport), 'transport');
 assert.equal(winner(transport, earlier), 'earlier');
});
test('a prevented consequence with continuing traffic never wins a stop, even before a later barrier',()=>{
 const data=control('redact','blocks',1); data.effect.traffic='continues';
 const later=control('deny','blocks',2); later.effect.arrival=true;
 const s={controls:[data,later]};
 assert.equal(engine.resolve(s).blocker.id,'deny');
 assert.equal(engine.resolve(s).stop,1);
 assert.equal(engine.resolve({controls:[data]}).stop,-1);
});
test('limiting, detective, ineffective, unknown and unmapped controls never stop a trace',()=>{
 const s={controls:['limits','detects','does-not-block','unknown'].map((outcome,i)=>control('c'+i,outcome,1))};
 s.controls.push({id:'legacy',kind:'existing',nodes:['x']});
 s.controls.push(control('unsupported','blocks',1,'existing','unverified'));
 assert.equal(engine.resolve(s).stop,-1);
});
test('barrier split follows polyline distance and orientation, including a repeated point',()=>{
 const split=engine.split([[0,0],[0,0],[100,0],[100,100]],.75);
 assert.deepEqual(Array.from(split.point),[100,50]);
 assert.deepEqual(Array.from(split.normal),[-1,0]);
 assert.deepEqual(Array.from(split.before.at(-1)),[100,50]);
 assert.deepEqual(Array.from(split.after[0]),[100,50]);
 assert.throws(()=>engine.split([[0,0],[0,0]],.5),/nonzero/);
});
test('source and route control scope intersect and switching clears stale selection and blocker',()=>{
 const scoped={...control('scoped','blocks',1),sourceIds:['a'],routeIds:['internal']};
 const proposal={...control('preview','blocks',1,'proposed','hypothetical'),sourceIds:['a']};
 const s={controls:[scoped,proposal,control('shared','limits',1)]};
 const before=JSON.stringify(s), current={control:'scoped',proposal:'preview'};
 const a={source:'a',route:'internal'}, b={source:'b',route:'internal'}, otherRoute={source:'a',route:'public'};
 assert.equal(engine.resolve(s,a).blocker.id,'scoped');
 assert.equal(engine.resolve(s,b).blocker,null);
 assert.equal(engine.resolve(s,otherRoute).blocker,null);
 assert.equal(engine.resolve(s).blocker,null);
 assert.deepEqual(Array.from(engine.resolve(s,b).applicable,c=>c.id),['shared']);
 const cleared=engine.resolve(s,{...current,...b});
 assert.equal(cleared.inspected,null); assert.equal(cleared.proposal,null);
 assert.equal(engine.resolve(s,{...b, proposal:cleared.proposal}).stop,-1);
 assert.equal(engine.resolve(s,{...current,...otherRoute}).inspected,null);
 assert.equal(engine.resolve(s,{...current,...otherRoute}).proposal,'preview');
 assert.equal(engine.resolve(s,{...current,...a}).inspected.id,'scoped');
 assert.equal(JSON.stringify(s),before);
});
test('legacy controls remain scenario-wide and route-only scope does not require a source',()=>{
 const s={controls:[{...control('r','blocks',1),routeIds:['r']},control('legacy','limits',1)]};
 assert.equal(engine.resolve(s,{route:'r'}).blocker.id,'r');
 assert.deepEqual(Array.from(engine.resolve(s,{route:'other'}).applicable,c=>c.id),['legacy']);
 assert.equal(engine.resolve(s,{control:'legacy',proposal:'legacy'}).inspected.id,'legacy');
 assert.equal(engine.resolve(s,{control:'legacy',proposal:'legacy'}).proposal,null);
});
test('captions distinguish evidence basis, prevention, and continuing traffic', () => {
 const existing = (outcome, basis, extra) => control('policy',outcome,1,'existing',basis,extra);
 const proposed = (outcome, extra) => control('preview',outcome,1,'proposed','hypothetical',extra);
 for (const [effect, expected] of [
  [existing('blocks','declared',{arrival:true}), /^Blocks.*if enforced.*decision after arrival/],
  [existing('blocks','verified'), /^Blocks.*verified.*supplied evidence/],
  [proposed('blocks',{traffic:'continues'}), /^Would block.*leaves traffic open/],
  [existing('limits'), /^Limits impact.*path continues/],
  [proposed('limits'), /^Would limit impact.*path continues/],
  [proposed('detects'), /^Would detect activity.*path continues/],
  [proposed('does-not-block'), /^Would not block/],
  [proposed('unknown'), /Effect not established/],
  [{kind:'existing'}, /Effect not mapped/],
 ]) assert.match(engine.caption(effect), expected);
 assert.match(engine.basis(existing('blocks')), /DECLARED.*IF ENFORCED/);
});
