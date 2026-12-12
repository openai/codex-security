// Exercise actual renderer state/hash/export wiring without a browser layout engine.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import vm from 'node:vm';
import {buildExplorer, readExplorerScripts} from './build-explorer.mjs';

function example() {
  const nodes = ['a','b','c'].map((id,i) => ({id, title:id, x:i*200, y:20, w:100, h:60}));
  const edge = {id:'ab', from:'a', to:'b', points:[[100,50],[200,50]], label:'flow', labelX:150, labelY:40};
  const origin = {basis:'scenario-assumption', description:'Initial actor', evidence:['ev']};
  const sources = [
    {...origin, id:'one', node:'a', kind:'adversary', label:'A', authority:'caller'},
    {...origin, id:'two', node:'c', kind:'compromised-component', label:'C', authority:'helper'},
  ];
  const control = {
    id:'scoped', title:'Scoped barrier', kind:'existing', sourceIds:['one'], routeIds:['r'], evidence:['ev'],
    effect:{outcome:'blocks', basis:'declared', step:1, edge:'ab', label:'Denied', reason:'Role denied',
      conditions:'Identity established', residual:'Other callers', marker:{at:.5, x:20, y:120, w:180}},
  };
  const routed = {
    id:'routed', title:'Routed', status:'Hypothesis', sourceMode:'alternatives', sources, focusNodes:[],
    steps:[{edge:'ab', from:'a', to:'b', title:'Call'}], controls:[control],
    routes:[
      {id:'r', label:'Response flow', edges:['ab'], evidence:['ev']},
      {id:'other', label:'Other flow', edges:['ab'], evidence:['ev']},
    ],
  };
  const unordered = {
    id:'unordered', title:'Related', status:'Hypothesis', sourceMode:'alternatives', steps:[],
    affectedNodes:['a','b'], affectedEdges:['ab'],
    sources:sources.map(source => ({...source, relatedNodes:[source.node], relatedEdges:[]})),
  };
  const assessment = 'Source evidence';
  const model = {title:'Test', brand:'Test', canvas:{width:700, height:400}, nodes, edges:[edge],
    evidence:[{id:'ev', label:'Source', quote:assessment}], scenarios:[routed,unordered]};
  return {model, assessment};
}

function embeddedScripts() {
  const work = mkdtempSync(join(tmpdir(), 'explorer-vm-'));
  try {
    return readExplorerScripts(buildExplorer(work, example()));
  } finally {
    rmSync(work, {recursive:true, force:true});
  }
}

const scripts = embeddedScripts();
function renderer() {
 const elements=new Map(), handlers={};
 let exported;
 function element(id) {
  if (!elements.has(id)) elements.set(id,{
   innerHTML:'',textContent:'',scrollTop:0,attributes:new Map(),classList:{toggle(){}},
   addEventListener(){},focus(){},showModal(){this.open=true;},
   setAttribute(key,value){this.attributes.set(key,String(value));},
   getAttribute(key){return this.attributes.get(key) ?? null;},
   removeAttribute(key){this.attributes.delete(key);},
   querySelector(selector){return selector==='#viewport' ? element('viewport') : null;},
   cloneNode(){
    const viewport={...element('viewport'),attributes:new Map(element('viewport').attributes)};
    return {...this,attributes:new Map(this.attributes),querySelector:selector=>selector==='#viewport' ? viewport : null,
     querySelectorAll:()=>[],
     insertAdjacentHTML(_,html){this.innerHTML+=html;}};
   }
  });
  return elements.get(id);
 }
 for (const [id, text] of Object.entries(scripts.data)) {
  element(id).textContent=text;
 }
 const location={hash:'#scenario=routed&route=r&source=one&control=scoped'};
 const context=vm.createContext({document:{getElementById:element,querySelector:element,addEventListener(type,handler){handlers[type]=handler;},activeElement:null},window:{addEventListener(){}},location,history:{replaceState(_a,_b,h){location.hash=h;}},URLSearchParams,XMLSerializer:class {serializeToString(e){exported=e;return e.innerHTML;}}});
 for (const code of scripts.code) vm.runInContext(code,context);
 const api = vm.runInContext(
  '({model:M, scenario:M.scenarios[0], state, render, svg:exportMapSvg, readHash, measureSvgText, transform, effectCard})',
  context,
 );
 return {
  ...api, elements, location, context,
  select(changes) { Object.assign(api.state, changes); api.render(); },
  get map() { return element('map').innerHTML; },
  get trace() { return element('trace').innerHTML; },
  get exported() { return exported; },
  click:(attrs={})=>handlers.click({target:{id:attrs.id || '',dataset:attrs.dataset || {},hasAttribute:key=>key in attrs,closest(){return this;}}})};
}
function twoStepRenderer() {
 const r=renderer();
 r.model.edges.push({id:'bc',from:'b',to:'c',points:[[300,50],[400,50]],label:'Later',labelX:350,labelY:40});
 r.scenario.steps.push({edge:'bc',from:'b',to:'c',title:'Later'});
 r.scenario.routes.forEach(route=>route.edges.push('bc'));
 return r;
}
test('source and route changes clear stale controls from the view, hash and export',()=>{
 for(const [selection,caption] of [[{source:'two'},/Threat source: C/],[{route:'other'},/Documented flow: Other flow/]]) {
  const r=renderer();
  assert.match(r.map,/data-barrier="true"/);
  r.select({...selection, tab:'controls'});
  for(const output of [r.map,r.svg(),r.trace])
   assert.doesNotMatch(output,/Role denied|Scoped barrier|data-barrier="true"/);
  assert.doesNotMatch(r.location.hash,/control=|preview=/);
  assert.match(r.svg(),caption);
  r.select({source:'one', route:'r'});
  assert.match(r.map,/data-barrier="true"/);
 }
});
test('branch evidence remains inspectable with route context, control reach and source restoration',()=>{
 const r=renderer();
 r.model.nodes.push({id:'d',title:'Store',x:600,y:20,w:80,h:60});
 r.model.evidence=[...r.model.evidence,
  {id:'main-proof',label:'Request evidence',quote:'The caller requests admission.'},
  {id:'branch-proof',label:'Authorization evidence',quote:'The gateway calls the authorizer before admitting the request.'},
  {id:'other-proof',label:'Alternate evidence',quote:'The caller can contact the alternate service.'}];
 r.model.edges.push({id:'auth',from:'b',to:'c',points:[[300,50],[400,50]],label:'Authorization check',labelX:350,labelY:40},
  {id:'write',from:'b',to:'d',points:[[300,60],[600,60]],label:'Write',labelX:450,labelY:80},
  {id:'alternate',from:'a',to:'c',points:[[100,70],[400,70]],label:'Alternate service',labelX:250,labelY:90});
 const s=r.scenario;
 s.routes[0].evidence=['main-proof'];
 s.routes[0].branches=[{edges:['auth'],beforeStep:1,evidence:['branch-proof']},{edges:['write']}];
 s.routes[1].branches=[{edges:['alternate'],evidence:['other-proof']}];
 r.render();
 let trace=r.trace;
 assert.match(trace,/data-evidence="main-proof"/);
 assert.match(trace,/data-route-branch="0" data-path-state="unreached"/);
 assert.match(trace,/<h3>b → c<\/h3>/);
 assert.match(trace,/Not reached in this view\. Before step 1: Call\./);
 assert.match(trace,/data-evidence="branch-proof"/);
 assert.doesNotMatch(trace,/data-evidence="other-proof"/);
 assert.match(r.map,/data-edge="ab" data-path-state="stopped"/);
 assert.match(r.map,/data-edge="auth" data-path-state="unreached"/);
 assert.match(r.map,/data-node="b"[^>]*data-path-state="unreached"/);
 r.click({'data-evidence':true,dataset:{evidence:'branch-proof'}});
 assert.equal(r.elements.get('dialog').open,true);
 assert.match(r.elements.get('dialog-content').innerHTML,/The gateway calls the authorizer before admitting the request\./);
 r.scenario.controls[0].effect.arrival=true;
 r.render();
 assert.match(r.map,/data-edge="ab" data-path-state="active"/);
 assert.match(r.map,/data-edge="auth" data-path-state="active"/);
 assert.match(r.map,/data-edge="write" data-path-state="unreached"/);
 r.scenario.controls[0].effect.arrival=false;
 r.render();
 assert.match(r.trace,/data-route-branch="0" data-path-state="unreached"/);
 r.select({source:'two'});
 trace=r.trace;
 assert.match(trace,/data-route-branch="0" data-path-state="active"/);
 assert.match(trace,/Active in this view\. Before step 1: Call\./);
 assert.match(trace,/data-evidence="branch-proof"/);
 assert.match(r.map,/data-edge="auth" data-path-state="active"/);
 r.select({route:'other'});
 trace=r.trace;
 assert.doesNotMatch(trace,/data-evidence="branch-proof"/);
 assert.match(trace,/data-evidence="other-proof"/);
 assert.match(trace,/No occurrence order supplied\./);
 r.select({scenario:null});
 assert.doesNotMatch(r.trace,/branch-evidence|data-evidence="branch-proof"|data-evidence="other-proof"/);
});
test('branch evidence reports occurrence reach independently of shared edge highlighting',()=>{
 const r=renderer();
 r.model.nodes.push({id:'d',title:'Store',subtitle:'',description:'Store',x:600,y:20,w:80,h:60});
 r.model.evidence=[...r.model.evidence,{id:'early',label:'Earlier use',quote:'Earlier use.'},{id:'decision',label:'Decision use',quote:'Decision use.'}];
 r.model.edges.push({id:'early-auth',from:'a',to:'c',points:[[100,70],[400,70]],label:'Earlier call',labelX:250,labelY:90},
  {id:'decision-auth',from:'b',to:'c',points:[[300,50],[400,50]],label:'Decision call',labelX:350,labelY:40},
  {id:'shared',from:'c',to:'d',points:[[500,50],[600,50]],label:'Shared dependency',labelX:550,labelY:40});
 r.scenario.routes[0].branches=[{edges:['early-auth','shared'],evidence:['early']},
  {edges:['decision-auth','shared'],beforeStep:1,evidence:['decision']}];
 r.render();
 assert.match(r.map,/data-edge="shared" data-path-state="active"/);
 const trace=r.trace;
 assert.match(trace,/data-route-branch="0" data-path-state="active"/);
 assert.match(trace,/data-route-branch="1" data-path-state="unreached"/);
 assert.match(trace,/data-evidence="early"/);
 assert.match(trace,/data-evidence="decision"/);
 r.scenario.controls[0].effect.arrival=true;
 r.model.edges.push({id:'reply',from:'c',to:'b',points:[[400,65],[300,65]],label:'Policy reply',labelX:350,labelY:80},
  {id:'write',from:'b',to:'d',points:[[300,75],[600,75]],label:'Write',labelX:450,labelY:95});
 r.scenario.routes[0].branches=[{edges:['decision-auth'],beforeStep:1,evidence:['decision']},
  {edges:['reply','write'],evidence:['decision']}];
 r.render();
 assert.match(r.trace,/data-route-branch="1" data-path-state="partial"/);
 assert.match(r.trace,/Partially reached in this view \(1 of 2 connections\)/);
 assert.match(r.map,/data-edge="reply" data-path-state="active"/);
 assert.match(r.map,/data-edge="write" data-path-state="unreached"/);
});
test('scenario selection retains primary architecture beneath the route and barrier, including SVG',()=>{
 const r=renderer();
 r.model.edges.push({id:'bc',from:'b',to:'c',points:[[300,50],[400,50]],label:'context',labelX:350,labelY:40},
 {id:'ac',from:'a',to:'c',points:[[100,60],[400,60]],label:'extra',labelX:250,labelY:60});
 r.model.overviewEdges=['bc'];
 r.select({scenario:null, control:null});
 let map=r.map;
 assert.match(map,/data-edge="bc"/);assert.doesNotMatch(map,/data-edge="ab"/);
 assert.match(r.elements.get('map-description').textContent,/Primary relationships/);
 r.select({scenario:'routed', route:'r', source:'one'});
 map=r.map;
 assert.match(map,/data-edge="ab" data-path-state="stopped"/);
 assert.match(map,/data-barrier="true"/);
 assert.match(map,/data-edge="bc" data-path-state="context"/);
 assert.doesNotMatch(map,/data-edge="ac"/);
 assert.ok(map.indexOf('data-edge="bc"') < map.indexOf('data-edge="ab"'), 'draw selected route over context');
 assert.match(r.svg(),/Primary architecture connections remain visible/);
 assert.equal(r.elements.get('edge-context').hidden,false);
 r.click({id:'edge-context'});
 assert.match(r.map,/data-edge="ac"/);
 assert.match(r.location.hash,/context=1/);
 r.click({id:'edge-context'});
 assert.match(r.map,/data-edge="bc"/);
 assert.doesNotMatch(r.map,/data-edge="ac"/);
 assert.doesNotMatch(r.location.hash,/context=1/);
 r.scenario.routes[0].branches=[{edges:['ac']}];
 r.render();
 assert.equal(r.elements.get('edge-context').hidden,true);
 assert.match(r.map,/data-edge="ac"/);
});
test('step reset has a clear state and unordered relationships have no step controls',()=>{
 const r=renderer();
 assert.equal(r.elements.get('trace-position').textContent,'All steps shown');
 assert.match(r.elements.get('trace-navigation').innerHTML,/id="full"[^>]*disabled>Clear step/);
 r.click({id:'next'});
 assert.equal(r.state.step,0);
 assert.match(r.elements.get('trace-position').textContent,/Step 1/);
 assert.doesNotMatch(r.elements.get('trace-navigation').innerHTML,/id="full"[^>]*disabled/);
 r.click({id:'full'});
 assert.equal(r.state.step,-1);
 assert.doesNotMatch(r.location.hash,/step=/);
 assert.match(r.map,/data-barrier="true"/);
 r.select({scenario:'unordered'});
 assert.equal(r.elements.get('trace-navigation').hidden,true);
 assert.equal(r.elements.get('trace-position').textContent,'');
});
test('arrival keeps incoming delivery and owner visible, stops navigation, and exports the same decision',()=>{
 const r=twoStepRenderer();
 r.scenario.controls[0].effect.arrival=true;
 r.model.edges.push({id:'ac',from:'a',to:'c',points:[[100,60],[400,60]],label:'Context',labelX:250,labelY:60});
 r.model.overviewEdges=['ac'];
 r.select({step:1});
 assert.equal(r.state.step,0);
 r.location.hash='#scenario=routed&route=r&source=one&control=scoped&step=2';
 r.readHash();
 assert.equal(r.state.step,0);
 assert.match(r.location.hash,/step=1/);
 assert.match(r.elements.get('trace-navigation').innerHTML,/id="next"[^>]*disabled/);
 assert.match(r.map,/data-edge="ab" data-path-state="active"/);
 assert.match(r.map,/data-node="b"[^>]*data-path-state="active"/);
 assert.match(r.map,/data-edge="bc" data-path-state="unreached"/);
 assert.match(r.map,/data-edge="ac" data-path-state="context"/);
 assert.match(r.map,/data-barrier="true" data-arrival="true"/);
 assert.ok(r.svg().includes(r.map), 'export retains the complete selected map');
 assert.match(r.map,/decision after arrival/);
 assert.doesNotMatch(r.map,/data-route-part="unreached"/);
 r.select({source:'two'});
 assert.match(r.map,/data-edge="bc" data-path-state="active"/);
 assert.match(r.map,/data-edge="ac" data-path-state="context"/);
 assert.doesNotMatch(r.map,/data-barrier="true"/);
});
test('data-only block leaves ordinary navigation and SVG flow active and shows the authored invariant',()=>{
 const r=twoStepRenderer();
 const c=r.scenario.controls[0];
 c.description='Remove the bearer before forwarding';
 c.effect.traffic='continues';
 c.effect.reason='Prevent disclosure';
 c.effect.residual='Ordinary request still proceeds';
 r.scenario.summary='The existing gateway strips the credential before forwarding.';
 r.select({step:1, tab:'controls'});
 assert.equal(r.state.step,1);
 assert.match(r.trace,/Remove the bearer before forwarding/);
 assert.match(r.trace,/Prevent disclosure/);
 assert.match(r.trace,/Ordinary request still proceeds/);
 assert.match(r.map,/data-edge="bc" data-path-state="active"/);
 assert.match(r.map,/data-barrier="false"/);
 assert.match(r.map,/this effect leaves traffic open/);
 r.select({tab:'path'});
 for(const output of [r.trace,r.svg()]) {
  assert.match(output,/Assessment context/);
  assert.match(output,/existing gateway strips the credential/);
  assert.doesNotMatch(output,/before control effects/);
 }
 assert.match(r.svg(),/Ordinary request still proceeds/);
});
test('revisiting the same destination keeps only work from successful deliveries', () => {
 const r = renderer();
 r.model.edges.push(
  {id:'ba', from:'b', to:'a', points:[[200,60],[100,60]], labelX:150, labelY:70},
  {...r.model.edges[0], id:'again'},
  {id:'read', from:'b', to:'c', points:[[300,50],[400,50]], labelX:350, labelY:40},
  {id:'write', from:'b', to:'c', points:[[300,70],[400,70]], labelX:350, labelY:80},
 );
 r.scenario.steps.push({edge:'again', from:'a', to:'b', title:'Second delivery'});
 Object.assign(r.scenario.routes[0], {
  edges:['ab','ba','again'],
  branches:[{edges:['read'], afterStep:1}, {edges:['write'], afterStep:2}],
 });
 const first = r.scenario.controls[0];
 const later = {id:'later', kind:'proposed', title:'Deny second',
  effect:{...first.effect, step:2, edge:'again', basis:'hypothetical', arrival:true}};
 first.effect.outcome='limits';
 r.scenario.controls.push(later);
 r.select({proposal:'later', control:'later', step:1});
 assert.equal(r.state.step,1);
 assert.match(r.map,/data-edge="read" data-path-state="active"/);
 assert.match(r.map,/data-edge="write" data-path-state="unreached"/);
 first.effect.outcome='blocks';
 r.render();
 assert.equal(r.state.step,0);
 assert.match(r.map,/data-edge="read" data-path-state="unreached"/);
 assert.match(r.map,/data-edge="again" data-path-state="unreached"/);
 first.effect.outcome='limits';
 r.select({proposal:null, control:null});
 assert.match(r.map,/data-control-inspect="scoped"/);
 assert.match(r.svg(),/data-edge="write" data-path-state="active"/);
});
test('SVG explains both continuing prevention and a separate active barrier',()=>{
 const r=renderer();
 r.scenario.controls.push({id:'redact',kind:'existing',title:'Remove credential',description:'Remove credential',effect:{outcome:'blocks',basis:'declared',traffic:'continues',label:'Credential withheld',reason:'No disclosure',conditions:'Redaction enforced',residual:'Ordinary processing continues'}});
 r.render();
 const svg=r.svg();
 const text=svg.replace(/<[^>]+>/g,' ').replace(/\s+/g,' ');
 assert.match(svg,/Role denied/);
 assert.match(svg,/Credential withheld/);
 assert.match(svg,/Ordinary processing continues/);
 assert.match(text,/Redaction enforced/);
 assert.match(text,/A separate barrier may stop the flow before this effect occurs/);
});
test('actual renderer respects unordered empty edge overrides and exports relationship scope',()=>{
 const r=renderer();
 r.select({scenario:'unordered', source:'one', tab:'path'});
 assert.match(r.map,/data-edge="ab" data-path-state="context"/);
 assert.match(r.map,/data-node="a"[^>]*data-path-state="active"/);
 r.select({source:'two'});
 assert.match(r.map,/data-node="a"[^>]*data-path-state="context"/);
 assert.match(r.map,/data-node="c"[^>]*data-path-state="active"/);
 assert.match(r.svg(),/supplied for selected starting position; order unestablished/);
 delete r.model.scenarios[1].sources[1].relatedEdges;
 r.render();
 assert.match(r.map,/data-edge="ab" data-path-state="active"/);
 assert.match(r.trace,/Relationship highlights retain the scenario set/);
 assert.match(r.svg(),/supplied for selected starting position; order unestablished/);
 delete r.model.scenarios[1].sources[0].relatedNodes;
 r.select({source:'one'});
 assert.match(r.map,/data-edge="ab" data-path-state="context"/);
 assert.match(r.trace,/relationships are supplied for this source/i);
 assert.match(r.svg(),/Related components: shared scenario set; order unestablished/);
 assert.doesNotMatch(r.location.hash,/route=/);
});

test('inspected control locus is visible and exported independently of the normal transit outline',()=>{
 const r=renderer();
 r.scenario.controls[0].nodes=['a'];
 r.select({tab:'controls'});
 const node=r.map.match(/<g data-node="a"[\s\S]*?<\/g><\/g>/)?.[0];
 assert.ok(node);assert.match(node,/data-route-role="transit"/);
 assert.match(node,/data-control-owner="scoped"/);assert.match(node,/selected control locus: Scoped barrier/);
 assert.match(r.trace,/C marks the selected control locus/);
 assert.match(r.svg(),/C badge: selected control locus/);
 r.select({source:'two'});
 assert.doesNotMatch(r.map,/data-control-owner="scoped"/);
});
test('neutral transport retains baseline and preview content through navigation, toggling and SVG export',()=>{
 const r=renderer();
 const s=r.scenario;
 s.controls=[];
 s.summary='In the assessed baseline the request carries a credential.';
 s.steps[0].title='Send request';
 s.steps[0].description='The request reaches the recipient.';
 s.controls.push({id:'redact',title:'Remove credential',description:'Remove credential before sending.',kind:'proposed',nodes:['a'],effect:{outcome:'blocks',basis:'hypothetical',traffic:'continues',label:'Credential withheld',reason:'The request carries no credential.',conditions:'If redaction is enforced.',residual:'Ordinary request continues.'}});
 r.select({control:null});
 assert.match(r.trace,/baseline the request carries a credential/);
 assert.match(r.svg(),/Assessment context/);
 r.click({'data-control':true,dataset:{control:'redact'}});
 assert.equal(r.state.proposal,'redact');
 r.click({id:'next'});
 assert.equal(r.state.step,0);
 const trace=r.trace;
 assert.match(trace,/Assessment context/);assert.match(trace,/The request carries no credential/);assert.match(trace,/The request reaches the recipient/);
 let svg=r.svg();assert.match(svg,/Assessment context/);assert.match(svg,/Ordinary request continues/);assert.match(svg,/data-edge="ab" data-path-state="active"/);
 r.click({'data-control':true,dataset:{control:'redact'}});
 assert.equal(r.state.proposal,null);assert.equal(r.state.step,-1);
 assert.doesNotMatch(r.location.hash,/preview=/);
 svg=r.svg();assert.match(svg,/Assessment context/);assert.doesNotMatch(svg,/Credential withheld|Ordinary request continues/);assert.match(svg,/data-edge="ab" data-path-state="active"/);
});

test('later-authored crossing inactive paths and their labels paint below active routes in the map',()=>{
 const r=renderer();
 r.scenario.controls[0].effect.arrival=true;
 r.model.edges.push({id:'late',from:'b',to:'c',points:[[200,80],[150,50],[400,100]],label:'Inactive crossing label',labelX:150,labelY:50},
 {id:'context-cross',from:'a',to:'c',points:[[100,100],[150,50],[400,100]],label:'Context crossing label',labelX:150,labelY:50});
 r.scenario.steps.push({edge:'late',from:'b',to:'c',title:'Later work'});
 r.scenario.routes[0].edges.push('late');
 r.render();
 assert.match(r.map,/data-edge="ab" data-path-state="active"/);
 assert.match(r.map,/data-edge="late" data-path-state="unreached"/);
 const active=r.map.indexOf('data-edge="ab"');
 for(const id of ['late','context-cross']) {
  const caption=r.map.indexOf(`data-caption="edge:${id}"`);
  assert.ok(caption>=0 && caption<active,`${id}: visible caption must precede the active route`);
 }
 assert.ok(active<r.map.indexOf('data-node="a"'),'nodes stay above connections');
 assert.match(r.map,/data-node="c"/);
 assert.ok(r.map.indexOf('data-node="c"')<r.map.indexOf('data-barrier="true"'),'control annotation stays above nodes');
});

test('muted tail of a later-authored stopped edge paints below an earlier active prerequisite',()=>{
 const r=renderer();
 r.model.edges.unshift({id:'prerequisite',from:'a',to:'c',points:[[100,60],[180,50],[400,80]],label:'Prerequisite',labelX:180,labelY:50});
 r.scenario.routes[0].branches=[{edges:['prerequisite'],beforeStep:1}];
 r.render();
 assert.match(r.map,/data-edge="prerequisite" data-path-state="active"/);
 assert.match(r.map,/data-edge="ab" data-path-state="stopped"/);
 assert.match(r.map,/data-edge-tail="ab"/);
 assert.ok(r.map.indexOf('data-edge-tail="ab"')<r.map.indexOf('data-edge="prerequisite"'),'unreached tail cannot cover another active route');
});

test('inspected control edges preserve context and reachability in captions, arrows and paint order',()=>{
 const r=twoStepRenderer();
 r.model.edges.push({id:'context',from:'a',to:'c',points:[[100,80],[150,200],[400,80]],label:'Context',labelX:240,labelY:180});
 r.scenario.controls.push({id:'inspect',kind:'existing',title:'Audit context',nodes:['b'],edges:['context','bc']});
 r.select({control:'inspect'});
 for(const blocked of [true,false]) {
  if(!blocked) {
   r.scenario.controls = r.scenario.controls.filter(c=>c.id!=='scoped');
   r.render();
  }
  const highlighted=r.map.indexOf('data-edge-layer="highlighted"');
  const group=id=>r.map.match(new RegExp(`<g data-edge="${id}"[^>]*>[\\s\\S]*?</g>`))[0];
  const context=group('context'), later=group('bc');
  assert.match(context,/data-path-state="context" opacity="1"/);
  assert.match(context,/<polyline[^>]*stroke="#167765" stroke-width="3"/);
  assert.match(context,/marker-end="url\(#arrow-/);
  assert.match(context,/data-caption="edge:context"[\s\S]*<text[^>]*fill="#647e87"/);
  assert.ok(highlighted>=0 && r.map.indexOf('data-edge="context"')>highlighted);
  assert.ok(later.includes(`data-path-state="${blocked?'unreached':'active'}" opacity="${blocked?'0.35':'1'}"`));
  assert.equal(later.includes('marker-end='),!blocked);
  assert.match(later,new RegExp(`data-caption="edge:bc"[\\s\\S]*<text[^>]*fill="${blocked?'#647e87':'#995122'}"`));
  assert.equal(r.map.indexOf('data-edge="bc"')<highlighted,blocked);
 }
});

test('proposed control headings, markers and cards stay concise while preserving conditional semantics',()=>{
 const r=renderer();
 r.scenario.controls=[{id:'proposal',kind:'proposed',title:'Admission policy',description:'Check the caller before admission',effect:{outcome:'blocks',basis:'hypothetical',step:1,edge:'ab',label:'Denied',reason:'Unauthorized caller denied',conditions:'Caller identity established and policy enforced',residual:'Authorized callers remain',marker:{at:.5,x:20,y:120,w:180}}}];
 r.select({proposal:'proposal', control:'proposal', tab:'controls'});
 assert.match(r.trace,/>Proposed controls</);
 for (const output of [r.trace,r.map,r.svg()]) {
  assert.match(output,/Proposed control/);assert.match(output,/Would block/);
 }
 assert.match(r.trace,/Caller identity established and policy enforced/);
 assert.match(r.trace,/Authorized callers remain/);
 r.select({tab:'path'});
 assert.match(r.trace,/Proposed control · would stop at/);
 const unmapped=r.effectCard({id:'unmapped',kind:'proposed',title:'Boundary',description:'Context'});
 assert.match(unmapped,/Proposed control/);assert.match(unmapped,/Effect not mapped/);
});

test('arrowheads keep fixed dimensions under step focus',()=>{
 const r=renderer();
 r.scenario.controls=[];
 r.select({control:null});
 const marker=r.map.match(/<marker\b[^>]+>/)[0];
 r.click({id:'next'});
 assert.equal(r.map.match(/<marker\b[^>]+>/)[0],marker);
 assert.match(r.map,/markerUnits="userSpaceOnUse"/);
 assert.match(r.map,/marker-end="url\(#arrow-/);

});

test('control cards retain their full label and basis when resized',()=>{
 const r=renderer();
 const card=()=>r.map.match(/<g[^>]*data-barrier="true"[\s\S]*?<\/g>/)?.[0];
 r.scenario.controls[0].effect.label='Verify the subject and issuer before granting the requested capability';
 r.render();
 let marker=card();
 assert.ok(marker);
 assert.match(marker,/requested/);assert.match(marker,/capability/);
 // Exercise a narrow card variant with a wider evidence-basis heading.
 const e=r.scenario.controls[0].effect;
 e.label='Denied';
 e.basis='verified';
 e.marker.w=160;
 r.render();
 marker=card();
 assert.match(marker,/VERIFIED · SUPPLIED EVIDENCE/);
 const rect=marker.match(/<rect[^>]+>/)[0];
 const x=Number(rect.match(/\sx="([\d.]+)"/)[1]), width=Number(rect.match(/\swidth="([\d.]+)"/)[1]);
 const textX=Number(marker.match(/<text x="([\d.]+)"/)[1]);
 const header=r.measureSvgText('VERIFIED · SUPPLIED EVIDENCE',10,700).w;
 assert.ok(textX>=x && textX+header<=x+width,'card contains its basis header');
});

test('SVG export retains dimensions and fonts while clearing only the clone transform',()=>{
 const r=renderer();
 const identifier='W'.repeat(100);
 r.model.title=identifier;
 r.context.getComputedStyle=()=>({fontFamily:'Inter, system-ui, sans-serif'});
 r.select({scenario:null});
 r.state.x=30;
 r.state.zoom=2;
 r.transform();
 const viewport=r.elements.get('viewport'), transform=viewport.getAttribute('transform');
 r.svg();
 const exported=r.exported, height=Number(exported.getAttribute('height'));
 assert.equal(exported.getAttribute('xmlns'),'http://www.w3.org/2000/svg');
 assert.equal(exported.getAttribute('width'),'700');
 assert.ok(height>400,'export includes space for the assessment annotations');
 assert.equal(exported.getAttribute('viewBox'),`0 0 700 ${height}`);
 assert.match(exported.getAttribute('style'),/font-family:Inter, system-ui, sans-serif/);
 const footerLines=[...exported.innerHTML.matchAll(/<text x="20"[^>]*font-size="14"[^>]*>([^<]*)<\/text>/g)].map(match=>match[1]);
 assert.equal(footerLines.filter(line=>/^W+$/.test(line)).join(''),identifier);
 const measureSvgText=r.measureSvgText;
 for(const line of footerLines) {
  const width=measureSvgText(line,14).w;
  assert.ok(width<=700-40,`exported footer exceeds its margins at width ${width}`);
 }
 assert.equal(exported.querySelector('#viewport').getAttribute('transform'),null);
 assert.equal(viewport.getAttribute('transform'),transform,'export leaves the live view intact');
});

test('markerless controls retain their evidence qualifications in the export footer', () => {
 const r=renderer();
 const effect=r.scenario.controls[0].effect;
 delete effect.marker;
 r.state.tab='controls';
 for (const [outcome, basis, caption] of [
  ['detects', 'unverified', /EXISTING · EFFECT UNVERIFIED/],
  ['limits', 'declared', /DECLARED · IF ENFORCED/],
  ['does-not-block', 'verified', /VERIFIED · SUPPLIED EVIDENCE/],
 ]) {
  Object.assign(effect,{outcome,basis});
  r.render();
  assert.match(r.trace,caption);
  assert.match(r.svg(),caption);
 }
});
test('the inspector shows full subtitles shortened in the diagram',()=>{
 const r=renderer();
 r.model.nodes[1].subtitle='Workspace.Record.'.repeat(8)+'<3>';
 r.select({node:'b'});
 assert.ok(r.elements.get('inspector').innerHTML.includes('Workspace.Record.'.repeat(8)+'&lt;3&gt;'));
});

test('actor inspection retains every authorized role and its evidence',()=>{
 const r=renderer();
 r.model.evidence=[...r.model.evidence,{id:'approver',label:'Approver citation'},{id:'requester',label:'Requester citation'}];
 r.model.participants=[{id:'approve',node:'b',kind:'authorized-user',label:'Approver',evidence:['approver']},
  {id:'request',node:'b',kind:'authorized-user',label:'Requester',evidence:['requester']}];
 r.select({node:'b'});
 const inspector=r.elements.get('inspector').innerHTML;
 assert.match(inspector,/Approver citation/);
 assert.match(inspector,/Requester citation/);
});

test('review priority does not hide a supplied severity',()=>{
 const r=renderer();
 Object.assign(r.scenario,{priority:'low',severity:'critical'});
 r.render();
 let trace=r.trace;
 assert.match(trace,/low review priority/);
 assert.match(trace,/critical severity/);
 delete r.scenario.priority;
 r.render();
 trace=r.trace;
 assert.match(trace,/critical severity/);
 assert.doesNotMatch(trace,/review priority/);
 Object.assign(r.scenario,{status:'High confidence hypothesis',severity:'high'});
 r.render();
 assert.match(r.trace,/High confidence hypothesis · high severity/);
});
