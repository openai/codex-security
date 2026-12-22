'use strict';
const M = JSON.parse(document.getElementById('model-data').textContent);
const assessment = JSON.parse(document.getElementById('assessment-data').textContent);
const $ = id => document.getElementById(id);
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const textMeasureCache = new Map();
const mapLayoutCache = new Map();
function xmlText(text) {
  // HTML may contain characters that XML 1.0 forbids even in character references.
  return text
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\ud800-\udfff\ufffe\uffff]/gu,
      ch => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0'));
}
function measureSvgText(text, size, weight = 400) {
  text = xmlText(text);
  const family = typeof getComputedStyle === 'function' ? getComputedStyle($('map')).fontFamily : 'Arial,sans-serif';
  const key = JSON.stringify([text,size,weight,family]);
  if (textMeasureCache.has(key)) return textMeasureCache.get(key);
  let measured = SvgLayout.fallback(text,size);
  if (document.createElementNS && $('map').appendChild) {
    const node = document.createElementNS('http://www.w3.org/2000/svg','text');
    node.textContent = text; node.setAttribute('font-size',size); node.setAttribute('font-weight',weight);
    node.setAttribute('font-family',family); node.setAttribute('visibility','hidden'); $('map').appendChild(node);
    try { const box = node.getBBox(); if (box.width > 0) measured = {w:box.width,ascent:Math.max(size*.8,-box.y),descent:Math.max(size*.2,box.y+box.height)}; }
    finally { node.remove(); }
  }
  textMeasureCache.set(key,measured); return measured;
}
function captionSvg(p, color, region = null) {
  if (!p) return '';
  const x = p.x+p.w/2, y = p.y+4+p.ascent;
  let leader = '';
  if(region){
    const cy=p.y+p.h/2,rx=Math.max(region.x,Math.min(x,region.x+region.w)),ry=Math.max(region.y,Math.min(cy,region.y+region.h));
    const sides=[[region.x,ry],[region.x+region.w,ry],[rx,region.y],[rx,region.y+region.h]];
    sides.sort((a,b)=>Math.hypot(a[0]-x,a[1]-cy)-Math.hypot(b[0]-x,b[1]-cy));
    const targetFor=a=>[Math.max(p.x,Math.min(a[0],p.x+p.w)),Math.max(p.y,Math.min(a[1],p.y+p.h))];
    const anchor=sides.find(a=>!M.nodes.some(n=>SvgLayout.segmentIntersectsRect(a,targetFor(a),SvgLayout.padded(n,2)))) || sides[0],target=targetFor(anchor);
    if(Math.hypot(target[0]-anchor[0],target[1]-anchor[1])>2)leader=`<path data-caption-leader="true" d="M${esc(anchor[0])} ${esc(anchor[1])} L${esc(target[0])} ${esc(target[1])}" fill="none" stroke="${color}" stroke-width="1" opacity=".6"/>`;
  }
  if(p.edge){const anchor=SvgLayout.sample(p.edge.points,SvgLayout.nearestOffset(p.edge.points,[x,p.y+p.h/2]));
    const target=[Math.max(p.x,Math.min(anchor[0],p.x+p.w)),Math.max(p.y,Math.min(anchor[1],p.y+p.h))];
    if(Math.hypot(target[0]-anchor[0],target[1]-anchor[1])>12)leader=`<path data-caption-leader="true" d="M${esc(anchor[0])} ${esc(anchor[1])} L${esc(target[0])} ${esc(target[1])}" fill="none" stroke="${color}" stroke-width="1" stroke-dasharray="2 3" opacity=".6"/>`;
  }
  return `<g data-caption="${esc(p.id)}" data-caption-kind="${p.kind}" data-layout-unresolved="${p.conflicts>0}" data-connector-crossings="${p.connectorCrossings||0}"><title>${esc(p.text)}</title>${leader}<text text-anchor="middle" font-size="${p.size}" font-weight="${p.weight}" fill="${color}" paint-order="stroke" stroke="#fbfcfb" stroke-width="5" stroke-linejoin="round">${p.lines.map((line,i)=>`<tspan x="${esc(x)}" y="${esc(y+i*p.lineHeight)}">${esc(line)}</tspan>`).join('')}</text></g>`;
}
const state = {scenario:null, route:null, source:null, step:-1, node:null, control:null, proposal:null, tab:'path', context:false, zoom:1, x:0, y:0};
const hypothesis = () => M.scenarios.find(s => s.id === state.scenario);
const evidence = id => M.evidence.find(e => e.id === id);
const refs = ids => `<div class="evidence">${(ids || []).map(id => `<button data-evidence="${esc(id)}">${esc(evidence(id).label)} ↗</button>`).join('')}</div>`;
const controlColor = c => c?.kind === 'proposed' ? '#78549a' : '#167765';
const pointsText = points => esc(points.map(p => p.join(',')).join(' '));

function hash() {
  const q = new URLSearchParams();
  if (state.scenario) q.set('scenario', state.scenario);
  if (state.route) q.set('route', state.route);
  if (state.source) q.set('source', state.source);
  if (state.step >= 0) q.set('step', state.step + 1);
  if (state.node) q.set('node', state.node);
  if (state.control) q.set('control', state.control);
  if (state.proposal) q.set('preview', state.proposal);
  if (state.tab !== 'path') q.set('panel', state.tab);
  if (state.context && Array.isArray(M.overviewEdges)) q.set('context', '1');
  history.replaceState(null, '', '#' + q);
}
function readHash() {
  const q = new URLSearchParams(location.hash.slice(1));
  state.scenario = M.scenarios.some(s => s.id === q.get('scenario')) ? q.get('scenario') : null;
  const s = hypothesis();
  state.route = q.get('route');
  state.source = q.get('source');
  state.step = s && Number.isInteger(Number(q.get('step'))) && Number(q.get('step')) > 0 ? Math.min(s.steps.length - 1, Number(q.get('step')) - 1) : -1;
  state.node = M.nodes.some(n => n.id === q.get('node')) ? q.get('node') : null;
  state.control = q.get('control');
  state.proposal = q.get('preview') || state.control;
  state.tab = q.get('panel') === 'controls' ? 'controls' : 'path';
  state.context = Array.isArray(M.overviewEdges) && q.get('context') === '1';
  render();
}
function focusTarget(el) {
  if (!el) return null;
  if (el.hasAttribute('data-panel')) return '#tab-' + state.tab;
  if (el.getAttribute('role') === 'tabpanel') return '#panel-' + state.tab;
  for (const key of ['data-scenario','data-step','data-node','data-control','data-control-inspect'])
    if (el.hasAttribute(key)) return '[' + key + '="' + CSS.escape(el.getAttribute(key)) + '"]';
  return el.id ? '#' + CSS.escape(el.id) : null;
}
function restoreFocus(selector) {
  if (!selector) return;
  const target = document.querySelector(selector);
  if (target && !target.disabled) return target.focus({preventScroll: target.tagName !== 'SELECT'});
  if (target?.disabled) {
    const step = document.querySelector('[data-step="' + state.step + '"]:enabled')
      || document.querySelector('#trace-navigation button:enabled');
    if (step) return step.focus();
  }
  document.querySelector('#rail button.active')?.focus();
}
function currentView() {
  const s = hypothesis();
  const roles = SourceRoles.resolve(M, s, state.route, state.source);
  const {route} = roles;
  const effects = ControlEffects.resolve(s, {
    route:route?.id, source:roles.selected?.id, control:state.control, proposal:state.proposal,
  });
  return {scenario:s, route, roles, ...effects};
}
function effectCard(c, compact = false) {
  if (!c) return '';
  const e = c.effect;
  if (!e) return `<div class="effect-card ${esc(c.kind)}"><div class="eyebrow">${c.kind === 'proposed' ? 'Proposed control' : 'EXISTING · SUPPLIED ASSESSMENT'}</div><h3>${esc(c.title)}</h3><p>${esc(c.description)}</p><p>Effect not mapped. This annotation does not stop the trace.</p>${refs(c.evidence)}</div>`;
  const duplicate = c.description === e.reason;
  return `<div class="effect-card ${esc(c.kind)}" data-effect-outcome="${esc(e.outcome)}"><div class="eyebrow">${esc(ControlEffects.basis(c))}</div><h3>${esc(e.label)}</h3>${compact ? '' : `<p><strong>${esc(c.title)}:</strong> ${esc(c.description)}</p>`}${compact || !duplicate ? `<p>${esc(e.reason)}</p>` : ''}<p class="disposition">${esc(ControlEffects.caption(c))}</p><p><strong>Applies when:</strong> ${esc(e.conditions)}</p><p><strong>What remains:</strong> ${esc(e.residual)}</p>${compact ? `<button class="inspect-control" data-control-inspect="${esc(c.id)}">Description & evidence ↗</button>` : refs(c.evidence)}</div>`;
}
function renderControls({blocker, applicable, inspected}) {
  const selected = inspected || blocker;
  const group = kind => applicable.filter(c => c.kind === kind).map(c => {
    const chosen = c.kind === 'proposed' ? state.proposal === c.id : selected?.id === c.id;
    return `<button data-control="${esc(c.id)}" class="${kind} ${chosen ? 'active' : ''}" aria-pressed="${chosen}"><b>${esc(c.title)}</b><span>${esc(c.effect ? ControlEffects.caption(c) : 'Effect not mapped')}</span></button>`;
  }).join('');
  return `<div class="controls"><h3>Controls on this path</h3>${applicable.some(c => c.kind === 'existing') ? `<p class="group-label">EXISTING · AS DESCRIBED IN THE ASSESSMENT</p>${group('existing')}` : ''}${applicable.some(c => c.kind === 'proposed') ? `<p class="group-label">Proposed controls</p>${group('proposed')}<p class="control-hint">Select a proposed control to preview its effect; select it again to restore the assessed path.</p>` : ''}</div>${selected ? effectCard(selected) : '<p>Select a control to see where and why it acts.</p>'}${inspected?.nodes?.length ? '<p>C marks the selected control locus; it does not establish enforcement.</p>' : ''}${blocker && selected && blocker.id !== selected.id ? `<p class="earlier-block"><strong>First barrier:</strong> ${esc(blocker.title)} ${blocker.kind === 'proposed' ? 'would stop' : 'stops'} this path at step ${esc(blocker.effect.step)}, under its stated conditions.${selected.effect?.traffic === 'continues' ? ' It may stop the flow before the selected effect occurs.' : ''}</p>` : ''}`;
}
function sourceContext(s, {sources, allSources, selected, jointRequirement}) {
  if (!sources.length) return s.sourceNote || s.sources?.length ? `<p class="source-gap">${esc(s.sourceNote || 'No supplied starting position is mapped to this documented flow.')}</p>` : '';
  const selector = selected && allSources.length > 1 ? `<label class="source-choice-label" for="source-select">Alternative starting positions · choose one</label><select id="source-select">${allSources.map(source => `<option value="${esc(source.id)}" ${source.id === selected.id ? 'selected' : ''}>${esc(source.label)}</option>`).join('')}</select><p class="source-gap">These are alternative starting positions. ${selected.relatedEdges ? 'Highlighted relationships are supplied for this source.' : 'Relationship highlights retain the scenario set unless a documented flow is selected.'}</p>` : '';
  return `<section class="source-context" aria-label="Threat sources">${selector}${jointRequirement ? `<p class="source-gap">${esc(jointRequirement)}</p>` : ''}${sources.map(source => {
    const p = SourceRoles.palette[source.kind];
    return `<details class="source-card" data-source-id="${esc(source.id)}" style="--source-fill:${p.fill};--source-ink:${p.ink}"><summary><small>${esc(p.label)} · ${source.basis === 'scenario-assumption' ? 'assumed' : source.basis === 'assessment-observed' ? 'observed in assessment' : 'uncertain'}</small><strong>${esc(source.label)}</strong>${source.node === null ? '<span class="source-unmapped">Source not mapped to a component in this view</span>' : ''}</summary><p>${esc(source.description)}</p><p><strong>Starting authority:</strong> ${esc(source.authority)}</p><p>${esc(SourceRoles.basis[source.basis])}. Scenario status remains ${esc(s.status)}.</p>${refs(source.evidence)}</details>`;
  }).join('')}${s.sourceNote ? `<p class="source-gap">${esc(s.sourceNote)}</p>` : ''}</section>`;
}
function branchEvidence(routing, scenario) {
  if (!routing?.branchStates.length) return '';
  const edges = new Map(M.edges.map(edge => [edge.id, edge]));
  const nodes = new Map(M.nodes.map(node => [node.id, node]));
  return `<details class="branch-evidence"><summary>Branch evidence · ${routing.branchStates.length}</summary>${routing.branchStates.map(({branch, active, reached}, index) => {
    const chain = branch.edges.map(id => edges.get(id));
    const path = [chain[0].from, ...chain.map(edge => edge.to)].map(id => nodes.get(id).title).join(' → ');
    const step = branch.beforeStep ?? branch.afterStep;
    const timing = step === undefined ? 'No occurrence order supplied.' :
      `${branch.beforeStep === undefined ? 'After successful' : 'Before'} step ${step}: ${scenario.steps[step - 1].title}.`;
    const reach = active ? 'Active in this view.' : reached ? `Partially reached in this view (${reached} of ${chain.length} connections).` : 'Not reached in this view.';
    return `<section data-route-branch="${index}" data-path-state="${active ? 'active' : reached ? 'partial' : 'unreached'}"><h3>${esc(path)}</h3><p>${reach} ${esc(timing)}</p>${refs(branch.evidence)}</section>`;
  }).join('')}</details>`;
}
function renderPathTrace({scenario:s, route, roles, blocker, stop, continuing, hasContinuingBlock}, resolvedRoute) {
  const routing = route ? `<div class="route-picker">${s.routes.length > 1 ? `<label for="route-select">Documented flow · choose an alternative</label><select id="route-select">${s.routes.map(r => `<option value="${esc(r.id)}" ${r.id === route.id ? 'selected' : ''}>${esc(r.label)}</option>`).join('')}</select>` : `<p class="group-label">${esc(route.label)}</p>`}<p class="route-key">Filled components carry this route. Normal outlines indicate transit; orange outlines mark the scenario focus, subject to its stated confidence.</p>${refs(route.evidence)}${branchEvidence(resolvedRoute, s)}</div>` : '';
  const steps = `<div class="steps" aria-label="Ordered path">${s.steps.map((t, i) => {
    const stopped = i === stop, unreached = stop >= 0 && i > stop;
    return `<button data-step="${i}" class="${state.step === i ? 'current ' : ''}${stopped ? 'stop ' + esc(blocker.kind) : ''}${unreached ? 'unreached' : ''}" aria-pressed="${state.step === i}" ${unreached ? 'disabled' : ''}><span>${stopped ? blocker.kind === 'proposed' ? 'Proposed control · would stop at ' : 'CONTROL · STOP AT ' : unreached ? 'NOT REACHED · ' : ''}${String(i + 1).padStart(2, '0')}</span>${esc(stopped ? blocker.effect.label : t.title)}</button>`;
  }).join('')}</div>`;
  const stepText = state.step >= 0 ? `<div class="step-description">${state.step === stop ? esc(blocker.effect.reason) : esc(s.steps[state.step].description)}</div>` : '';
  return `${sourceContext(s, roles)}${routing}<p>${hasContinuingBlock ? '<strong>Assessment context:</strong> ' : ''}${esc(s.summary)}</p>${blocker ? effectCard(blocker, true) : ''}${blocker && continuing.length ? '<p>A separate barrier may stop the flow before another effect occurs.</p>' : ''}${continuing.map(c => effectCard(c, true)).join('')}${steps}${stepText}${!s.steps.length ? `<p>${esc(s.pathNote || 'Affected components only; an ordered path is not established.')}</p>` : ''}`;
}
function renderTrace(view, resolvedRoute) {
  const {scenario:s, applicable} = view;
  if (!s) return `<h2 class="trace-title">${esc(M.overviewTitle)}</h2><p>${esc(M.overview)}</p><h3 style="margin-top:18px">Evidence boundary</h3><p>${esc(M.evidenceBoundary)}</p><p>Select a scenario to keep its map, steps and controls in this workspace.</p>`;
  const context = `<details><summary>Conditions, impact & source evidence</summary><h3>Required conditions</h3><p>${esc(s.prerequisites)}</p><h3>Potential impact</h3><p>${esc(s.impact)}</p><h3>Severity & confidence</h3><p>${esc(s.calibration)}</p>${s.pathNote ? `<p><strong>Path scope:</strong> ${esc(s.pathNote)}</p>` : ''}${refs(s.evidence)}</details>`;
  let tabs = '', panels = '';
  for (const [id, label, renderPanel] of [
    ['path', 'Path trace', renderPathTrace],
    ['controls', `Controls · ${applicable.length}`, renderControls],
  ]) {
    const selected = state.tab === id;
    tabs += `<button role="tab" id="tab-${id}" data-panel="${id}" aria-controls="panel-${id}" aria-selected="${selected}" tabindex="${selected ? 0 : -1}">${label}</button>`;
    panels += `<div role="tabpanel" id="panel-${id}" aria-labelledby="tab-${id}" tabindex="0"${selected ? '' : ' hidden'}>${selected ? renderPanel(view, resolvedRoute) : ''}</div>`;
  }
  const rating = (s.priority ? ' · ' + esc(s.priority) + ' review priority' : '') +
    (s.severity ? ' · ' + esc(s.severity) + ' severity' : '');
  return `<span class="badge">${esc(s.status)}${rating}</span><h2 class="trace-title">${esc(s.title)}</h2><div class="panel-tabs" role="tablist" aria-label="Inspector view">${tabs}</div>${panels}${context}`;
}
function render(active = document.activeElement) {
  const focus = focusTarget(active), panel = document.querySelector('.detail-panel'), scroll = panel.scrollTop;
  const view = currentView();
  const {scenario:s, route, roles, inspected, proposal, blocker, stop} = view;
  state.route = route?.id || null;
  state.source = roles.selected?.id || null;
  state.control = inspected?.id ?? null;
  state.proposal = proposal;
  if (stop >= 0 && state.step > stop) state.step = stop;
  if (!s?.steps.length) state.step = -1;
  const routing = RoutePaths.resolve(M, s, route?.id, stop, blocker?.effect.arrival === true);
  $('rail').innerHTML = `<h2>${esc(M.scenarioLabel || 'Threat scenarios')} · ${M.scenarios.length}</h2><button data-scenario="" class="${!s ? 'active' : ''}">⊞ System overview</button>` + M.scenarios.map(h => `<button data-scenario="${esc(h.id)}" class="${s === h ? 'active' : ''}" aria-pressed="${s === h}"><b><span class="id">${esc(h.id)}</span>${esc(h.title)}</b><small>${esc(h.status)}</small></button>`).join('') + '<p class="help">Select a scenario to inspect its relationships and controls. Step through an ordered path when supplied.</p>';
  $('map-title').textContent = s ? s.title : M.mapTitle;
  $('map-description').textContent = s ? `${s.id} · ${s.status}${route ? ' · ' + route.label : ''}` : M.mapDescription;
  if (Array.isArray(M.overviewEdges) && !state.context)
    $('map-description').textContent += s ? ' · Architecture context retained' : ' · Primary relationships';
  $('edge-context').textContent = state.context ? 'Fewer connections' : 'More connections';
  $('edge-context').setAttribute('aria-pressed', String(state.context));
  $('trace-position').textContent = s?.steps.length ? state.step >= 0 ? `Step ${state.step + 1} / ${s.steps.length}` : 'All steps shown' : '';
  $('trace-navigation').hidden = !s?.steps.length;
  const last = stop >= 0 ? stop : (s?.steps.length || 0) - 1;
  $('trace-navigation').innerHTML = `<button id="previous" aria-label="Previous path step" ${state.step <= 0 ? 'disabled' : ''}>← Previous</button><button id="next" aria-label="Next path step" ${!s?.steps.length || state.step >= last ? 'disabled' : ''}>Next →</button><button id="full" title="Clear the step highlight; keep the selected route and architecture visible" ${state.step < 0 ? 'disabled' : ''}>Clear step</button>`;
  $('trace').innerHTML = renderTrace(view, routing);
  renderMap(view, routing); renderInspector(view); hash(); panel.scrollTop = scroll; restoreFocus(focus);
}
function renderInspector({scenario:s, roles}) {
  const n = M.nodes.find(n => n.id === state.node);
  $('inspector').classList.toggle('hidden', !n);
  if (!n) { $('inspector').innerHTML = ''; return; }
  const role = roles.nodes.get(n.id);
  $('inspector').innerHTML = `<button class="close" id="close-inspector">Close</button><div class="eyebrow">COMPONENT</div><h2>${esc(n.title)}</h2>${n.subtitle ? `<p>${esc(n.subtitle)}</p>` : ''}${role ? `<p class="source-inspect" style="--source-fill:${role.fill};--source-ink:${role.ink}"><strong>${esc(role.label)}</strong>${role.items.map(item => `<br>${esc(item.label)}${item.authority ? `: ${esc(item.authority)}` : ''}`).join('')}</p>${refs([...new Set(role.items.flatMap(item => item.evidence))])}` : ''}<p>${esc(n.description)}</p>${s ? `<p><strong>${esc(s.id)} remains selected.</strong> ${esc(s.prerequisites)}</p>` : ''}${refs(n.evidence)}`;
}
function markerSvg(c, isBarrier, placement) {
  const e = c.effect, marker = e?.marker;
  if (!marker) return '';
  const edge = M.edges.find(x => x.id === e.edge), split = ControlEffects.split(edge.points, marker.at);
  const [px, py] = isBarrier && e.arrival ? edge.points.at(-1) : split.point, [nx, ny] = split.normal, color = controlColor(c);
  const {x,y,w,h} = placement, label = placement.lines;
  const center = [Math.max(x + 12, Math.min(px, x + w - 12)), Math.max(y, Math.min(py, y + h))];
  return `<g data-control-inspect="${esc(c.id)}" data-barrier="${isBarrier}" data-arrival="${isBarrier && e.arrival === true}" tabindex="0" role="button" aria-label="Inspect ${esc(c.title)}: ${esc(ControlEffects.caption(c))}" style="cursor:pointer"><title>${esc(ControlEffects.caption(c))}. ${esc(e.reason)} ${esc(e.conditions)}</title><path d="M${esc(px)} ${esc(py)} L${esc(center[0])} ${esc(center[1])}" stroke="${color}" stroke-width="1.2" stroke-dasharray="4 4" fill="none"/>${isBarrier && !e.arrival ? `<path d="M${esc(px - nx * 14)} ${esc(py - ny * 14)} L${esc(px + nx * 14)} ${esc(py + ny * 14)}" stroke="${color}" stroke-width="5"/><circle cx="${esc(px)}" cy="${esc(py)}" r="9" fill="${color}" stroke="white" stroke-width="2"/><path d="M${esc(px - 4)} ${esc(py)} h8" stroke="white" stroke-width="2"/>` : `<circle cx="${esc(px)}" cy="${esc(py)}" r="7" fill="white" stroke="${color}" stroke-width="2"/>`}<rect data-caption="${esc(placement.id)}" data-caption-kind="control" data-layout-unresolved="${placement.conflicts>0}" x="${esc(x)}" y="${esc(y)}" width="${esc(w)}" height="${esc(h)}" rx="7" fill="${c.kind === 'proposed' ? '#f7efff' : '#eaf6ef'}" stroke="${color}" stroke-width="1.5" ${c.kind === 'proposed' ? 'stroke-dasharray="5 3"' : ''}/><text x="${esc(x + 12)}" y="${esc(y + 18)}" fill="${color}" font-size="10" font-weight="700">${esc(ControlEffects.basis(c))}</text>${label.map((t, i) => `<text x="${esc(x + 12)}" y="${esc(y + 40 + i * placement.lineHeight)}" fill="${color}" font-size="16" font-weight="600">${esc(t)}</text>`).join('')}</g>`;
}
function renderMap({scenario:s, roles, applicable, inspected, blocker, stop}, routing) {
  const selected = inspected || (!blocker ? applicable.find(c => c.kind === 'existing' && c.effect?.marker) : null);
  const path = s?.steps || [], edgesOnPath = new Map(path.map((t, i) => [t.edge, i]));
  const arrived = blocker?.effect.arrival === true;
  const visibleSteps = s ? state.step < 0 ? path.filter((t, i) => stop < 0 || i <= stop) : [path[state.step]] : [];
  const activeEdges = routing?.activeEdges || new Set([...visibleSteps.filter(Boolean).map(t => t.edge), ...(!path.length ? roles.relatedEdges : [])]);
  const activeNodes = routing?.activeNodes || new Set([...visibleSteps.filter(Boolean).flatMap(t => t === path[stop] && !arrived ? [t.from] : [t.from, t.to]), ...(!path.length ? roles.relatedNodes : [])]);
  const downstream = routing?.unreachedNodes || new Set(stop >= 0 ? path.slice(stop + (arrived ? 1 : 0)).map(t => t.to) : []);
  const selectedEdges = new Set([...activeEdges, ...(routing?.unreachedEdges || []),
    ...path.map(t => t.edge), ...(selected?.edges || []),
    ...[selected?.effect?.edge, blocker?.effect?.edge].filter(Boolean)]);
  const primaryEdges = new Set(M.overviewEdges || M.edges.map(e => e.id));
  $('edge-context').hidden = !M.edges.some(e => !primaryEdges.has(e.id) && !selectedEdges.has(e.id));
  const visibleEdges = M.edges.filter(e => state.context || primaryEdges.has(e.id) || selectedEdges.has(e.id));
  const edgeStates = new Map(visibleEdges.map(e => {
    const index=edgesOnPath.get(e.id), active=activeEdges.has(e.id);
    const controlAssociated=!!(selected?.edges?.includes(e.id) || selected?.effect?.edge===e.id);
    const stopped=!!blocker && !arrived && index===stop;
    const unreached=routing ? routing.unreachedEdges.has(e.id) : stop>=0 && index>stop;
    const highlighted=stopped || (!unreached && (active || controlAssociated));
    const split=stopped ? ControlEffects.split(e.points,blocker.effect.marker.at) : null;
    return [e.id,{index,active,controlAssociated,stopped,unreached,highlighted,split}];
  }));
  const markerControls = [...(blocker ? [{c:blocker,barrier:true}] : []), ...(selected?.effect?.marker && selected.id!==blocker?.id && (selected.effect.outcome!=='blocks' || selected.effect.traffic==='continues') ? [{c:selected,barrier:false}] : [])];
  const captionItems = [
    ...markerControls.map(({c})=>({id:'control:'+c.id,kind:'control',priority:0,text:c.effect.label,size:16,weight:600,widths:[...new Set([c.effect.marker.w,Math.min(300,c.effect.marker.w+60),Math.max(160,c.effect.marker.w-40)].map(w=>Math.max(w,measureSvgText(ControlEffects.basis(c),10,700).w+24)-24))],cardWidth:c.effect.marker.w,anchor:[c.effect.marker.x+c.effect.marker.w/2,c.effect.marker.y+36]})),
    ...visibleEdges.filter(e=>e.label).map(e=>({id:'edge:'+e.id,kind:'edge',priority:edgeStates.get(e.id).highlighted?1:3,text:e.label,size:13,weight:400,widths:[180,140,220,100],edge:e,anchor:[e.labelX,e.labelY-4]})),
    ...(M.regions||[]).map(r=>({id:'region:'+r.id,kind:'region',priority:2,text:r.title,size:14,weight:600,widths:[...new Set([Math.max(40,r.w-24),Math.min(420,r.w+96),...[360,220,160,120,90].map(w=>Math.max(40,Math.min(w,r.w-24)))])],region:r,anchor:[r.x+12+Math.min(measureSvgText(r.title,14,600).w,r.w-24)/2,r.y+17]}))
  ];
  const layoutEdges=visibleEdges.map(e=>{
    const {highlighted,split}=edgeStates.get(e.id);
    return {...e,layoutActive:highlighted,layoutActivePoints:split ? split.before : e.points};
  });
  const layoutKey=JSON.stringify([captionItems,M.nodes.map(n=>[n.x,n.y,n.w,n.h]),layoutEdges.map(e=>[e.id,e.points,e.layoutActive,e.layoutActivePoints]),M.canvas,typeof getComputedStyle==='function'?getComputedStyle($('map')).fontFamily:'Arial,sans-serif']);
  let layout=mapLayoutCache.get(layoutKey);
  if(!layout){
    layout=SvgLayout.plan(captionItems,M.nodes,layoutEdges,M.canvas,measureSvgText);
    if(mapLayoutCache.size>=64)mapLayoutCache.delete(mapLayoutCache.keys().next().value);
    mapLayoutCache.set(layoutKey,layout);
  }
  const layoutIssues=[...layout.values()].filter(p=>p.conflicts>0).map(p=>({id:p.id,kind:p.kind,conflicts:p.conflicts}));
  const heads=SvgLayout.heads(visibleEdges.filter(e=>{
    const {stopped,unreached}=edgeStates.get(e.id);
    return !stopped && !unreached;
  }),e=>edgeStates.get(e.id).highlighted?1:0);
  const arrowId = head => 'arrow-'+String(head.size).replace('.','_');
  const markerSizes=[...new Set([...heads.values()].map(h=>h.size))];
  const defs='<defs>'+markerSizes.map(size=>`<marker id="${arrowId({size})}" markerUnits="userSpaceOnUse" viewBox="0 0 8 6" refX="8" refY="3" markerWidth="${size}" markerHeight="8" preserveAspectRatio="none" orient="auto"><path d="M0 0L8 3L0 6Z" fill="context-stroke"/></marker>`).join('')+'</defs>';
  const regions=(M.regions||[]).map(r=>`<rect x="${esc(r.x)}" y="${esc(r.y)}" width="${esc(r.w)}" height="${esc(r.h)}" rx="12" fill="#eef4f2" fill-opacity=".5" stroke="#afc8bf" stroke-dasharray="5 5"/>${captionSvg(layout.get('region:'+r.id),'#607e76',r)}`).join('');
  // Visibility includes unreached paths; paint priority follows actual highlighting.
  const mutedEdges = [], highlightedEdges = [];
  visibleEdges.forEach(e => {
    const {index,active,controlAssociated,stopped,unreached,highlighted,split} = edgeStates.get(e.id);
    const color = controlAssociated && !stopped ? controlColor(selected) : active ? '#bc541e' : '#9db2bc';
    let body;
    if (stopped) {
      mutedEdges.push(`<g data-edge-tail="${esc(e.id)}" data-path-state="unreached" aria-hidden="true"><polyline data-route-part="unreached" points="${pointsText(split.after)}" fill="none" stroke="#a8b6bd" stroke-width="1.6" stroke-dasharray="5 6" opacity=".5"/></g>`);
      body = `<polyline data-route-part="before" points="${pointsText(split.before)}" fill="none" stroke="#bc541e" stroke-width="3" ${e.conditional ? 'stroke-dasharray="7 5"' : ''}/>`;
    } else body = `<polyline points="${pointsText(SvgLayout.clean(e.points))}" fill="none" stroke="${color}" stroke-width="${active && state.step >= 0 && index === state.step ? 4.5 : active || controlAssociated ? 3 : 1.6}" ${e.conditional || unreached ? 'stroke-dasharray="6 5"' : ''} ${heads.get(e.id)?.visible ? `marker-end="url(#${arrowId(heads.get(e.id))})"` : ''}/>`;
    const layer = highlighted ? highlightedEdges : mutedEdges;
    layer.push(`<g data-edge="${esc(e.id)}" data-path-state="${stopped ? 'stopped' : unreached ? 'unreached' : active ? 'active' : 'context'}" opacity="${stopped ? 1 : unreached ? .35 : s && !active && !controlAssociated ? .65 : 1}">${body}<title>${esc(e.label || e.id)}: ${esc(e.from)} → ${esc(e.to)}${heads.get(e.id)?.shared>1 ? ' · shared destination arrow' : ''}</title>${captionSvg(layout.get('edge:'+e.id),active ? '#995122' : '#647e87')}</g>`);
  });
  const edges = `<g data-edge-layer="muted">${mutedEdges.join('')}</g><g data-edge-layer="highlighted">${highlightedEdges.join('')}</g>`;
  const nodes = M.nodes.map(n => {
    const a = activeNodes.has(n.id), co = selected?.nodes?.includes(n.id), muted = downstream.has(n.id) && !a;
    const role = roles.nodes.get(n.id);
    const focused = a && !!s?.focusNodes?.includes(n.id), transit = a && !focused;
    const transport = transit && !!(routing || path.length);
    const relation = focused ? 'focus' : transit ? (transport ? 'transit' : 'related') : 'context';
    const stroke = transport ? '#b5c9cd' : state.node === n.id ? '#326d83' : co ? controlColor(selected) : focused ? '#bc541e' : '#b5c9cd';
    const nums = path.flatMap((t, i) => t.to === n.id && (stop < 0 || i < stop) ? [i + 1] : []);
    const roleText = role ? `, ${role.label}: ${role.items.map(item => item.label).join('; ')}` : '';
    const badge = role?.kind === 'compromised-component' && role.items.every(item => item.basis === 'scenario-assumption') ? 'ASSUMED COMPROMISE' : role?.badge;
    const owner = inspected?.nodes?.includes(n.id);
    const ownerText = owner ? `, selected control locus: ${inspected.title}` : '';
    const ownerBadge = owner ? `<g data-control-owner="${esc(inspected.id)}"><title>Selected control locus: ${esc(inspected.title)}</title><circle cx="${esc(n.x + n.w - 11)}" cy="${esc(n.y + n.h - 11)}" r="9" fill="${controlColor(inspected)}" stroke="white" stroke-width="1.5"/><text x="${esc(n.x + n.w - 11)}" y="${esc(n.y + n.h - 8)}" fill="white" text-anchor="middle" font-size="9" font-weight="700">C</text></g>` : '';
    const nodeText=SvgLayout.nodeRows(n,role ? badge : null,measureSvgText);
    if(nodeText.overflow)layoutIssues.push({id:'node:'+n.id,kind:'node-text',conflicts:1});
    const textRows=nodeText.rows.map(row=>`<text data-node-text="${row.key}" x="${esc(n.x+10)}" y="${esc(row.y)}" fill="${row.key==='role'?role.ink:row.key==='title'?'#24414c':'#68818a'}" font-size="${row.size}" font-weight="${row.weight}">${esc(row.text)}</text>`).join('');
    return `<g data-node="${esc(n.id)}" data-source-kind="${role?.source ? esc(role.kind) : ''}" data-participant-role="${role && !role.source ? esc(role.kind) : ''}" data-route-role="${relation}" data-path-state="${muted ? 'unreached' : a ? 'active' : 'context'}" tabindex="0" role="button" aria-label="Inspect ${esc(n.title)}${esc(roleText)}${esc(ownerText)}${transport ? ', transit on selected route' : transit ? ', related component; order unestablished' : focused ? ', scenario focus' : ''}" style="cursor:pointer" opacity="${muted ? .4 : s && !a && !co && !role?.source ? .7 : 1}"><title>${esc([n.title,n.subtitle,n.description].filter(Boolean).join(" · "))}${esc(roleText)}${esc(ownerText)}${role?.source ? ' This role is the selected scenario’s starting condition, not a newly verified compromise.' : ''}${transport ? ' Traversed by the selected route; no weakness is attributed by this highlight.' : transit ? ' Related to the scenario; no traversal order or weakness is attributed by this highlight.' : ''}</title><rect x="${esc(n.x)}" y="${esc(n.y)}" width="${esc(n.w)}" height="${esc(n.h)}" rx="8" fill="${role?.fill || (a ? '#fff0d5' : n.kind === 'asset' ? '#edf4f6' : n.kind === 'actor' ? '#f2f6f4' : '#fff')}" stroke="${stroke}" stroke-width="${transport ? 1.4 : focused || co || state.node === n.id ? 2.4 : 1.4}" ${co && !transport && selected.kind === 'proposed' ? 'stroke-dasharray="5 3"' : ''}/>${textRows}${ownerBadge}${nums.length ? `<circle cx="${esc(n.x + n.w - 2)}" cy="${esc(n.y)}" r="11" fill="#bc541e" stroke="white" stroke-width="2"/><text x="${esc(n.x + n.w - 2)}" y="${esc(n.y + 4)}" text-anchor="middle" font-size="11" font-weight="700" fill="white">${nums.join(',')}</text>` : ''}</g>`;
  }).join('');
  const markers = markerControls.map(({c,barrier})=>markerSvg(c,barrier,layout.get('control:'+c.id))).join('');
  $('map').setAttribute('data-layout-status',layoutIssues.length?'unresolved':'clear');
  $('map').setAttribute('data-layout-issues',JSON.stringify(layoutIssues));
  $('map').setAttribute('viewBox', `0 0 ${M.canvas.width} ${M.canvas.height}`);
  $('map').setAttribute('aria-label', `${M.title}${s ? ' — ' + s.title : ''}${blocker ? ' — ' + ControlEffects.caption(blocker) : ''}`);
  $('map').innerHTML = defs + `<g id="viewport">${regions}${edges}${nodes}${markers}</g>`;
  const legendRoles = [...new Set([...roles.sources.map(source => source.kind), ...[...roles.nodes.values()].filter(role => !role.source).map(role => role.kind)])];
  $('source-legend').innerHTML = legendRoles.map(kind => `<span class="source-key"><i style="background:${SourceRoles.palette[kind].fill};border-color:${SourceRoles.palette[kind].ink}"></i>${esc(SourceRoles.palette[kind].label)}</span>`).join('');
  document.querySelector('.legend .risk').textContent = s && !routing && !path.length ? 'Scenario relationships' : 'Selected route';
  document.querySelector('.legend .transit').textContent = s && !routing && !path.length ? 'Related component · normal outline' : 'On route · normal outline';
  transform();
}
function transform() { $('viewport').setAttribute('transform', `translate(${state.x} ${state.y}) scale(${state.zoom})`); }
function showEvidence(id) {
  const e = evidence(id);
  $('dialog-content').innerHTML = `<div class="eyebrow">SUPPLIED ASSESSMENT EVIDENCE</div><h2 id="evidence-title">${esc(e.label)}</h2><p>Exact quotation from the supplied assessment${e.startLine ? ` · lines ${esc(e.startLine)}–${esc(e.endLine)}` : ''}.</p><blockquote>${esc(e.quote)}</blockquote>${e.paths?.length ? `<h3>Paths cited by the assessment</h3><p>${e.paths.map(esc).join('<br>')}</p>` : ''}<p>The explorer preserves the assessment’s attribution. It adds no independent code or runtime verification.</p>`;
  $('dialog').showModal();
}
document.addEventListener('click', event => {
  const t = event.target.closest('button,[data-node],[data-control-inspect]');
  if (!t) return;
  if (t.hasAttribute('data-scenario')) {
    state.scenario = t.dataset.scenario || null; state.route = null; state.source = null; state.step = -1; state.control = null; state.proposal = null; state.node = null; state.tab = 'path';
    document.querySelector('.detail-panel').scrollTop = 0; render();
  } else if (t.hasAttribute('data-step')) { state.step = Number(t.dataset.step); render(); }
  else if (t.hasAttribute('data-panel')) { state.tab = t.dataset.panel; render(t); }
  else if (t.hasAttribute('data-control-inspect')) {
    state.control = t.dataset.controlInspect; state.tab = 'controls';
    document.querySelector('.detail-panel').scrollTop = 0;
    render(null);
    $('panel-controls').querySelector('[data-control="' + CSS.escape(t.dataset.controlInspect) + '"]')?.focus();
  } else if (t.hasAttribute('data-control')) {
    const c = currentView().applicable.find(c => c.id === t.dataset.control);
    if (!c) return;
    if (c.kind === 'proposed') {
      const turnOff = state.proposal === c.id;
      state.proposal = turnOff ? null : c.id; state.control = turnOff ? null : c.id; state.step = -1;
    } else state.control = state.control === c.id ? null : c.id;
    render();
  } else if (t.hasAttribute('data-node')) {
    state.node = t.dataset.node; render();
    if (event.detail === 0) $('close-inspector').focus();
    else $('inspector').scrollIntoView({block:'nearest'});
  } else if (t.hasAttribute('data-evidence')) showEvidence(t.dataset.evidence);
  else if (t.id === 'previous') { state.step--; render(); }
  else if (t.id === 'next') { state.step++; render(); }
  else if (t.id === 'full') { state.step = -1; state.tab = 'path'; render(); }
  else if (t.id === 'edge-context') { state.context = !state.context; render(); }
  else if (t.id === 'close-inspector') {
    const node = state.node;
    state.node = null;
    render(null);
    $('map').querySelector(`[data-node="${CSS.escape(node)}"]`)?.focus();
  }
});
$('trace').addEventListener('keydown', event => {
  const {key, target, altKey, ctrlKey, metaKey, shiftKey} = event;
  if (!target.dataset.panel || altKey || ctrlKey || metaKey || shiftKey) return;
  const other = target.dataset.panel === 'path' ? 'controls' : 'path';
  const next = {Home:'path', End:'controls', ArrowLeft:other, ArrowRight:other}[key];
  if (!next) return;
  event.preventDefault();
  if (next !== state.tab) { state.tab = next; render(); }
});
document.addEventListener('change', event => {
  if (event.target.id === 'route-select') {
    state.route = event.target.value; state.source = null; state.step = -1; state.node = null;
    render();
  } else if (event.target.id === 'source-select') {
    state.source = event.target.value; state.node = null;
    render();
  }
});
$('map').addEventListener('keydown', e => {
  if ((e.key === 'Enter' || e.key === ' ') && (e.target.dataset.node || e.target.dataset.controlInspect)) {
    e.preventDefault(); e.target.dispatchEvent(new MouseEvent('click', {bubbles:true}));
  }
});
$('close-dialog').onclick = () => $('dialog').close();
$('fit').onclick = () => { state.zoom = 1; state.x = state.y = 0; transform(); };
function zoom(k) { const z = Math.max(.5, Math.min(3, state.zoom * k)), r = z / state.zoom; state.x = M.canvas.width / 2 - (M.canvas.width / 2 - state.x) * r; state.y = M.canvas.height / 2 - (M.canvas.height / 2 - state.y) * r; state.zoom = z; transform(); }
$('in').onclick = () => zoom(1.2); $('out').onclick = () => zoom(1 / 1.2);
let drag = null;
$('map').onpointerdown = e => { if (e.target.closest('[data-node],[data-control-inspect]')) return; drag = {x:e.clientX, y:e.clientY, px:state.x, py:state.y}; $('map').setPointerCapture(e.pointerId); };
$('map').onpointermove = e => { if (!drag) return; const r = $('map').getBoundingClientRect(), scale = Math.min(r.width / M.canvas.width, r.height / M.canvas.height); state.x = drag.px + (e.clientX - drag.x) / scale; state.y = drag.py + (e.clientY - drag.y) / scale; transform(); };
$('map').onpointerup = $('map').onpointercancel = () => drag = null;
function download(data, type, name) { const a = document.createElement('a'), url = URL.createObjectURL(new Blob([data], {type})); a.href = url; a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000); }
function exportMapSvg() {
  const clone = $('map').cloneNode(true);
  const {scenario:s, route, roles, inspected, blocker, controls, continuing, hasContinuingBlock} = currentView();
  const c = inspected || blocker || continuing[0];
  const kinds = [...new Set([...roles.nodes.values()].map(role => role.kind))];
  clone.querySelector('#viewport').removeAttribute('transform');
  for (const graphic of clone.querySelectorAll('[data-node],[data-control-inspect]')) {
    graphic.removeAttribute('tabindex');
    graphic.removeAttribute('style');
    graphic.setAttribute('role', 'img');
    graphic.setAttribute('aria-label', graphic.getAttribute('aria-label').replace(/^Inspect /, ''));
  }
  const qualifiedCaption = control => `${ControlEffects.basis(control)} · ${ControlEffects.caption(control)}`;
  const foot = [s ? `${s.id}: ${s.title} · ${s.status}` : M.title,
    Array.isArray(M.overviewEdges) && !state.context ? 'Primary architecture connections remain visible; additional connections are available in the HTML.' : '',
    s && !route && !s.steps.length ? 'Amber fill: related components; order unestablished · orange outline: scenario focus · teal: existing control · purple: proposed control' : 'Amber fill: on selected route · normal outline: transit · orange outline: scenario focus · teal: existing control · purple: proposed control',
    kinds.length ? 'Role fills: ' + kinds.map(kind => `${SourceRoles.palette[kind].colorName}: ${SourceRoles.palette[kind].label}`).join(' · ') : '',
    roles.jointRequirement,
    ...roles.sources.map(source => `Threat source: ${source.label} (${SourceRoles.palette[source.kind].label}; ${SourceRoles.basis[source.basis]}${source.node === null ? '; not mapped on diagram' : ''}). Starting authority: ${source.authority}`),
    route ? `Documented flow: ${route.label}` : s && !s.steps.length ? (roles.selected?.relatedNodes ? 'Related components: supplied for selected starting position; order unestablished.' : 'Related components: shared scenario set; order unestablished.') : '',
    hasContinuingBlock ? `Assessment context: ${s.summary}` : '',
    inspected?.nodes?.length ? `C badge: selected control locus for ${inspected.title}; not proof of enforcement.` : '',
    blocker ? `${qualifiedCaption(blocker)}: ${blocker.effect.label}. ${blocker.effect.conditions} ${blocker.effect.residual}` : '',
    ...continuing.map(item => `${qualifiedCaption(item)}: ${item.effect.label}. ${item.effect.conditions} ${item.effect.residual}${blocker ? ' A separate barrier may stop the flow before this effect occurs.' : ''}`),
    c && c.id !== blocker?.id && !controls.some(item => item.id === c.id && item.effect.traffic === 'continues') ? `${qualifiedCaption(c)}: ${c.title}${c.effect ? `. ${c.effect.conditions} ${c.effect.residual}` : ''}` : '',
    !blocker && !c ? M.exportNote || 'Assessment evidence; no runtime validation implied.' : ''];
  const lines = foot.filter(Boolean).flatMap(line => SvgLayout.lines(xmlText(line), M.canvas.width - 40, 14, 400, measureSvgText));
  const height = lines.length * 22 + 30;
  clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg'); clone.setAttribute('viewBox', `0 0 ${M.canvas.width} ${M.canvas.height + height}`); clone.setAttribute('width', M.canvas.width); clone.setAttribute('height', M.canvas.height + height); clone.setAttribute('style', `font-family:${typeof getComputedStyle === 'function' ? getComputedStyle($('map')).fontFamily : 'Arial,sans-serif'};background:#fbfcfb`);
  clone.insertAdjacentHTML('beforeend', `<rect x="0" y="${esc(M.canvas.height)}" width="${esc(M.canvas.width)}" height="${height}" fill="#fbfcfb"/>${lines.map((line, i) => `<text x="20" y="${esc(M.canvas.height + 25 + i * 22)}" font-size="14" fill="#49616b">${esc(line)}</text>`).join('')}`);
  return xmlText(new XMLSerializer().serializeToString(clone));
}
$('svg-download').onclick = () => download(exportMapSvg(), 'image/svg+xml', 'threat-model-map.svg');
$('html-download').onclick = () => { const clone = document.documentElement.cloneNode(true); clone.querySelector('dialog').removeAttribute('open'); download('<!doctype html>\n' + clone.outerHTML, 'text/html', 'threat-model-explorer.html'); };
$('brand').innerHTML = esc(M.brand) + '<small>THREAT MODEL EXPLORER</small>';
$('title').textContent = M.title; $('subtitle').textContent = M.subtitle; $('snapshot').textContent = M.snapshotLabel;
$('assessment').textContent = assessment; $('metadata').innerHTML = (M.metadata || []).map(m => `<h3>${esc(m.label)}</h3><p>${esc(m.value)}</p>`).join('');
$('footer').textContent = M.footer; document.title = M.title;
window.addEventListener('hashchange', readHash); readHash();
