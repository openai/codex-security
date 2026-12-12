// Opt-in real Chromium smoke test; see README.md for prerequisites and invocation.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {EventEmitter, once} from 'node:events';
import {copyFile, mkdir, mkdtemp, readFile, rm} from 'node:fs/promises';
import {createServer} from 'node:http';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import test from 'node:test';
import {buildExplorer} from '../build-explorer.mjs';
import {fixture} from './fixture.mjs';

// Only the CDP requests needed by this workflow; Chrome's pipe avoids a debug port.
function launchChrome(executable, profile) {
  const child = spawn(executable, [
    '--headless', '--remote-debugging-pipe', `--user-data-dir=${profile}`,
    '--no-first-run', '--no-default-browser-check', '--disable-background-networking',
    '--window-size=1440,1000', 'about:blank',
  ], {stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe']});
  const events = new EventEmitter(), pending = new Map();
  let id = 0, buffer = '', stderr = '', failure;
  child.stderr.setEncoding('utf8').on('data', data => { stderr += data; });
  function fail(error) {
    failure = error;
    for (const request of pending.values()) request.reject(error);
    events.emit('failure', error);
  }
  child.on('error', fail);
  child.on('exit', code => fail(new Error(`Chromium exited (${code}): ${stderr}`)));
  child.stdio[3].on('error', fail);
  child.stdio[4].setEncoding('utf8').on('data', data => {
    buffer += data;
    let boundary;
    while ((boundary = buffer.indexOf('\0')) !== -1) {
      const message = JSON.parse(buffer.slice(0, boundary));
      buffer = buffer.slice(boundary + 1);
      if (message.id) {
        const request = pending.get(message.id);
        if (message.error) request?.reject(new Error(JSON.stringify(message.error)));
        else request?.resolve(message.result);
      } else if (message.method === 'Runtime.exceptionThrown') {
        fail(new Error(message.params.exceptionDetails.exception?.description || message.params.exceptionDetails.text));
      } else events.emit(message.method, message.params);
    }
  });
  return {
    async send(method, params = {}, sessionId) {
      if (failure) throw failure;
      const requestId = ++id;
      let timer;
      try {
        return await new Promise((resolve, reject) => {
          timer = setTimeout(() => reject(new Error(`CDP timeout: ${method}\n${stderr}`)), 15_000);
          pending.set(requestId, {resolve, reject});
          child.stdio[3].write(JSON.stringify({id: requestId, method, params, sessionId}) + '\0');
        });
      } finally { clearTimeout(timer); pending.delete(requestId); }
    },
    async event(method, predicate = () => true) {
      if (failure) throw failure;
      let listener, rejectListener, timer;
      try {
        return await new Promise((resolve, reject) => {
          listener = value => { if (predicate(value)) resolve(value); };
          rejectListener = reject;
          events.on(method, listener).on('failure', rejectListener);
          timer = setTimeout(() => reject(new Error(`No ${method} event from Chromium`)), 15_000);
        });
      } finally {
        clearTimeout(timer);
        events.off(method, listener).off('failure', rejectListener);
      }
    },
    async close() {
      if (!child.pid || child.exitCode !== null || child.signalCode !== null) return;
      const exited = once(child, 'exit');
      child.kill();
      const timer = setTimeout(() => child.kill('SIGKILL'), 5_000);
      try { await exited; } finally { clearTimeout(timer); }
    },
  };
}

test('inspector keyboard navigation preserves the selected route and detection basis in SVG exports', {timeout: 60_000}, async t => {
  assert.ok(process.env.CHROME_PATH, 'Set CHROME_PATH to an installed Chrome/Chromium executable; this check never skips.');
  const work = await mkdtemp(join(tmpdir(), 'threat-model-browser-'));
  let server, chrome;
  t.after(async () => {
    await chrome?.close();
    if (server?.listening) await new Promise(resolve => server.close(resolve));
    await rm(work, {recursive: true, force: true});
  });
  const input = fixture();
  input.model.nodes[0].description = 'Trace \x1b 🧪';
  input.model.scenarios[0].title += ' ' + 'com.example.gateway.'.repeat(4) + '\x1b'.repeat(45);
  const htmlPath = buildExplorer(work, input, process.env.BROWSER_SMOKE_SKILL_DIR || undefined);
  const downloadPath = join(work, 'downloads');
  await mkdir(downloadPath);
  const html = await readFile(htmlPath);
  server = createServer((_request, response) => {
    response.writeHead(200, {'Content-Type': 'text/html; charset=utf-8'}).end(html);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  chrome = launchChrome(process.env.CHROME_PATH, join(work, 'profile'));
  t.diagnostic(JSON.stringify(await chrome.send('Browser.getVersion')));
  await chrome.send('Browser.setDownloadBehavior', {behavior: 'allow', downloadPath, eventsEnabled: true});
  const {targetId} = await chrome.send('Target.createTarget', {url: 'about:blank'});
  const {sessionId} = await chrome.send('Target.attachToTarget', {targetId, flatten: true});
  const send = (method, params) => chrome.send(method, params, sessionId);
  await send('Page.enable');
  await send('Runtime.enable');
  const evaluate = async expression => {
    const {result, exceptionDetails} = await send('Runtime.evaluate', {expression, returnByValue: true, awaitPromise: true});
    assert.equal(exceptionDetails, undefined, JSON.stringify(exceptionDetails));
    return result.value;
  };
  const loaded = chrome.event('Page.loadEventFired');
  await send('Page.navigate', {url: `http://127.0.0.1:${server.address().port}/explorer.html`});
  await loaded;
  await evaluate('document.fonts.ready.then(() => true)');
  async function node(selector) {
    const {root} = await send('DOM.getDocument');
    const {nodeId} = await send('DOM.querySelector', {nodeId: root.nodeId, selector});
    assert.notEqual(nodeId, 0, `Missing real DOM element: ${selector}`);
    return nodeId;
  }
  async function click(selector) {
    const nodeId = await node(selector);
    await send('DOM.scrollIntoViewIfNeeded', {nodeId});
    const {model: box} = await send('DOM.getBoxModel', {nodeId});
    const x = (box.content[0] + box.content[4]) / 2, y = (box.content[1] + box.content[5]) / 2;
    await send('Input.dispatchMouseEvent', {type: 'mousePressed', x, y, button: 'left', clickCount: 1});
    await send('Input.dispatchMouseEvent', {type: 'mouseReleased', x, y, button: 'left', clickCount: 1});
  }
  // On narrow screens the inspector opens below the map.
  await send('Emulation.setDeviceMetricsOverride', {width: 380, height: 550, deviceScaleFactor: 1, mobile: false});
  const visibleFocus = () => evaluate(`(() => {
    const el = document.activeElement, box = el.getBoundingClientRect();
    const center = document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
    return el.contains(center) ? el.id || el.dataset.node || el.dataset.control || el.dataset.step : null;
  })()`);
  await evaluate('document.querySelector("[data-node=gateway]").focus()');
  await press('Enter');
  assert.equal(await visibleFocus(), 'close-inspector');
  await press(' ');
  assert.equal(await visibleFocus(), 'gateway');
  await press('Enter');
  await evaluate(`new Promise(resolve => {
    window.addEventListener('hashchange', () => resolve(), {once: true});
    location.hash = '#scenario=H1';
  })`);
  assert.equal(await evaluate('document.activeElement.dataset.scenario'), 'H1');
  await click('[data-scenario="H1"]');
  assert.equal(await evaluate(`['.workspace', '.rail button.active', '.detail-panel'].every(selector => {
    const element = document.querySelector(selector);
    return element.scrollWidth <= element.clientWidth;
  })`), true);
  await evaluate('document.querySelector("#next").focus()');
  await press(' ');
  assert.equal(await evaluate('document.activeElement.dataset.step'), '0');
  assert.equal(await visibleFocus(), '0');
  await evaluate('document.querySelector("#full").focus()');
  await press(' ');
  assert.equal(await visibleFocus(), 'next');
  await click('[data-panel="controls"]');
  await evaluate('document.querySelector("#next").focus()');
  await press(' ');
  assert.equal(await visibleFocus(), 'full');
  await press(' ');
  for (const panel of ['trace', 'map']) {
    await evaluate(`document.querySelector('#${panel} [data-control-inspect="filter"]').focus()`);
    await press(panel === 'trace' ? ' ' : 'Enter');
    assert.equal(await visibleFocus(), 'filter');
    assert.equal(await evaluate('document.activeElement.ariaPressed'), 'true');
    await click('[data-panel="path"]');
  }
  await node('#route-select');
  await evaluate(`(() => {
    const select = document.querySelector('#route-select');
    select.focus();
    select.value = 'alternate-route';
    select.dispatchEvent(new Event('change', {bubbles: true}));
  })()`);
  assert.equal(await evaluate('document.querySelector("#route-select").value'), 'alternate-route');
  assert.equal(await visibleFocus(), 'route-select');
  await send('Emulation.clearDeviceMetricsOverride');
  async function press(key, modifiers = 0) {
    for (const type of ['keyDown', 'keyUp'])
      await send('Input.dispatchKeyEvent', {type, key, code: key === ' ' ? 'Space' : key, modifiers, windowsVirtualKeyCode: {Tab: 9, ' ': 32}[key]});
  }
  for (const target of ['panel', 'tab']) {
    await click('[data-panel="controls"]');
    if (target === 'panel') await press('Tab');
    assert.equal(await evaluate('document.activeElement.id'), target + '-controls');
    await evaluate(`new Promise(resolve => {
      window.addEventListener('hashchange', () => resolve(), {once: true});
      location.hash = '#scenario=H1&route=alternate-route';
    })`);
    assert.equal(await evaluate('document.activeElement.id'), target + '-path');
  }
  for (const [key, selected, modifiers = 0] of [
    ['ArrowLeft', 'path', 1], // Alt+Left belongs to the browser.
    ['ArrowRight', 'controls'], ['ArrowRight', 'path'],
    ['End', 'controls'], ['Home', 'path'], ['ArrowLeft', 'controls'],
  ]) {
    await press(key, modifiers);
    const tabs = await evaluate(`[...document.querySelectorAll('[role=tab]')].map(tab => {
      const panel = document.getElementById(tab.getAttribute('aria-controls'));
      return {id: tab.dataset.panel, focused: tab === document.activeElement, tabIndex: tab.tabIndex,
        selected: tab.ariaSelected, hidden: panel.hidden, labelled: panel.getAttribute('aria-labelledby') === tab.id};
    })`);
    assert.deepEqual(tabs, ['path', 'controls'].map(id => ({
      id, focused: id === selected, tabIndex: id === selected ? 0 : -1,
      selected: String(id === selected), hidden: id !== selected, labelled: true,
    })), key);
  }
  await click('[data-control="audit"]');
  assert.equal(await evaluate('document.querySelector("[data-control=audit]").getAttribute("aria-pressed")'), 'true');
  assert.equal(await evaluate('document.querySelector("[data-node=gateway]").getAttribute("role")'), 'button');
  await click('#in');
  assert.match(await evaluate('document.querySelector("#viewport").getAttribute("transform")'), /1\.2/);
  const downloaded = chrome.event('Browser.downloadProgress', value => value.state === 'completed');
  // Observe the pending download before clicking so an export exception is reported immediately.
  const [download] = await Promise.all([downloaded, click('#svg-download')]);
  const svgPath = join(downloadPath, 'threat-model-map.svg');
  const svg = await readFile(svgPath, 'utf8');
  assert.ok(svg.includes('Trace \\u001b 🧪'));
  if (process.env.BROWSER_SMOKE_ARTIFACTS) {
    const artifacts = resolve(process.env.BROWSER_SMOKE_ARTIFACTS);
    await mkdir(artifacts, {recursive: true});
    await copyFile(htmlPath, join(artifacts, 'explorer.html'));
    await copyFile(svgPath, join(artifacts, 'threat-model-map.svg'));
  }
  const exported = await evaluate(`(() => {
    const doc = new DOMParser().parseFromString(${JSON.stringify(svg)}, 'image/svg+xml');
    const map = document.importNode(doc.documentElement, true);
    document.body.appendChild(map);
    const width = map.viewBox.baseVal.width;
    const overflow = [...map.querySelectorAll(':scope > text')].some(node => {
      const box = node.getBBox();
      return box.x + box.width > width;
    });
    map.remove();
    return {overflow, error: doc.querySelector('parsererror')?.textContent, root: doc.documentElement.localName,
      viewport: !!doc.querySelector('#viewport'), transform: doc.querySelector('#viewport')?.getAttribute('transform'),
      interactive: doc.querySelectorAll('[role="button"], [tabindex]').length,
      gatewayName: doc.querySelector('[data-node="gateway"]')?.getAttribute('aria-label'),
      active: doc.querySelector('[data-edge="alternate-flow"]')?.getAttribute('data-path-state'),
      other: doc.querySelector('[data-edge="primary-flow"]')?.getAttribute('data-path-state'),
      text: [...doc.querySelectorAll('text')].map(node => node.textContent).join(' ')};
  })()`);
  assert.equal(exported.error, undefined);
  assert.equal(exported.overflow, false, 'Exported footer text must fit the map');
  assert.equal(exported.root, 'svg');
  assert.equal(exported.viewport, true);
  assert.equal(exported.transform, null, 'Downloaded map must remove the live zoom transform');
  assert.equal(exported.interactive, 0, 'A standalone SVG cannot activate explorer controls');
  assert.match(exported.gatewayName, /^Gateway/);
  assert.equal(exported.active, 'active');
  assert.equal(exported.other, 'context');
  assert.match(exported.text, /Documented flow: Alternate service flow/);
  assert.doesNotMatch(exported.text, /Documented flow: Primary service flow/);
  assert.match(exported.text, /Detects activity · path continues/);
  assert.match(exported.text, /EXISTING · EFFECT UNVERIFIED/, 'Export must retain the unverified detection qualification');
  assert.match(exported.text, /The hook is enabled\. Requests continue\./);
  t.diagnostic(`Read and XML-parsed the browser download (${download.receivedBytes} bytes).`);
});
