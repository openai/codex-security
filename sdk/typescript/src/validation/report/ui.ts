export const reportStyles = `
body {
  max-width: 54rem;
  margin: auto;
  padding: 1rem;
  color: #202a33;
  font: 1rem/1.5 system-ui, sans-serif;
  overflow-wrap: anywhere;
}
h1, h2, h3, h4, p { margin: .7em 0; }
h1, h2, h3 { line-height: 1.25; }
a { color: #075699; text-underline-offset: .15em; }
nav { background: #f3f6fa; }
nav li { margin-block: .75em; }
nav a { text-decoration: none; }
nav a:hover { text-decoration: underline; }
ul { padding-left: 1.3rem; }
li, details, label { margin: .5rem 0; }
label { margin-right: .5rem; display: inline-block; max-width: 100%; }
input, select { font: inherit; max-width: 100%; }
summary { cursor: pointer; font-weight: 600; }
dt { font-weight: 600; }
dd { margin: 0 0 .4em 1em; white-space: pre-wrap; }
article, .advisory { margin-top: 1.5rem; border-top: 1px solid #adb8c3; }
details { padding: .45em .65em; border-left: .2em solid #adb8c3; }
pre { white-space: pre-wrap; padding: .65em; background: #f3f6fa; }
code { font: .94em/1.5 ui-monospace, monospace; }
.code-row > [aria-hidden] { user-select: none; }
.frame :target { scroll-margin-top: 3em; }
[data-related] { background: #dbeafe; }
[data-highlighted] { background: #fff1bb; font-weight: bold; }
:target, :focus-visible { outline: 2px solid #075699; outline-offset: 2px; }
@media print {
  body { padding: 0; color: black; font-size: 10pt; }
  nav, .back { display: none; }
  details::details-content { content-visibility: visible; }
  h1, h2, h3, h4, dt, summary { break-after: avoid; }
  :target { outline: none; }
}
`;

// Only the index is filtered. Reading, printing and deep links work without JS.
export const reportInteractions = String.raw`
(() => {
  const tools = document.querySelector('[data-tools]');
  if (!tools) return;
  const search = tools.querySelector('input');
  const verdict = tools.querySelector('select');
  const fold = text => text.normalize('NFD').toLowerCase().normalize('NFC');
  const rows = Array.from(document.querySelectorAll('[data-entry]'), link => ({
    item: link.parentElement, state: link.dataset.verdict,
    terms: fold(link.textContent + ' ' + link.dataset.searchText),
  }));
  function filter() {
    const words = fold(search.value).trim().split(/\s+/);
    let count = 0;
    for (const { item, state, terms } of rows) {
      item.hidden = (verdict.value && verdict.value !== state) || !words.every(word => terms.includes(word));
      if (!item.hidden) count++;
    }
    tools.querySelector('output').textContent = count + ' of ' + rows.length;
  }
  tools.hidden = false;
  search.addEventListener('input', filter);
  verdict.addEventListener('change', filter);
  filter();
})();
`;
