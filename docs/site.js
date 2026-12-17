'use strict';
const tabs = Array.from(document.querySelectorAll('[role=tab]'));
function showSystem(system) {
  for (const tab of tabs) {
    const selected = tab.dataset.os === system;
    tab.tabIndex = selected ? 0 : -1;
    tab.setAttribute('aria-selected', selected);
    document.getElementById(tab.getAttribute('aria-controls')).hidden = !selected;
  }
}
tabs.forEach((tab, index) => {
  tab.addEventListener('click', () => showSystem(tab.dataset.os));
  tab.addEventListener('keydown', event => {
    const next = {ArrowRight: (index + 1) % tabs.length,
      ArrowLeft: (index + tabs.length - 1) % tabs.length,
      Home: 0, End: tabs.length - 1}[event.key];
    if (next === undefined) return;
    event.preventDefault();
    showSystem(tabs[next].dataset.os);
    tabs[next].focus();
  });
});
// Local files and embedded previews can deny the asynchronous clipboard API.
function selectCommand(code) {
  const range = document.createRange();
  range.selectNodeContents(code);
  const selection = window.getSelection();
  selection.removeAllRanges();
  selection.addRange(range);
}
async function copyCommand(code) {
  const localFrame = location.protocol === 'file:' && window !== window.top;
  if (!localFrame && navigator.clipboard && document.featurePolicy?.allowsFeature('clipboard-write') !== false) {
    try {
      await navigator.clipboard.writeText(code.textContent);
      return true;
    } catch { /* Try copying the selected text instead. */ }
  }
  selectCommand(code);
  try {
    if (document.execCommand('copy')) {
      window.getSelection().removeAllRanges();
      return true;
    }
  } catch { /* Keep the text selected for manual copy. */ }
  return false;
}
document.querySelectorAll('[data-copy]').forEach(button => {
  const label = button.querySelector('span');
  let timer;
  button.addEventListener('click', async () => {
    button.focus({preventScroll: true});
    const ok = await copyCommand(button.previousElementSibling);
    label.textContent = ok ? 'Copied' : 'Selected';
    document.getElementById('feedback').textContent = ok
      ? 'Command copied.' : 'Text selected. Use your device’s Copy command.';
    clearTimeout(timer);
    timer = setTimeout(() => {
      label.textContent = 'Copy';
      document.getElementById('feedback').textContent = '';
    }, 2500);
  });
});
