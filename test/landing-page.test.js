const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

function renderLanding(name = 'Demo Brand') {
  const source = fs.readFileSync(require.resolve('../public/base.js'), 'utf8');
  const start = source.indexOf('function renderPublicHome(){');
  const end = source.indexOf('\nasync function init()', start);
  assert.ok(start >= 0 && end > start, 'public landing renderer exists');
  const context = {
    state: { publicConfig: { name } },
    app: { innerHTML: '' },
    esc: (value) => String(value ?? ''),
    icon: (iconName) => `<svg data-icon="${iconName}"></svg>`,
  };
  vm.runInNewContext(`${source.slice(start, end)}\nrenderPublicHome();`, context);
  return context.app.innerHTML;
}

test('app shell and public landing styles follow the device color-scheme automatically', () => {
  for (const file of ['../public/styles.css', '../public/landing.css']) {
    const css = fs.readFileSync(require.resolve(file), 'utf8');
    assert.match(css, /@media\s*\(prefers-color-scheme:\s*dark\)/);
  }
  const index = fs.readFileSync(require.resolve('../public/index.html'), 'utf8');
  assert.match(index, /theme-color[^>]+prefers-color-scheme:\s*dark/);
  const scripts = ['../public/base.js', '../public/app.js'].map((file) => fs.readFileSync(require.resolve(file), 'utf8')).join('\n');
  assert.doesNotMatch(scripts, /theme-toggle|dark-mode-toggle/);
});

test('public landing page presents platform features and discloses unavailable services without earning figures', () => {
  const html = renderLanding();
  for (const section of ['features', 'how-it-works', 'trust', 'faq']) assert.match(html, new RegExp(`id="${section}"`));
  for (const feature of ['Tasks and surveys', 'Referrals', 'Membership options', 'Agricultural projects', 'Wallet and ledger', 'Crypto mining']) assert.ok(html.includes(feature));
  assert.match(html, /Not enabled in this preview/);
  assert.match(html, /No guaranteed outcomes/);
  assert.match(html, /may lose some or all capital/);
  assert.doesNotMatch(html, /\$\s?\d|₦\s?\d|\bUSD\s?\d|\bNGN\s?\d/);
  assert.match(html, /Demo Brand/);
});
