'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { build } = require('../scripts/build-public-site.cjs');

const root = path.resolve(__dirname, '..');
const output = path.join(root, 'public-site');

test('public build contains only the reviewed Cloudflare Pages static allowlist', () => {
  build();
  const allowlist = JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8'));
  const restricted = JSON.parse(fs.readFileSync(path.join(root, 'site/restricted-files.json'), 'utf8'));
  assert.deepEqual(allowlist.filter(relative => restricted.includes(relative)), [], 'restricted internal documents must never enter the public allowlist');
  assert.deepEqual(
    allowlist.filter(relative =>
      relative === 'vercel.json' ||
      relative === 'api/index.js' ||
      relative.startsWith('api/') ||
      relative.startsWith('functions/') ||
      relative.startsWith('.vercel/')
    ),
    [],
    'hosting configuration, API handlers, and Pages Functions must never enter the static public allowlist'
  );
  for (const relative of allowlist) {
    assert.ok(fs.statSync(path.join(output, relative)).isFile(), `missing public file: ${relative}`);
  }
  assert.ok(fs.existsSync(path.join(output, '.nojekyll')));
  assert.equal(fs.existsSync(path.join(output, 'vercel.json')), false);
  assert.equal(fs.existsSync(path.join(output, 'api/index.js')), false);
  for (const privatePath of ['.github', '.vercel', 'api', 'functions', 'scripts', 'tests', 'shadow313', 'local_bundle', 'logs']) {
    assert.equal(fs.existsSync(path.join(output, privatePath)), false, `unexpected published path: ${privatePath}`);
  }
});


test('published HTML preserves authored dashboard content without blanket demo notices', () => {
  build();
  const pages = JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8'))
    .filter(relative => relative.endsWith('.html'));
  for (const relative of pages) {
    const published = fs.readFileSync(path.join(output, relative), 'utf8');
    assert.equal(
      published.includes('Reference / demo content. Static metrics and service labels are not live health'),
      false,
      `blanket demo notice must not be injected into ${relative}`
    );
    assert.equal(
      published.includes('Reference/demo content; metrics are computed from the coverage map, not live results.'),
      false,
      `generic reference wording must not be injected into ${relative}`
    );
  }
  const ssp = fs.readFileSync(path.join(output, 'docs/S313-SSP-Dashboard.html'), 'utf8');
  assert.ok(ssp.includes('Coverage Summary by Framework'));
  assert.ok(ssp.includes('Not assessed'));
});

test('Cloudflare Pages route destinations exist in the published allowlist', () => {
  build();
  const config = JSON.parse(fs.readFileSync(path.join(root, 'site/routes.json'), 'utf8'));
  const allowlist = new Set(JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8')));
  for (const rewrite of config.rewrites || []) {
    const destination = rewrite.destination.replace(/^\\//, '');
    assert.ok(allowlist.has(destination), `route destination is not allowlisted: ${rewrite.destination}`);
    assert.ok(fs.existsSync(path.join(output, destination)), `missing route destination: ${rewrite.destination}`);
  }
});

test('Cloudflare Pages build omits the /docs/ rewrite loop', () => {
  build();
  const redirects = fs.readFileSync(path.join(output, '_redirects'), 'utf8');
  const lines = redirects.split(String.fromCharCode(10));
  assert.ok(lines.includes('/docs /docs/index.html 200'));
  assert.equal(lines.includes('/docs/ /docs/index.html 200'), false);
  assert.equal(fs.existsSync(path.join(output, 'index.html')), true);
});
