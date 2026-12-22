'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { build } = require('../scripts/build-public-site.cjs');

const root = path.resolve(__dirname, '..');
const output = path.join(root, 'public-site');

test('Cloudflare Pages build contains only the explicit public allowlist', () => {
  build();
  const allowlist = JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8'));
  for (const relative of allowlist) {
    assert.ok(fs.statSync(path.join(output, relative)).isFile(), `missing public file: ${relative}`);
  }
  assert.ok(fs.existsSync(path.join(output, '_redirects')));
  assert.ok(fs.existsSync(path.join(output, '_headers')));
  assert.ok(fs.existsSync(path.join(output, '.nojekyll')));
  for (const privatePath of [
    '.github', 'scripts', 'tests', 'shadow313', 'local_bundle', 'logs',
    'api/index.js', 'vercel.json', 'functions',
  ]) {
    assert.equal(fs.existsSync(path.join(output, privatePath)), false, `unexpected published path: ${privatePath}`);
  }
});

test('every Cloudflare Pages redirect destination exists in the public allowlist', () => {
  build();
  const allowlist = new Set(JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8')));
  const redirects = fs.readFileSync(path.join(output, '_redirects'), 'utf8');
  const rules = redirects.split(/\r?\n/).map(line => line.trim())
    .filter(line => line && !line.startsWith('#'));
  assert.ok(rules.length >= 140, `unexpectedly small route map: ${rules.length}`);

  const sources = new Set();
  for (const line of rules) {
    const [source, destination, status] = line.split(/\s+/);
    assert.ok(source.startsWith('/'), `route source must be absolute: ${line}`);
    assert.ok(!sources.has(source), `duplicate route source: ${source}`);
    sources.add(source);
    assert.ok(['200', '301', '302', '307', '308'].includes(status), `unsupported redirect status: ${line}`);
    assert.equal(source === '/api' || source.startsWith('/api/'), false, 'API routes belong to the Pages Function');
    const target = destination.replace(/^\//, '') || 'index.html';
    assert.ok(allowlist.has(target), `redirect destination is not public: ${source} -> ${destination}`);
    assert.ok(fs.existsSync(path.join(output, target)), `missing redirect destination: ${source} -> ${destination}`);
  }
});

test('the Pages route map does not contain the /docs/ pretty-URL loop', () => {
  build();
  const redirects = fs.readFileSync(path.join(output, '_redirects'), 'utf8');
  assert.ok(redirects.split(/\r?\n/).includes('/docs /docs/index.html 200'));
  assert.equal(redirects.split(/\r?\n/).includes('/docs/ /docs/index.html 200'), false);
});
