'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { build } = require('../scripts/build-public-site.cjs');

const root = path.resolve(__dirname, '..');
const output = path.join(root, 'public-site');

test('public build contains only allowlisted files plus Pages metadata', () => {
  build();
  const allowlist = JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8'));
  for (const relative of allowlist) {
    assert.ok(fs.statSync(path.join(output, relative)).isFile(), `missing public file: ${relative}`);
  }
  assert.equal(fs.existsSync(path.join(output, 'vercel.json')), false);
  assert.equal(fs.existsSync(path.join(output, 'api/index.js')), false);
  assert.ok(fs.statSync(path.join(output, '_redirects')).isFile());
  assert.ok(fs.statSync(path.join(output, '_headers')).isFile());
  assert.ok(fs.statSync(path.join(output, 'assets/nexus-runtime-status.js')).isFile());
  assert.match(fs.readFileSync(path.join(output, 'docs/s313-threat-board.html'), 'utf8'), /assets\\/nexus-runtime-status\\.js/);
  assert.match(fs.readFileSync(path.join(output, 'docs/shiatoali-console.html'), 'utf8'), /assets\\/nexus-runtime-status\\.js/);
  assert.ok(fs.existsSync(path.join(output, '.nojekyll')));
  for (const privatePath of ['.github', 'scripts', 'tests', 'shadow313', 'local_bundle', 'logs']) {
    assert.equal(fs.existsSync(path.join(output, privatePath)), false, `unexpected published path: ${privatePath}`);
  }
});

test('Cloudflare Pages redirects resolve only to published static files', () => {
  build();
  const allowlist = new Set(JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8')));
  const redirects = fs.readFileSync(path.join(output, '_redirects'), 'utf8');
  for (const line of redirects.split(/\\r?\\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const [source, destination, status] = trimmed.split(/\\s+/);
    if (status !== '200' || destination.includes('*') || destination.includes(':')) continue;
    const target = destination.replace(/^\\//, '');
    assert.ok(allowlist.has(target), `${source} -> ${target} is not allowlisted`);
    assert.ok(fs.existsSync(path.join(output, target)), `missing redirect target: ${target}`);
  }
});

test('Pages output removes the directory self-redirect loop and legacy Vercel files', () => {
  build();
  const redirects = fs.readFileSync(path.join(output, '_redirects'), 'utf8').split(String.fromCharCode(10));
  assert.ok(redirects.includes('/docs /docs/index.html 200'));
  assert.equal(redirects.includes('/docs/ /docs/index.html 200'), false);
  assert.equal(fs.existsSync(path.join(output, 'vercel.json')), false);
  assert.equal(fs.existsSync(path.join(output, 'api/index.js')), false);
  assert.ok(fs.existsSync(path.join(output, 'index.html')));
});
