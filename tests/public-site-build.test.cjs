'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { build } = require('../scripts/build-public-site.cjs');

const root = path.resolve(__dirname, '..');
const output = path.join(root, 'public-site');

function publicDestination(destination) {
  const relative = destination.replace(/^\//, '') || 'index.html';
  return relative.endsWith('/') ? path.join(relative, 'index.html') : relative;
}

test('canonical Cloudflare Pages build contains only allowlisted public files', () => {
  build();
  const allowlist = JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8'));
  for (const relative of allowlist) {
    assert.ok(fs.statSync(path.join(output, relative)).isFile(), `missing public file: ${relative}`);
  }
  assert.equal(fs.existsSync(path.join(output, 'vercel.json')), false);
  assert.equal(fs.existsSync(path.join(output, 'api/index.js')), false);
  assert.ok(fs.existsSync(path.join(output, '.nojekyll')));
  for (const privatePath of ['.github', 'scripts', 'tests', 'shadow313', 'local_bundle', 'logs']) {
    assert.equal(fs.existsSync(path.join(output, privatePath)), false, `unexpected published path: ${privatePath}`);
  }
});

test('every Cloudflare Pages redirect destination exists in the public output', () => {
  build();
  const redirects = fs.readFileSync(path.join(output, '_redirects'), 'utf8');
  for (const line of redirects.split(String.fromCharCode(10))) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const [source, destination, status] = trimmed.split(/\s+/);
    assert.ok(['200', '301', '302', '307', '308'].includes(status), `unsupported redirect status: ${line}`);
    const relative = publicDestination(destination);
    assert.ok(fs.existsSync(path.join(output, relative)), `missing redirect destination for ${source}: ${destination}`);
  }
});

test('Pages output excludes the redundant /docs/ redirect loop and all Vercel artifacts', () => {
  build();
  const redirects = fs.readFileSync(path.join(output, '_redirects'), 'utf8');
  const redirectLines = redirects.split(String.fromCharCode(10));
  assert.ok(redirectLines.includes('/docs /docs/index.html 200'));
  assert.equal(redirectLines.includes('/docs/ /docs/index.html 200'), false);
  assert.equal(fs.existsSync(path.join(output, 'vercel.json')), false);
  assert.equal(fs.existsSync(path.join(output, 'api/index.js')), false);
  assert.ok(fs.existsSync(path.join(output, 'functions/api/[[path]].js')) === false);
  assert.ok(fs.existsSync(path.join(output, 'index.html')));
});
