'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { build } = require('../scripts/build-public-site.cjs');

const root = path.resolve(__dirname, '..');
const output = path.join(root, 'public-site');

test('public build contains only allowlisted files plus required deployment metadata', () => {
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

test('every Cloudflare Pages route destination exists in the allowlisted output', () => {
  build();
  const config = JSON.parse(fs.readFileSync(path.join(root, 'site/routes.json'), 'utf8'));
  for (const rewrite of config.rewrites || []) {
    const destination = rewrite.destination.replace(/^\//, '');
    assert.ok(fs.existsSync(path.join(output, destination)), `missing rewrite destination: ${rewrite.destination}`);
  }
});


test('route manifest exactly matches the static Pages rewrite rules', () => {
  const config = JSON.parse(fs.readFileSync(path.join(root, 'site/routes.json'), 'utf8'));
  const redirects = fs.readFileSync(path.join(root, '_redirects'), 'utf8')
    .split(String.fromCharCode(10))
    .map((line) => line.trim().split(/\\s+/))
    .filter((parts) => parts.length === 3 && !parts[0].startsWith('#'));
  const pagesRules = redirects
    .filter((parts) => parts[2] === '200')
    .map((parts) => ({source: parts[0], destination: parts[1]}));
  assert.deepEqual(config.rewrites, pagesRules);
});

test('Cloudflare Pages output omits the ignored /docs/ redirect loop', () => {
  build({cloudflarePages: true});
  const redirects = fs.readFileSync(path.join(output, '_redirects'), 'utf8');
  const redirectLines = redirects.split(String.fromCharCode(10));
  assert.ok(redirectLines.includes('/docs /docs/index.html 200'));
  assert.equal(redirectLines.includes('/docs/ /docs/index.html 200'), false);
  assert.equal(fs.existsSync(path.join(output, 'vercel.json')), false);
  assert.equal(fs.existsSync(path.join(output, 'api/index.js')), false);
  assert.ok(fs.existsSync(path.join(output, 'index.html')));
});
