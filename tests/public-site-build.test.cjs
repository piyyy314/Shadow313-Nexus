'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { build } = require('../scripts/build-public-site.cjs');

const root = path.resolve(__dirname, '..');
const output = path.join(root, 'public-site');

test('public build contains only allowlisted files and excludes restricted artifacts', () => {
  build();
  const allowlist = JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8'));
  const restricted = JSON.parse(fs.readFileSync(path.join(root, 'site/restricted-files.json'), 'utf8'));
  assert.equal(allowlist.some(relative => restricted.includes(relative)), false);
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

test('every Cloudflare route destination exists in the public allowlist and output', () => {
  build();
  const routes = JSON.parse(fs.readFileSync(path.join(root, 'site/routes.json'), 'utf8'));
  const allowlist = new Set(JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8')));
  for (const rewrite of routes.rewrites || []) {
    const destination = rewrite.destination.replace(/^\\/+/, '');
    assert.ok(allowlist.has(destination), `route destination is not allowlisted: ${rewrite.destination}`);
    assert.ok(fs.existsSync(path.join(output, destination)), `missing route destination: ${rewrite.destination}`);
  }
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
