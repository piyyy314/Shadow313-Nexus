'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { build } = require('../scripts/build-public-site.cjs');

const root = path.resolve(__dirname, '..');
const output = path.join(root, 'public-site');

test('Cloudflare Pages build contains only allowlisted static files and deployment metadata', () => {
  build();
  const allowlist = new Set(JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8')));
  const expected = new Set([...allowlist, '.nojekyll']);
  const actual = new Set(
    fs.readdirSync(output, { recursive: true, withFileTypes: true })
      .filter(entry => entry.isFile())
      .map(entry => path.relative(output, path.join(entry.parentPath || output, entry.name)).split(path.sep).join('/'))
  );
  assert.deepEqual(actual, expected);
  assert.equal(fs.existsSync(path.join(output, 'vercel.json')), false);
  assert.equal(fs.existsSync(path.join(output, 'api/index.js')), false);
  assert.ok(fs.statSync(path.join(output, '_redirects')).isFile());
  assert.ok(fs.statSync(path.join(output, '_headers')).isFile());
});

test('Cloudflare route manifest points only to existing allowlisted files', () => {
  build();
  const allowlist = new Set(JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8')));
  const routes = JSON.parse(fs.readFileSync(path.join(root, 'site/routes.json'), 'utf8')).rewrites;
  for (const route of routes) {
    const destination = route.destination.replace(/^\\//, '');
    assert.ok(allowlist.has(destination), `not allowlisted: ${route.source} -> ${destination}`);
    assert.ok(fs.statSync(path.join(output, destination)).isFile(), `missing route destination: ${destination}`);
  }
});

test('Cloudflare redirect file avoids the /docs/ directory-index loop', () => {
  build();
  const lines = fs.readFileSync(path.join(output, '_redirects'), 'utf8').split(/\\r?\\n/);
  assert.ok(lines.includes('/docs /docs/index.html 200'));
  assert.equal(lines.includes('/docs/ /docs/index.html 200'), false);
  assert.equal(lines.some(line => /^\\/docs\\/\\s/.test(line)), false);
});
