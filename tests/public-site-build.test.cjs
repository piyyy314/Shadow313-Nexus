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
  assert.ok(fs.statSync(path.join(output, 'vercel.json')).isFile());
  assert.ok(fs.statSync(path.join(output, 'api/index.js')).isFile());
  assert.ok(fs.existsSync(path.join(output, '.nojekyll')));
  for (const privatePath of ['.github', 'scripts', 'tests', 'shadow313', 'local_bundle', 'logs']) {
    assert.equal(fs.existsSync(path.join(output, privatePath)), false, `unexpected published path: ${privatePath}`);
  }
});

test('every Vercel rewrite destination exists in the allowlisted output', () => {
  build();
  const config = JSON.parse(fs.readFileSync(path.join(output, 'vercel.json'), 'utf8'));
  for (const rewrite of config.rewrites || []) {
    const destination = rewrite.destination.replace(/^\//, '');
    assert.ok(fs.existsSync(path.join(output, destination)), `missing rewrite destination: ${rewrite.destination}`);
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


test('file portal safely escapes embedded HTML inside its JSON script payload', () => {
  const portal = fs.readFileSync(path.join(root, 'docs/shadow313-file-portal.html'), 'utf8');
  const openTag = '<script id="download-files" type="application/json">';
  const open = portal.indexOf(openTag);
  assert.notEqual(open, -1, 'missing embedded file JSON script');
  const payloadStart = open + openTag.length;
  const codeIndex = portal.indexOf('function downloadAll()', payloadStart);
  assert.notEqual(codeIndex, -1, 'missing file portal download handler');
  const close = portal.lastIndexOf('</script>', codeIndex);
  assert.ok(close > payloadStart, 'missing outer JSON script closing tag');
  const payload = portal.slice(payloadStart, close);
  assert.doesNotMatch(payload, /<\/script/i, 'embedded HTML must not terminate the JSON script');
  const files = JSON.parse(payload);
  assert.equal(Object.keys(files).length, 11);
  assert.ok(files['pricing.html']);
  assert.ok(files['case-studies.html']);
  assert.ok(files['nvsm-chain-score-dashboard.html']);
  const locationLabels = Object.entries(files)
    .filter(([name, html]) => name !== 'terms.html' && /Ottawa|OTTAWA/i.test(html))
    .map(([name]) => name);
  assert.deepEqual(locationLabels, []);
  assert.doesNotMatch(files['contact.html'], /mohamad matar/i);
  assert.equal((portal.match(/onclick="downloadFile\('[^']+', this\)"/g) || []).length, 11);
  assert.doesNotMatch(portal, /event\.target/);
  assert.match(portal, /setTimeout\(\(\) => URL\.revokeObjectURL\(url\), 1000\)/);
});
