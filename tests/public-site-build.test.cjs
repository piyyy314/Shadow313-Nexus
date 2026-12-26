'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { build, injectMeta } = require('../scripts/build-public-site.cjs');

const root = path.resolve(__dirname, '..');
const output = path.join(root, 'public-site');

function listFiles(directory, prefix = '') {
  const files = [];
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const relative = path.posix.join(prefix, entry.name);
    if (entry.isDirectory()) files.push(...listFiles(path.join(directory, entry.name), relative));
    else if (entry.isFile()) files.push(relative);
  }
  return files;
}

test('Cloudflare Pages build contains only allowlisted static files and deployment metadata', () => {
  build();
  const allowlist = new Set(JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8')));
  const expected = new Set([...allowlist, '.nojekyll']);
  const actual = new Set(listFiles(output));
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
    const destination = route.destination.startsWith('/') ? route.destination.slice(1) : route.destination;
    assert.ok(allowlist.has(destination), `not allowlisted: ${route.source} -> ${destination}`);
    assert.ok(fs.statSync(path.join(output, destination)).isFile(), `missing route destination: ${destination}`);
  }
});

test('Cloudflare redirect file avoids the /docs/ directory-index loop', () => {
  build();
  const lines = fs.readFileSync(path.join(output, '_redirects'), 'utf8').split('\n');
  assert.ok(lines.includes('/docs /docs/index.html 200'));
  assert.equal(lines.includes('/docs/ /docs/index.html 200'), false);
  assert.equal(lines.some(line => line.startsWith('/docs/ ')), false);
});


test('public HTML omits operator location and name labels while preserving legal jurisdiction', () => {
  build();
  const pages = listFiles(output).filter(relative => relative.endsWith('.html'));
  const violations = [];
  for (const relative of pages) {
    const html = fs.readFileSync(path.join(output, relative), 'utf8');
    if (/Ottawa,\s*(?:ON|Ontario),\s*Canada|Ottawa,\s*ON\b|OTTAWA\s*[·|]\s*CANADA|mohamad matar/i.test(html) || (relative !== 'docs/terms.html' && /Ottawa,\s*Ontario\b/i.test(html))) {
      violations.push(relative);
    }
  }
  assert.deepEqual(violations, []);
  const terms = fs.readFileSync(path.join(output, 'docs/terms.html'), 'utf8');
  assert.match(terms, /courts of Ottawa, Ontario/);
  assert.doesNotMatch(terms, /mohamad matar/i);
});


test('builder normalizes relative canonical and og:url to shadow313.dev', () => {
  const html = '<html><head><title>Recon</title>' +
    '<link rel="canonical" href="/tools/recon" />' +
    '<meta property="og:url" content="/tools/recon">' +
    '</head><body></body></html>';
  const published = injectMeta(html, 'docs/recon.html');
  assert.ok(published.includes(
    '<link rel="canonical" href="https://shadow313.dev/docs/recon.html">'));
  assert.ok(published.includes(
    '<meta property="og:url" content="https://shadow313.dev/docs/recon.html">'));
  assert.equal(published.includes('href="/tools/recon"'), false);
});

test('security.txt is allowlisted and uses the approved contact', () => {
  const allowlist = JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8'));
  assert.ok(allowlist.includes('.well-known/security.txt'));
  const text = fs.readFileSync(path.join(root, '.well-known/security.txt'), 'utf8');
  assert.ok(text.includes('Contact: mailto:pitty313@proton.me'));
  assert.ok(text.includes('Contact: https://github.com/piyyy314/Shadow313-Nexus/security/advisories'));
  assert.ok(/^Expires: \d{4}-\d{2}-\d{2}T/m.test(text));
});

test('public build preserves authored dashboards without injecting blanket reference notices', () => {
  build();
  const pages = listFiles(output).filter(relative => relative.endsWith('.html'));
  const injectedNotice = /<aside role="note" style="padding:12px 24px;background:#100c24;color:#ded6ff;font:14px\/1\.6 system-ui">Reference \/ demo content\. Static metrics and service labels are not live health, scan results, certifications, or signed receipts\. Run and verify the local tools separately\.<\/aside>/;
  for (const relative of pages) {
    const html = fs.readFileSync(path.join(output, relative), 'utf8');
    assert.doesNotMatch(html, injectedNotice, `blanket notice injected into ${relative}`);
    assert.doesNotMatch(html, /Reference\/demo content; metrics are computed from the coverage map, not live results/);
  }
});
