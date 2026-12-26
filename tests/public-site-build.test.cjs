'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { build } = require('../scripts/build-public-site.cjs');

const root = path.resolve(__dirname, '..');
const output = path.join(root, 'public-site');

test('default public build contains the Cloudflare Pages allowlist and excludes server artifacts', () => {
  build();
  const allowlist = JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8'));
  for (const relative of allowlist) {
    assert.ok(fs.statSync(path.join(output, relative)).isFile(), `missing public file: ${relative}`);
  }
  assert.ok(fs.existsSync(path.join(output, '.nojekyll')));
  assert.equal(fs.existsSync(path.join(output, 'vercel.json')), false);
  assert.equal(fs.existsSync(path.join(output, 'api/index.js')), false);
  for (const privatePath of ['.github', 'scripts', 'tests', 'shadow313', 'local_bundle', 'logs']) {
    assert.equal(fs.existsSync(path.join(output, privatePath)), false, `unexpected published path: ${privatePath}`);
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

test('public build preserves authored dashboard content without blanket reference notices', () => {
  build();
  const allowlist = JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8'));
  const injectedNotice = /<aside role="note" style="padding:12px 24px;background:#100c24;color:#ded6ff;font:14px\/1\.6 system-ui">Reference \/ demo content\. Static metrics and service labels are not live health, scan results, certifications, or signed receipts\. Run and verify the local tools separately\.<\/aside>/;
  for (const relative of allowlist.filter(file => file.endsWith('.html'))) {
    const html = fs.readFileSync(path.join(output, relative), 'utf8');
    assert.doesNotMatch(html, injectedNotice, `blanket notice injected into ${relative}`);
    assert.doesNotMatch(html, /Reference\/demo content; metrics are computed from the coverage map, not live results/);
  }
});

test('security.txt is publicly allowlisted and uses the approved contact', () => {
  const allowlist = JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8'));
  assert.ok(allowlist.includes('.well-known/security.txt'));
  const security = fs.readFileSync(path.join(root, '.well-known/security.txt'), 'utf8');
  assert.match(security, /^Contact: mailto:pitty313@proton\.me$/m);
  assert.match(security, /^Contact: https:\/\/github\.com\/piyyy314\/Shadow313-Nexus\/security\/advisories$/m);
  assert.match(security, /^Expires: \d{4}-\d{2}-\d{2}T/m);
});

test('public and restricted file manifests never overlap', () => {
  const allowlist = JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8'));
  const restricted = JSON.parse(fs.readFileSync(path.join(root, 'site/restricted-files.json'), 'utf8'));
  assert.deepEqual(allowlist.filter(file => restricted.includes(file)), []);
});

test('rescued dashboards and evidence records remain archived and unpublished', () => {
  build();
  const allowlist = JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8'));
  const restricted = JSON.parse(fs.readFileSync(path.join(root, 'site/restricted-files.json'), 'utf8'));
  const archived = [
    'docs-archive/rescued-from-pictures/Dell-Canada-security-advisories-reference.md',
    'docs-archive/rescued-from-pictures/README.md',
    'docs/evidence-register.html',
    'docs/DOCUMENTATION_REVIEW_2026-12-25.md',
    'docs/archive/S313-Attack-Surface-Blind-Spot-Analysis-raw.txt',
    'docs/archive/S313-Industry-Benchmark-Comparison-2026-generator.txt',
    'docs/archive/S313-Security-Coverage-Remediation-Roadmap-generator.txt',
    'docs-archive/rescued-from-pictures/S313-Nexus-Dashboard-v3.html',
    'docs-archive/rescued-from-pictures/S313-SSP-Dashboard.html',
    'docs-archive/rescued-from-pictures/SHADOW313 — Advanced Quantum-Ready CLI Platform.html',
    'docs-archive/rescued-from-pictures/Shadow313_v3_Cyber_Operations_Dashboard (1).html',
    'docs-archive/rescued-from-pictures/aegis_nexus.html',
    'docs-archive/rescued-from-pictures/master_dashboard (1).html',
    'docs-archive/rescued-from-pictures/shadow313-ai-stack-map (1).html',
    'docs-archive/rescued-from-pictures/shadow313-nexus-architecture.html',
    'docs-archive/rescued-from-pictures/vsat-tactical-suite.html',
    'docs-archive/rescued-from-pictures/vsat_blue_team_toolkit.html',
    'docs-archive/rescued-from-pictures/vsat_hacking_and_defensive_toolkit.html'
  ];
  for (const relative of archived) {
    assert.ok(fs.existsSync(path.join(root, relative)), `missing preserved archive: ${relative}`);
    assert.ok(restricted.includes(relative), `archive not marked restricted: ${relative}`);
    assert.equal(allowlist.includes(relative), false, `archive is publicly allowlisted: ${relative}`);
    assert.equal(fs.existsSync(path.join(output, relative)), false, `archive leaked into public output: ${relative}`);
  }
});
