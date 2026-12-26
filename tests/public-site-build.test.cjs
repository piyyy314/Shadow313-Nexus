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
    const destination = rewrite.destination.startsWith('/') ? rewrite.destination.slice(1) : rewrite.destination;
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

test('download portal keeps its bundled pages private and uses safe download handlers', () => {
  const portalPath = 'docs/shadow313-file-portal.html';
  const portal = fs.readFileSync(path.join(root, portalPath), 'utf8');
  const allowlist = JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8'));
  const restricted = JSON.parse(fs.readFileSync(path.join(root, 'site/restricted-files.json'), 'utf8'));

  assert.equal(allowlist.includes(portalPath), false);
  assert.ok(restricted.includes(portalPath));

  const marker = '<script id="download-files" type="application/json">';
  const payloadStart = portal.indexOf(marker);
  const downloadAllStart = portal.indexOf('function downloadAll()', payloadStart);
  const payloadEnd = portal.lastIndexOf('</script>', downloadAllStart);
  assert.ok(payloadStart >= 0, 'embedded download payload is present');
  assert.ok(downloadAllStart > payloadStart, 'download handler follows the JSON payload');
  assert.ok(payloadEnd > payloadStart, 'JSON payload has a closing script tag');

  const payload = portal.slice(payloadStart + marker.length, payloadEnd);
  assert.doesNotMatch(payload, /<\/script/i, 'embedded data cannot terminate its script element');
  const files = JSON.parse(payload);
  assert.equal(Object.keys(files).length, 11);
  for (const required of ['pricing.html', 'case-studies.html', 'nvsm-chain-score-dashboard.html']) {
    assert.ok(files[required], `missing embedded file: ${required}`);
  }

  for (const [name, html] of Object.entries(files)) {
    if (name !== 'terms.html') {
      assert.doesNotMatch(html, /Ottawa|Gloucester/i, `personal location appears in ${name}`);
    }
  }
  assert.doesNotMatch(JSON.stringify(files), /mohamad matar/i);
  assert.equal((portal.match(/onclick="downloadFile\('[^']+', this\)"/g) || []).length, 11);
  assert.doesNotMatch(portal, /event\.target/);
  assert.match(portal, /setTimeout\(\(\) => URL\.revokeObjectURL\(url\), 1000\)/);
});

test('homepage distinguishes demo counters from connected production services', () => {
  const homepage = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
  assert.match(homepage, /Project and demo notice:/);
  assert.match(homepage, /not live services, verified results, signed attestations, or deployment telemetry/i);
  assert.match(homepage, /id="stat-binds">0<\/div>/);
  assert.match(homepage, /<div class="stat-num">0<\/div>\s*<div class="stat-label">Connected quantum backends<\/div>/);
  assert.match(homepage, /Illustrative catalogue entries/);
  assert.match(homepage, /Optional Provider Integrations — Not Connected in This Demo/);
  assert.doesNotMatch(homepage, /48,291|Nanosecond-Precision Binding|100% ATT&CK coverage/i);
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

test('public and restricted manifests never overlap', () => {
  const allowlist = JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8'));
  const restricted = JSON.parse(fs.readFileSync(path.join(root, 'site/restricted-files.json'), 'utf8'));
  assert.deepEqual(allowlist.filter(file => restricted.includes(file)), []);
});

test('original dashboards and evidence snapshots remain archived but unpublished', () => {
  build();
  const allowlist = JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8'));
  const restricted = JSON.parse(fs.readFileSync(path.join(root, 'site/restricted-files.json'), 'utf8'));
  const archived = [
    'docs/evidence-register.html',
    'docs/DOCUMENTATION_REVIEW_2026-12-25.md',
    'docs/archive/S313-Attack-Surface-Blind-Spot-Analysis-raw.txt',
    'docs/archive/S313-Industry-Benchmark-Comparison-2026-generator.txt',
    'docs/archive/S313-Security-Coverage-Remediation-Roadmap-generator.txt',
    'docs-archive/rescued-from-pictures/Dell-Canada-security-advisories-reference.md',
    'docs-archive/rescued-from-pictures/README.md',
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
