#!/usr/bin/env node
// Reviewable public-output boundary. Never copy repository archives or source trees.
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '..');
const output = path.join(root, 'public-site');
const allowed = JSON.parse(fs.readFileSync(path.join(root, 'site/public-files.json'), 'utf8'));
const forbidden = new Set(['vercel.json', 'api/index.js']);
if (allowed.some(relative => forbidden.has(relative))) {
  throw new Error('Retired Vercel artifacts must not be included in the public allowlist.');
}
const SITE_ORIGIN = 'https://shadow313.dev';

function escapeAttr(text) {
  return text.replace(/&/g, '&amp;').replace(/"/g, '&quot;')
    .replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function cleanUrl(relative) {
  // index.html -> directory URL; other pages keep their path (redirects
  // provide extensionless aliases, canonical keeps the real file path).
  if (relative === 'index.html') return SITE_ORIGIN + '/';
  if (relative.endsWith('/index.html')) {
    return SITE_ORIGIN + '/' + relative.slice(0, -'index.html'.length);
  }
  return SITE_ORIGIN + '/' + relative;
}

function pageTitle(html, relative) {
  const match = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = match ? match[1].replace(/<[^>]+>/g, '').trim() : '';
  return title || relative.replace(/\.html$/, '').replace(/[/_-]+/g, ' ');
}

// Inject meta description / OpenGraph / canonical when a shipped page lacks
// them, derived from its own <title>. Existing tags are never overwritten.
function injectMeta(html, relative) {
  if (!/<\/head>/i.test(html)) return html;
  const title = escapeAttr(pageTitle(html, relative));
  const description = escapeAttr(
    `${pageTitle(html, relative)} — Shadow313 Nexus defensive security platform. ` +
    'Reference/demo content; metrics are computed from the coverage map, not live results.');
  const url = cleanUrl(relative);
  html = html
    .replace(/<link\\b[^>]*\\brel=["']canonical["'][^>]*>/i,
      `<link rel="canonical" href="${url}">`)
    .replace(/<meta\\b[^>]*\\bproperty=["']og:url["'][^>]*>/i,
      `<meta property="og:url" content="${url}">`);
  const tags = [];
  if (!/<meta[^>]+name=["']description["']/i.test(html)) {
    tags.push(`<meta name="description" content="${description}">`);
  }
  if (!/<meta[^>]+property=["']og:title["']/i.test(html)) {
    tags.push(`<meta property="og:title" content="${title}">`);
  }
  if (!/<meta[^>]+property=["']og:description["']/i.test(html)) {
    tags.push(`<meta property="og:description" content="${description}">`);
  }
  if (!/<meta[^>]+property=["']og:type["']/i.test(html)) {
    tags.push('<meta property="og:type" content="website">');
  }
  if (!/<meta[^>]+property=["']og:url["']/i.test(html)) {
    tags.push(`<meta property="og:url" content="${url}">`);
  }
  if (!/<link[^>]+rel=["']canonical["']/i.test(html)) {
    tags.push(`<link rel="canonical" href="${url}">`);
  }
  if (!tags.length) return html;
  return html.replace(/<\/head>/i, tags.join('\n') + '\n</head>');
}

// External links opening a new tab must not get window.opener access.
function addNoopener(html) {
  return html.replace(/<a\b[^>]*>/gi, (tag) => {
    if (!/target\s*=\s*["']_blank["']/i.test(tag)) return tag;
    const rel = tag.match(/rel\s*=\s*["']([^"']*)["']/i);
    if (!rel) return tag.replace(/>$/, ' rel="noopener noreferrer">');
    if (/\bnoopener\b/i.test(rel[1])) return tag;
    return tag.replace(rel[0], `rel="${rel[1]} noopener noreferrer"`);
  });
}

// Sitemap is generated from the allowlist so it can never drift from the
// shipped page set again (was 50 URLs for 148 pages).
function sitemapXml(files) {
  const urls = files
    .filter(relative => relative.endsWith('.html') && relative !== '404.html')
    .map(relative => {
      const priority = relative === 'index.html' ? '1.0' : '0.8';
      return `  <url>\n    <loc>${cleanUrl(relative)}</loc>\n` +
        `    <changefreq>weekly</changefreq>\n    <priority>${priority}</priority>\n  </url>`;
    });
  return '<?xml version="1.0" encoding="UTF-8"?>\n' +
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
    urls.join('\n') + '\n</urlset>\n';
}

// Remove operator-identifying location labels from the public static artifact.
// Legal jurisdiction wording (for example, "courts of Ottawa, Ontario") is retained.
function sanitizePublicHtml(html, relative) {
  const sanitized = html
    .replace(/<span\b[^>]*class=["'][^"']*\btag\b[^"']*["'][^>]*>\s*Ottawa,\s*ON,\s*Canada\s*<\/span>\s*/gi, '')
    .replace(/<span\b[^>]*class=["'][^"']*\bbadge bg\b[^"']*["'][^>]*>\s*OTTAWA\s*[·|]\s*CANADA\s*<\/span>\s*/gi, '')
    .replace(/(?:&nbsp;|\s)*[·|](?:&nbsp;|\s)*Ottawa,\s*ON,\s*Canada/gi, '')
    .replace(/(?:&nbsp;|\s)*[·|](?:&nbsp;|\s)*Ottawa,\s*Ontario,\s*Canada/gi, '')
    .replace(/Ottawa,\s*Ontario,\s*Canada\s*[·|]\s*/gi, '')
    .replace(/Ottawa,\s*Ontario,\s*Canada/gi, '')
    .replace(/Ottawa,\s*ON,\s*Canada/gi, '')
    .replace(/(?:&nbsp;|\s)*[·|](?:&nbsp;|\s)*Ottawa,\s*ON\b/gi, '')
    .replace(/Ottawa,\s*ON\b/gi, '')
    .replace(/placeholder=(["'])mohamad matar\1/gi, 'placeholder="Your name"')
    .replace(/Copyright \(c\) 2026 mohamad matar[^<]*/gi, 'Copyright (c) 2026 Shadow313 NEXUS');
  // Keep the legal jurisdiction in terms.html; remove operator location labels elsewhere.
  return relative === 'docs/terms.html' ? sanitized : sanitized.replace(/Ottawa,\s*Ontario\b/gi, '');
}

function build() {
  const files = allowed;

  fs.rmSync(output, {recursive:true, force:true});
  for (const relative of files) {
    // Cloudflare Pages routing files have no extension; allow those two exact
    // names through the extension filter or they never reach the build output.
    const isPagesRoutingFile = relative === '_redirects' || relative === '_headers';
    if (path.isAbsolute(relative) || relative.split('/').includes('..') ||
        (!isPagesRoutingFile &&
         !/\.(html|js|css|json|xml|txt|yaml|yml)$/.test(relative))) throw new Error(`Invalid public file ${relative}`);
    const file = path.join(root, relative);
    if (!fs.statSync(file).isFile() || fs.lstatSync(file).isSymbolicLink()) throw new Error(`Not a regular file: ${relative}`);
    const dest = path.join(output, relative);
    fs.mkdirSync(path.dirname(dest), {recursive:true});
    if (relative.endsWith('.html')) {
      const notice = '<aside role="note" style="padding:12px 24px;background:#100c24;color:#ded6ff;font:14px/1.6 system-ui">Reference / demo content. Static metrics and service labels are not live health, scan results, certifications, or signed receipts. Run and verify the local tools separately.</aside>';
      let html = sanitizePublicHtml(fs.readFileSync(file, 'utf8'), relative);
      if (relative !== 'docs/shiatoali-console.html') {
        html = html.replace(/(<nav id="site-nav"[\s\S]*?<\/nav>)/, '$1' + notice);
      }
      html = addNoopener(injectMeta(html, relative));
      fs.writeFileSync(dest, html);
    } else if (relative === '_redirects') {
      // Cloudflare Pages resolves directory index files itself; avoid redirect loops.
      const redirects = fs.readFileSync(file, 'utf8').split(String.fromCharCode(10));
      const safeRedirects = redirects.filter(line => {
        const [source, destination, status] = line.trim().split(' ').filter(Boolean);
        return !(source === '/docs/' && destination === '/docs/index.html' && status === '200');
      });
      fs.writeFileSync(dest, safeRedirects.join(String.fromCharCode(10)) + String.fromCharCode(10));
    } else {
      fs.copyFileSync(file, dest);
    }
  }
  // Generated sitemap overrides the copied one in the build output.
  fs.writeFileSync(path.join(output, 'sitemap.xml'), sitemapXml(files));
  fs.writeFileSync(path.join(output, '.nojekyll'), '');
  console.log(`Published ${files.length} allowlisted static files (Cloudflare Pages output).`);
}

if (require.main === module) build();
module.exports = {build, sitemapXml, injectMeta, addNoopener, cleanUrl, sanitizePublicHtml};
