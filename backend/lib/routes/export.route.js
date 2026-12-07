'use strict';

const express = require('express');
const router = require('../utils/router')();
const fs = require('fs');
const nodePath = require('path');

const { scanLimiter, rateLimit } = require('../shared');
const { Semaphore } = require('../shared/primitives');
const { PDF_CONCURRENCY, PDF_QUEUE_SIZE } = require('../config');
const pdfSemaphore = new Semaphore(PDF_CONCURRENCY, PDF_QUEUE_SIZE);
const { buildLibReportHtml, buildImgReportHtml, buildDepReportHtml, buildOsReportHtml, buildSastReportHtml } = require('../pdf');

let OSA_PNG_B64 = '';
try {
  const imgFile = nodePath.join(__dirname, '../../frontend/public/assets/osa.png');
  OSA_PNG_B64 = fs.readFileSync(imgFile).toString('base64');
} catch (e) {
  console.warn('[export] osa.png not found:', e.message);
}

async function internalPostJson(pathname, body, req) {
  const port = process.env.PORT || 3001;

  const headers = { 'Content-Type': 'application/json' };
  if (req.headers['x-api-key']) {
    headers['x-api-key'] = req.headers['x-api-key'];
  } else if (req.headers.cookie) {
    headers['cookie'] = req.headers.cookie;
  }

  const r = await fetch(`http://localhost:${port}/api/${pathname}`, {
    method: 'POST',
    headers,
    body: JSON.stringify(body || {}),
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || `${pathname} failed`);
  return data;
}

async function enrichTrivyVulns(trivyResult) {
  const allV = [];
  (trivyResult.Results || []).forEach(t => (t.Vulnerabilities || []).forEach(v => allV.push(v)));
  const cveIds = [...new Set(allV.map(v => v.VulnerabilityID).filter(x => x?.startsWith('CVE-')))];

  const { fetchEpss, fetchCvss, fetchPocs, getCisaSet } = require('../shared');
  const [epssMap, kevArr, cvssMap, pocMap] = await Promise.all([
    fetchEpss(cveIds),
    getCisaSet().then(s => cveIds.filter(c => s.has(c))).catch(() => []),
    fetchCvss(cveIds),
    fetchPocs(cveIds),
  ]);
  const kevSet = new Set(kevArr);

  const enrichedVulns = allV.map(v => ({
    ...v,
    epss: epssMap[v.VulnerabilityID] || null,
    inKev: kevSet.has(v.VulnerabilityID),
    pocs: pocMap[v.VulnerabilityID] || [],
    cvss: cvssMap[v.VulnerabilityID] || null,
  }));

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
  enrichedVulns.forEach(v => {
    const s = String(v.Severity || 'UNKNOWN').toUpperCase();
    counts[Object.hasOwn(counts, s) ? s : 'UNKNOWN']++;
  });

  return { vulns: enrichedVulns, counts };
}

// Puppeteer 23+ returns a Uint8Array from page.pdf(), not a Buffer. res.send()
// treats anything that is not a Buffer/string as JSON, so the download was a
// 7 MB file reading {"0":37,"1":80,...} - the right bytes, serialised as
// numbers, saved as .pdf and refusing to open. Convert before sending.
function sendPdf(res, bytes, filename) {
  const body = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
  res.set({
    'Content-Type': 'application/pdf',
    'Content-Disposition': `attachment; filename="${filename}"`,
    'Content-Length': String(body.length),
  });
  res.end(body);
}

async function secureReportPage(page) {
  await page.setJavaScriptEnabled(false);
  await page.setRequestInterception(true);
  page.on('request', request => {
    const action = /^data:image\/(?:png|jpeg);base64,/.test(request.url()) ? request.continue() : request.abort();
    Promise.resolve(action).catch(() => {});
  });
}

function browserLaunchArgs(disableSandbox = process.env.PUPPETEER_NO_SANDBOX === 'true') {
  return [
    ...(disableSandbox ? ['--no-sandbox', '--disable-setuid-sandbox'] : []),
    '--disable-dev-shm-usage', '--disable-gpu',
  ];
}

router.post('/export/pdf', rateLimit(scanLimiter), async (req, res) => {
  const { type, params } = req.body || {};
  if (!type || !params) return res.status(400).json({ error: '"type" and "params" required' });
  if (!['lib', 'img', 'dep', 'os', 'sast'].includes(type)) return res.status(400).json({ error: 'type must be lib | img | dep | os | sast' });

  let puppeteer;
  try { puppeteer = require('puppeteer'); }
  catch { return res.status(503).json({ error: 'Puppeteer not installed' }); }

  let scan;
  try {
    if (type === 'lib') {
      const { name, ecosystem, version, desc, ecoLabel } = params;
      if (!name || !ecosystem) return res.status(400).json({ error: 'lib scan requires name + ecosystem' });

      const data = await internalPostJson('libscan', { name, ecosystem, version }, req);
      const actData = await internalPostJson('activity', { name, ecosystem: ecoLabel || ecosystem }, req).catch(() => null);
      scan = { ...data, desc, ecoLabel: ecoLabel || ecosystem, activity: actData };

    } else if (type === 'img') {
      const { image, tag, desc } = params;
      if (!image) return res.status(400).json({ error: 'img scan requires image' });

      const data = await internalPostJson('trivy/scan', { image, tag: tag || 'latest', desc }, req);
      const enriched = await enrichTrivyVulns(data);
      scan = { image, tag: tag || 'latest', desc, ...enriched, scannedAt: new Date().toISOString() };

    } else if (type === 'dep') {
      const { scanData } = params;
      if (!scanData) return res.status(400).json({ error: 'dep export requires params.scanData' });
      scan = scanData;
      console.log('[PDF dep] using pre-enriched scan, package:', scan.package, 'deps:', scan.deps?.length);

    } else if (type === 'os') {
      const { scanData } = params;
      if (!scanData) return res.status(400).json({ error: 'os export requires params.scanData' });
      scan = scanData;
      console.log('[PDF os] using pre-enriched scan, package:', scan.package, 'vulns:', scan.vulns?.length);

    } else if (type === 'sast') {
      const { scanData } = params;
      if (!scanData) return res.status(400).json({ error: 'sast export requires params.scanData' });
      scan = scanData;
      console.log('[PDF sast] repo:', scan.repo, 'findings:', scan.findings?.length);
    }
  } catch (e) {
    return res.status(502).json({ error: 'Scan failed: ' + e.message });
  }

  let html;
  try {
    const ctx = { osaPngB64: OSA_PNG_B64 };
    if      (type === 'lib')  html = buildLibReportHtml(scan, ctx);
    else if (type === 'img')  html = buildImgReportHtml(scan, ctx);
    else if (type === 'dep')  html = buildDepReportHtml(scan, ctx);
    else if (type === 'os')   html = buildOsReportHtml(scan, ctx);
    else                      html = buildSastReportHtml(scan, ctx);
  } catch (e) {
    console.error('[PDF build error]', e.stack || e.message);
    return res.status(500).json({ error: 'Failed to build report: ' + e.message });
  }

  const queueAbort = new AbortController();
  const onClose = () => queueAbort.abort();
  res.once('close', onClose);
  if (res.destroyed) queueAbort.abort();
  const release = await pdfSemaphore.acquire({ signal: queueAbort.signal });
  res.removeListener('close', onClose);
  if (!release) {
    if (res.destroyed) return;
    res.setHeader('Retry-After', '30');
    return res.status(503).json({ error: 'PDF export queue is full. Please retry shortly.' });
  }
  if (res.destroyed) { release(); return; }
  let browser;
  try {
    browser = await puppeteer.launch({
      headless: 'new',
      executablePath: process.env.PUPPETEER_EXECUTABLE_PATH || undefined,
      protocolTimeout: 120000,
      args: browserLaunchArgs(),
      timeout: 60000,
    });

    const page = await browser.newPage();
    await secureReportPage(page);
    await page.setDefaultNavigationTimeout(120000);
    await page.setDefaultTimeout(120000);
    await page.setContent(html, { waitUntil: 'domcontentloaded', timeout: 60000 });
    await new Promise(r => setTimeout(r, 300));

    const pdf = await page.pdf({
      format: 'A4',
      printBackground: true,
      margin: { top: '0', right: '0', bottom: '0', left: '0' },
    });

    const nameSlug = s => String(s||'scan').replace(/[^a-z0-9]/gi, '-').toLowerCase();
    const name =
      type === 'lib'  ? `osa-lib-${nameSlug(scan.package || scan.pkg)}` :
      type === 'img'  ? `osa-img-${nameSlug(scan.image)}-${nameSlug(scan.tag||'latest')}` :
      type === 'dep'  ? `osa-dep-${nameSlug(scan.package)}` :
      type === 'os'   ? `osa-os-${nameSlug(scan.package || scan.image)}` :
                        `osa-sast-${nameSlug(scan.repo)}`;

    sendPdf(res, pdf, `${name}.pdf`);
  } catch (e) {
    console.error('[PDF export]', e.message);
    if (!res.headersSent) res.status(500).json({ error: 'PDF generation failed: ' + e.message });
  } finally {
    if (browser) await browser.close().catch(() => {});
    release();
  }
});

module.exports = router;
module.exports.sendPdf = sendPdf;
module.exports.secureReportPage = secureReportPage;
module.exports.browserLaunchArgs = browserLaunchArgs;
