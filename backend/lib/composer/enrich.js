'use strict';

const {
  getCisaSet,
  checkToxic,
  fetchEpss,
  fetchCvss,
  fetchPocs,
  enrichVulns,
  pLimit,
} = require('../shared');
const { Semaphore } = require('../shared/primitives');
const { COMPOSER_ENRICH_CONCURRENCY, COMPOSER_ENRICH_QUEUE_SIZE } = require('../config');
const enrichSlots = new Semaphore(COMPOSER_ENRICH_CONCURRENCY, COMPOSER_ENRICH_QUEUE_SIZE);

const { osvQueryPackagist, mapVulnForApi, extractCvesFromOsv } = require('./osv');

async function enrichOne(depName, version, cisaSet) {
  const vulns = version ? await osvQueryPackagist(depName, version) : [];
  const cves = extractCvesFromOsv(vulns);
  // These four calls are independent — run them in parallel instead of
  // serializing ~4 round-trips per package across the whole dependency tree.
  const [toxic, epss, cvss, pocs] = await Promise.all([
    checkToxic(depName, { ecosystem: 'Packagist', version }),
    fetchEpss(cves),
    fetchCvss(cves),
    fetchPocs(cves),
  ]);
  const kev = cves.filter(id => cisaSet.has(id));
  const enriched = enrichVulns(vulns, { epssMap: epss, kevSet: cisaSet, cvssMap: cvss, pocMap: pocs });

  return {
    name: depName,
    version: version || null,
    toxic,
    vulns: vulns.map((v, i) => ({ ...mapVulnForApi(v), severity: enriched[i].severity })),
    cves,
    kev,
    epss,
    cvss,
    pocs,
  };
}

async function enrichAll({ pkg, resolvedVersion, versionForOsv, nameToVersion, directSet, transitiveSet }) {
  const cisaSet = await getCisaSet();

  const rootVersion = resolvedVersion || versionForOsv;
  const directNames = [...directSet].sort();
  const transitiveNames = [...transitiveSet].sort();
  const names = [pkg, ...directNames, ...transitiveNames];
  const controller = new AbortController();
  let results;
  try {
    results = await pLimit(names, COMPOSER_ENRICH_CONCURRENCY, async (name, index) => {
      controller.signal.throwIfAborted();
      const release = await enrichSlots.acquire({ signal: controller.signal });
      if (!release) {
        controller.signal.throwIfAborted();
        throw Object.assign(new Error('Composer dependency queue is full. Please retry shortly.'), { status: 503 });
      }
      try {
        controller.signal.throwIfAborted();
        return await enrichOne(name, index === 0 ? rootVersion : nameToVersion.get(name) || null, cisaSet);
      } finally { release(); }
    });
  } finally { controller.abort(); }
  const [root, ...deps] = results;
  root._isRoot = true;
  return { root, direct: deps.slice(0, directNames.length), transitive: deps.slice(directNames.length) };
}

module.exports = { enrichAll };
