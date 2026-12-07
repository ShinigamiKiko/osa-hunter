'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
process.env.COMPOSER_ENRICH_CONCURRENCY = '4';
const sharedPath = require.resolve('../lib/shared');
const osvPath = require.resolve('../lib/composer/osv');
const { pLimit } = require('../lib/shared/primitives');
let active = 0, peak = 0, calls = [], failName = null;
require.cache[sharedPath] = { id: sharedPath, filename: sharedPath, loaded: true, exports: {
  pLimit,
  getCisaSet: async () => new Set(),
  checkToxic: async () => ({ found: false }),
  fetchEpss: async () => ({}), fetchCvss: async () => ({}), fetchPocs: async () => ({}),
  enrichVulns: () => [],
} };
require.cache[osvPath] = { id: osvPath, filename: osvPath, loaded: true, exports: {
  osvQueryPackagist: async (name, version) => {
    calls.push([name, version]); active++; peak = Math.max(peak, active);
    await new Promise(resolve => setTimeout(resolve, 10));
    active--;
    if (name === failName) throw new Error('OSV unavailable');
    return [];
  },
  mapVulnForApi: () => ({}), extractCvesFromOsv: () => [],
} };
const { enrichAll } = require('../lib/composer/enrich');

test('Composer checks many dependencies concurrently within the configured limit and preserves their grouping', async () => {
  const direct = Array.from({ length: 8 }, (_, i) => `vendor/direct${i}`);
  const transitive = Array.from({ length: 8 }, (_, i) => `vendor/transitive${i}`);
  const nameToVersion = new Map([...direct, ...transitive].map(name => [name, '2.0.0']));
  const result = await enrichAll({ pkg: 'vendor/root', resolvedVersion: '1.0.0',
    nameToVersion, directSet: new Set(direct.reverse()), transitiveSet: new Set(transitive.reverse()) });
  assert.ok(peak > 1 && peak <= 4, `peak concurrency: ${peak}`);
  assert.equal(calls.length, 17);
  assert.deepEqual(calls[0], ['vendor/root', '1.0.0']);
  assert.equal(result.root._isRoot, true);
  assert.deepEqual(result.direct.map(dep => dep.name), [...direct].sort());
  assert.deepEqual(result.transitive.map(dep => dep.name), [...transitive].sort());
});

test('parallel Composer scans share the same backend-wide concurrency limit', async () => {
  peak = 0; calls = [];
  const scans = Array.from({ length: 12 }, (_, i) => enrichAll({ pkg: `vendor/root${i}`,
    resolvedVersion: '1.0.0', nameToVersion: new Map([[`vendor/dep${i}`, '2.0.0']]),
    directSet: new Set([`vendor/dep${i}`]), transitiveSet: new Set() }));
  const results = await Promise.all(scans);
  assert.equal(results.length, 12);
  assert.equal(calls.length, 24);
  assert.ok(peak > 1 && peak <= 4, `peak concurrency: ${peak}`);
});

test('a failed Composer check stops scheduling the remaining dependencies', async () => {
  calls = []; failName = 'vendor/fail';
  const names = Array.from({ length: 20 }, (_, i) => `vendor/dep${i}`);
  try {
    await assert.rejects(enrichAll({ pkg: failName, resolvedVersion: '1.0.0',
      nameToVersion: new Map(names.map(name => [name, '1.0.0'])),
      directSet: new Set(names), transitiveSet: new Set() }), /OSV unavailable/);
    await new Promise(resolve => setTimeout(resolve, 30));
    assert.ok(calls.length <= 4, `started ${calls.length} checks`);
    assert.equal(active, 0);
  } finally { failName = null; }
});
