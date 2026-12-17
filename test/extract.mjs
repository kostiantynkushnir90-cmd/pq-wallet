// Slices the upstream ACVP FIPS205 dumps into per-parameter-set KAT files for kat.mjs.
// Pairs prompt and expectedResults groups by tgId (only the prompt carries parameterSet).
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = join(dirname(fileURLToPath(import.meta.url)), '..', 'vectors');
const ALL = [
  'SHA2-128s', 'SHA2-128f', 'SHA2-192s', 'SHA2-192f', 'SHA2-256s', 'SHA2-256f',
  'SHAKE-128s', 'SHAKE-128f', 'SHAKE-192s', 'SHAKE-192f', 'SHAKE-256s', 'SHAKE-256f',
];

const wanted = process.argv.slice(2).flatMap((a) => (a === '--all' ? ALL : [a.replace(/^--?set=?/, '')])).map((a) => {
  const hit = ALL.find((s) => s.toLowerCase() === a.toLowerCase());
  if (!hit) throw new Error(`unknown parameter set: ${a}`);
  return hit;
});

function read(kind, ext) {
  return JSON.parse(readFileSync(join(here, `SLH-DSA-${kind}-${ext}.json`), 'utf8'));
}

function pairs(kind) {
  const prompt = read(kind, 'prompt');
  const exp = read(kind, 'expectedResults');
  const byId = new Map(exp.testGroups.map((g) => [g.tgId, g]));
  const out = [];
  for (const g of prompt.testGroups) {
    if (!wanted.includes(g.parameterSet.replace(/^SLH-DSA-/, ''))) continue;
    const e = byId.get(g.tgId);
    if (!e) throw new Error(`${kind}: no expectedResults for tg${g.tgId}`);
    const results = new Map(e.tests.map((t) => [t.tcId, t]));
    out.push({ ...g, tests: g.tests.map((t) => ({ ...t, ...results.get(t.tcId) })) });
  }
  if (!out.length) throw new Error(`${kind}: no groups matched ${wanted.join(',')}`);
  return out;
}

const suffixOf = (set) => set.replace(/^SLH-DSA-/, '').toLowerCase().replace(/-/g, '');

function write(name, data) {
  const s = join(here, name);
  writeFileSync(s, JSON.stringify(data));
  const n = Array.isArray(data) ? data.reduce((a, g) => a + g.tests.length, 0) : data.tests.length;
  console.log(`${name}: ${Array.isArray(data) ? data.length + ' groups, ' : ''}${n} tests`);
}

for (const set of [...new Set(pairs('keyGen').map((g) => g.parameterSet))]) {
  const sfx = suffixOf(set);
  const kg = pairs('keyGen').filter((g) => g.parameterSet === set);
  const sg = pairs('sigGen').filter((g) => g.parameterSet === set).map((g) => ({
    tgId: g.tgId, parameterSet: g.parameterSet, deterministic: g.deterministic,
    signatureInterface: g.signatureInterface, preHash: g.preHash,
    tests: g.tests.map((t) => ({ tcId: t.tcId, sk: t.sk, message: t.message, context: t.context, hashAlg: t.hashAlg, addrnd: t.additionalRandomness, expected: t.signature })),
  }));
  const sv = pairs('sigVer').filter((g) => g.parameterSet === set).map((g) => ({
    tgId: g.tgId, parameterSet: g.parameterSet, signatureInterface: g.signatureInterface, preHash: g.preHash,
    tests: g.tests.map((t) => ({ tcId: t.tcId, pk: t.pk, message: t.message, context: t.context, hashAlg: t.hashAlg, signature: t.signature, expected: t.testPassed })),
  }));
  write(`kat-keygen-${sfx}.json`, kg[0]);
  write(`kat-siggen-${sfx}.json`, sg);
  write(`kat-sigver-${sfx}.json`, sv);
}
