import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { SLHDSA } from '../src/pq/slhdsa.mjs';
import { fromHex, toHex } from '../src/pq/hash.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const argv = Object.fromEntries(process.argv.slice(2).map((a) => a.replace(/^--/, '').split('=')));
const suites = (argv.suite ?? 'keygen,sigver').split(',');
const limit = Number(argv.limit ?? 99);
const only = argv.group;
const paramSet = `SLH-DSA-${String(argv.set ?? 'SHAKE-128s').toUpperCase()}`;
const suffix = paramSet.replace(/^SLH-DSA-/, '').toLowerCase().replace(/-/g, '');

function load(name) {
  return JSON.parse(readFileSync(join(here, '..', 'vectors', name), 'utf8'));
}

let pass = 0;
let fail = 0;
const failures = [];
const timings = [];

function check(label, ok, detail) {
  if (ok) pass++;
  else {
    fail++;
    failures.push(`${label}${detail ? ` :: ${detail}` : ''}`);
  }
}

const slh = new SLHDSA(paramSet);

function ctxBytes(t) {
  return t.context ? fromHex(t.context) : new Uint8Array(0);
}

function signOne(t, g) {
  const M = fromHex(t.message);
  const sk = fromHex(t.sk);
  const addrnd = t.addrnd ? fromHex(t.addrnd) : null;
  const opts = { ctx: ctxBytes(t), addrnd };
  if (g.signatureInterface === 'internal') return slh.signInternal(M, sk, addrnd);
  if (g.preHash === 'preHash') return slh.hashSign(M, sk, t.hashAlg, opts);
  return slh.sign(M, sk, opts);
}

function verifyOne(t, g) {
  const M = fromHex(t.message);
  const sig = fromHex(t.signature);
  const opts = { ctx: ctxBytes(t) };
  if (g.signatureInterface === 'internal') return slh.verifyInternal(M, sig, fromHex(t.pk));
  if (g.preHash === 'preHash') return slh.hashVerify(M, sig, fromHex(t.pk), t.hashAlg, opts);
  return slh.verify(M, sig, fromHex(t.pk), opts);
}

if (suites.includes('keygen')) {
  const kg = load(`kat-keygen-${suffix}.json`);
  for (const t of kg.tests.slice(0, limit)) {
    const t0 = performance.now();
    const { sk, pk } = slh.keygenInternal(fromHex(t.skSeed), fromHex(t.skPrf), fromHex(t.pkSeed));
    const ms = performance.now() - t0;
    timings.push(['keygen', ms]);
    check(`keyGen tc${t.tcId} sk`, toHex(sk).toLowerCase() === t.sk.toLowerCase(), `got ${toHex(sk).slice(0, 32)}… want ${t.sk.slice(0, 32)}…`);
    check(`keyGen tc${t.tcId} pk`, toHex(pk).toLowerCase() === t.pk.toLowerCase(), `got ${toHex(pk).slice(0, 32)}… want ${t.pk.slice(0, 32)}…`);
  }
}

if (suites.includes('sigver')) {
  for (const g of load(`kat-sigver-${suffix}.json`)) {
    if (only && String(g.tgId) !== only) continue;
    let ok = 0;
    for (const t of g.tests.slice(0, limit)) {
      const t0 = performance.now();
      const got = verifyOne(t, g);
      const ms = performance.now() - t0;
      timings.push([`verify/${g.signatureInterface}/${g.preHash}`, ms]);
      if (got === t.expected) ok++;
      check(`sigVer tg${g.tgId} ${g.signatureInterface}/${g.preHash} tc${t.tcId}`, got === t.expected, `got ${got} want ${t.expected}`);
    }
    console.log(`sigVer tg${g.tgId} ${g.signatureInterface}/${g.preHash ?? '-'}: ${ok}/${Math.min(g.tests.length, limit)}`);
  }
}

if (suites.includes('siggen')) {
  for (const g of load(`kat-siggen-${suffix}.json`)) {
    if (only && String(g.tgId) !== only) continue;
    let ok = 0;
    const tests = g.tests.slice(0, limit);
    for (const t of tests) {
      const t0 = performance.now();
      slh.counting = t.tcId === tests[0].tcId;
      slh.hashCalls = 0;
      const sig = signOne(t, g);
      const ms = performance.now() - t0;
      const calls = slh.hashCalls;
      slh.counting = false;
      timings.push([`sign/${g.signatureInterface}/${g.preHash}`, ms]);
      const good = toHex(sig).toLowerCase() === String(t.expected).toLowerCase();
      if (good) ok++;
      check(`sigGen tg${g.tgId} ${g.signatureInterface}/${g.preHash ?? '-'} tc${t.tcId}`, good,
        `got ${toHex(sig).slice(0, 40)}… want ${String(t.expected).slice(0, 40)}…`);
      if (calls) console.log(`   tg${g.tgId} tc${t.tcId}: ${ms.toFixed(0)} ms, ${calls.toLocaleString()} ${paramSet.includes('SHAKE') ? 'SHAKE' : 'SHA-2'} calls`);
    }
    console.log(`sigGen tg${g.tgId} ${g.signatureInterface}/${g.preHash ?? '-'} det=${g.deterministic}: ${ok}/${tests.length}`);
  }
}

function summarize(label, rows) {
  if (!rows.length) return;
  const s = rows.map((r) => r[1]).sort((a, b) => a - b);
  console.log(`${label}: n=${s.length} median=${s[s.length >> 1].toFixed(1)}ms p95=${s[Math.floor(s.length * 0.95)].toFixed(1)}ms`);
}
for (const key of [...new Set(timings.map((t) => t[0]))]) summarize(key, timings.filter((t) => t[0] === key));

console.log(`\nPASS ${pass}  FAIL ${fail}`);
for (const f of failures.slice(0, 12)) console.log('  ✗', f);
process.exit(fail ? 1 : 0);
