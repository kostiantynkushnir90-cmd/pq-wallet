import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SLHDSA } from '../src/pq/slhdsa.mjs';
import { fromHex, toHex } from '../src/pq/hash.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const load = (f) => JSON.parse(readFileSync(join(here, '..', 'vectors', f), 'utf8'));
const set = process.argv[2] ?? 'SHAKE-128s';
const slh = new SLHDSA('SLH-DSA-' + set);
console.log('set', slh.name);
const lc = (s) => String(s).toLowerCase();

const gen = load(`kat-siggen-${set.toLowerCase().replace(/-/g, '')}.json`);
const g = gen.find((x) => x.tgId === Number(process.argv[3] ?? 34));
const t = g.tests[0];
console.log(`group ${g.tgId} ${g.signatureInterface}/${g.preHash ?? '-'} deterministic=${g.deterministic} tcId=${t.tcId}`);
const p = slh.p;
console.log('params:', `n=${p.n} h=${p.h} d=${p.d} hp=${p.hp} a=${p.a} k=${p.k} w=${p.w} len=${p.len} m=${p.m} md=${p.mdBytes} itB=${p.idxtreeBytes} ilB=${p.idxtleafBytes} sig=${p.sigBytes}`);

const M = fromHex(t.message);
const sk = fromHex(t.sk);
const t0 = performance.now();
const mine = slh.signInternal(M, sk, t.addrnd ? fromHex(t.addrnd) : null);
const want = fromHex(t.expected);
console.log(`sign took ${(performance.now() - t0).toFixed(0)} ms`);
console.log('len mine', mine.length, 'len want', want.length, 'sigBytes', slh.p.sigBytes);

let diff = -1;
for (let i = 0; i < Math.min(mine.length, want.length); i++) {
  if (mine[i] !== want[i]) { diff = i; break; }
}
console.log('first differing byte offset:', diff);
if (diff >= 0) {
  const n = slh.n;
  const forsEnd = n + slh.p.forsSigBytes;
  const region = diff < n ? 'R' : diff < forsEnd ? 'SIG_FORS' : 'SIG_HT';
  console.log(`  differs in ${region} (boundaries R<${n}, FORS<${forsEnd})`);
  console.log('  mine', toHex(mine.subarray(diff, diff + 16)));
  console.log('  want', toHex(want.subarray(diff, diff + 16)));
} else {
  console.log('  IDENTICAL — sign path matches NIST');
}

const skp = slh.splitSk(sk);
console.log('pk from sk:', toHex(skp.pkSeed) + toHex(skp.pkRoot));
const keygen = slh.keygenInternal(skp.skSeed, skp.skPrf, skp.pkSeed);
console.log('keygen reproduces same pk:', toHex(keygen.pk) === toHex(skp.pkSeed) + toHex(skp.pkRoot) ? 'YES' : 'NO');

const pk = cat2(skp.pkSeed, skp.pkRoot);
function cat2(a, b) {
  const o = new Uint8Array(a.length + b.length);
  o.set(a); o.set(b, a.length);
  return o;
}
console.log('verify my own signature:', slh.verifyInternal(M, mine, pk));
console.log('verify NIST signature: ', slh.verifyInternal(M, want, pk));

// Re-derive the digest-side selectors for both randomizers and see whether they agree.
const { skPrf, pkSeed, pkRoot } = slh.splitSk(sk);
const optRand = t.addrnd ? fromHex(t.addrnd) : pkSeed;
const mineR = slh.prfMsg(skPrf, optRand, M);
const wantR = want.subarray(0, slh.n);
console.log('R mine', toHex(mineR), 'R want', toHex(wantR), 'equal', toHex(mineR) === toHex(wantR));
for (const [tag, R] of [['mine', mineR], ['want', wantR]]) {
  const dg = slh.hMsg(R, pkSeed, pkRoot, M);
  const iT = (toIntDbg(dg.subarray(p.mdBytes, p.mdBytes + p.idxtreeBytes)) % p.maxIdxtree).toString();
  const iL = Number(toIntDbg(dg.subarray(p.mdBytes, p.mdBytes + p.idxtleafBytes)) % p.maxIdxtleaf);
  console.log(`  ${tag}: idxtree=${iT} idxtleaf=${iL} digest[0..8]=${toHex(dg.subarray(0, 8))}`);
}
function toIntDbg(b) {
  let v = 0n;
  for (const x of b) v = (v << 8n) | BigInt(x);
  return v;
}
