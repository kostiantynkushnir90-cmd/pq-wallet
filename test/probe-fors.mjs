import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SLHDSA } from '../src/pq/slhdsa.mjs';
import { fromHex, toHex } from '../src/pq/hash.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const g = JSON.parse(readFileSync(join(here, '..', 'vectors', 'kat-siggen-shake128s.json'), 'utf8')).find((x) => x.tgId === 34);
const t = g.tests[0];
const slh = new SLHDSA('SLH-DSA-SHAKE-128s');
const p = slh.p;
const M = fromHex(t.message);
const sk = fromHex(t.sk);
const want = fromHex(t.expected);
const { skSeed, pkSeed, pkRoot } = slh.splitSk(sk);
const R = want.subarray(0, p.n);
const digest = slh.hMsg(R, pkSeed, pkRoot, M);
const md = digest.subarray(0, p.mdBytes);
const idxTree = BigInt('0x' + toHex(digest.subarray(p.mdBytes, p.mdBytes + p.idxtreeBytes))) % p.maxIdxtree;
const idxLeaf = Number(BigInt('0x' + toHex(digest.subarray(p.mdBytes, p.mdBytes + p.idxtleafBytes))) % p.maxIdxtleaf);
const target = toHex(want.subarray(p.n, p.n + p.n));
console.log('idxTree', idxTree.toString(), 'idxLeaf', idxLeaf);
console.log('md', toHex(md));
console.log('NIST first FORS secret value:', target);

function skFor(keypair, treeIdx) {
  const a = new Uint8Array(32);
  let v = idxTree;
  for (let i = 15; i >= 4; i--) { a[i] = Number(v & 255n); v >>= 8n; }
  a[19] = 6;
  a[22] = (keypair >>> 8) & 255; a[23] = keypair & 255;
  a[30] = (treeIdx >>> 8) & 255; a[31] = treeIdx & 255;
  return toHex(slh.prf(pkSeed, skSeed, a));
}

let found = null;
for (let tree = 0; tree < p.k * 2 ** p.a; tree++) {
  if (skFor(idxLeaf, tree) === target) { found = tree; break; }
}
console.log('matching FORS secret-value index:', found, '=> implied indices[0] =', found === null ? 'n/a' : found - Math.floor(found / 2 ** p.a) * 2 ** p.a, '(tree ' + (found === null ? 'n/a' : Math.floor(found / 2 ** p.a)) + ')');

function base2b(X, b, outLen) {
  const out = [];
  let i = 0, bits = 0, total = 0;
  for (let o = 0; o < outLen; o++) {
    while (bits < b) { total = (total << 8) | X[i++]; bits += 8; }
    total &= (1 << bits) - 1;
    bits -= b;
    out.push(total >>> bits);
    total &= (1 << bits) - 1;
  }
  return out;
}
console.log('my base_2b(md,12,14):', base2b(md, 12, 14).join(','));
console.log('my first fors element:', skFor(idxLeaf, 0 * 2 ** p.a + base2b(md, 12, 14)[0]));
