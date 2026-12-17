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
const sk = fromHex(t.sk);
const want = fromHex(t.expected);
const { skSeed, pkSeed, pkRoot } = slh.splitSk(sk);
const digest = slh.hMsg(want.subarray(0, p.n), pkSeed, pkRoot, fromHex(t.message));
const idxTree = BigInt('0x' + toHex(digest.subarray(p.mdBytes, p.mdBytes + p.idxtreeBytes))) % p.maxIdxtree;
const idxLeaf = Number(BigInt('0x' + toHex(digest.subarray(p.mdBytes, p.mdBytes + p.idxtleafBytes))) % p.maxIdxtleaf);
const target = toHex(want.subarray(p.n, p.n + p.n));
const idx0 = 145;

function probe({ layer, type, treeAddr, keypair, height, index }) {
  const a = new Uint8Array(32);
  a[0] = layer & 255;
  let v = treeAddr;
  for (let i = 15; i >= 4; i--) { a[i] = Number(v & 255n); v >>= 8n; }
  a[19] = type & 255;
  a[20] = (keypair >>> 24) & 255; a[21] = (keypair >>> 16) & 255; a[22] = (keypair >>> 8) & 255; a[23] = keypair & 255;
  a[24] = (height >>> 24) & 255; a[25] = (height >>> 16) & 255; a[26] = (height >>> 8) & 255; a[27] = height & 255;
  a[28] = (index >>> 24) & 255; a[29] = (index >>> 16) & 255; a[30] = (index >>> 8) & 255; a[31] = index & 255;
  return toHex(slh.prf(pkSeed, skSeed, a));
}

const treeVariants = { idxTree, zero: 0n, low32: idxTree & 0xffffffffn, as32full: BigInt(Number(idxTree & 0xffffffffn)) };
const hits = [];
for (const [tv, treeAddr] of Object.entries(treeVariants)) {
  for (let layer = 0; layer < 8; layer++) {
    for (let type = 0; type < 7; type++) {
      for (let keypair = 0; keypair < 512; keypair++) {
        for (let height = 0; height < 16; height++) {
          if (probe({ layer, type, treeAddr, keypair, height, index: idx0 }) === target) {
            hits.push({ tv, layer, type, keypair, height, index: idx0 });
          }
        }
      }
    }
  }
}
console.log('target', target, 'idxLeaf', idxLeaf, 'idxTree', idxTree.toString());
console.log('hits:', JSON.stringify(hits));
