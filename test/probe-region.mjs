import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SLHDSA } from '../src/pq/slhdsa.mjs';
import { fromHex, toHex } from '../src/pq/hash.mjs';

const here = join(dirname(fileURLToPath(import.meta.url)), '..', 'vectors');
const set = process.argv[2] ?? 'SHAKE-192s';
const tg = Number(process.argv[3] ?? 35);
const sfx = set.toLowerCase().replace(/-/g, '');
const slh = new SLHDSA('SLH-DSA-' + set);
const p = slh.p;
const g = JSON.parse(readFileSync(join(here, `kat-siggen-${sfx}.json`), 'utf8')).find((x) => x.tgId === tg);
const t = g.tests[0];
console.log(`set ${slh.name} group ${g.tgId} tc ${t.tcId}`);
console.log(`params n=${p.n} h=${p.h} d=${p.d} hp=${p.hp} a=${p.a} k=${p.k} md=${p.mdBytes} m=${p.m} forsSig=${p.forsSigBytes} elems=${p.forsSigBytes / p.n}`);

const M = fromHex(t.message);
const sk = fromHex(t.sk);
const mine = slh.signInternal(M, sk, t.addrnd ? fromHex(t.addrnd) : null);
const want = fromHex(t.expected);
let d = -1;
for (let i = 0; i < mine.length; i++) if (mine[i] !== want[i]) { d = i; break; }
const n = p.n;
const e = (d / n) | 0;
const region = d < n * p.k ? 'r-values' : d < n * (p.k + p.k * p.a) ? 'authpath' : 'root';
console.log(`first diff byte ${d} element ${e} region ${region}` + (region === 'authpath' ? ` tree ${Math.floor((e - p.k) / p.a)} level ${(e - p.k) % p.a}` : ''));
console.log('  mine', toHex(mine.subarray(d, d + n)));
console.log('  want', toHex(want.subarray(d, d + n)));

// Compare every r value and the FORS root, element by element.
const rMine = [], rWant = [];
for (let i = 0; i < p.k; i++) { rMine.push(toHex(mine.subarray(i * n, i * n + n))); rWant.push(toHex(want.subarray(i * n, i * n + n))); }
console.log('r values equal:', rMine.every((x, i) => x === rWant[i]), rMine.slice(0, 3));
const rootOff = n * (p.k + p.k * p.a);
console.log('fors root equal:', toHex(mine.subarray(rootOff, rootOff + n)) === toHex(want.subarray(rootOff, rootOff + n)));
console.log('verify mine', slh.verifyInternal(M, mine, fromHex(toHex(slh.splitSk(sk).pkSeed) + toHex(slh.splitSk(sk).pkRoot))));
console.log('verify want', slh.verifyInternal(M, want, fromHex(toHex(slh.splitSk(sk).pkSeed) + toHex(slh.splitSk(sk).pkRoot))));
