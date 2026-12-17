// Cross-implementation vector contract: emit our sign/keygen output as flat JSONL,
// or diff a foreign implementation's JSONL against ours with byte offsets.
//
//   node tools/xvec.mjs emit  --suite=keygen|siggen --set=SHAKE-128s [--limit=8] [--inputs-only] [--out=x.jsonl]
//   node tools/xvec.mjs diff  --mine=ours.jsonl --theirs=theirs.jsonl [--fields=pk,sig]
//
// One record per line, keys sorted, hex lowercase, no nesting: a foreign runner can be
// written in any language and the comparison stays a plain text/bytes diff.
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { SLHDSA } from '../src/pq/slhdsa.mjs';
import { fromHex, toHex } from '../src/pq/hash.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const mode = argv[0];
const opt = {};
for (const a of argv.slice(1)) {
  if (!a.startsWith('--')) continue;
  const [k, v] = a.replace(/^--/, '').split('=');
  opt[k] = v === undefined ? true : v;
}
// ACVP writes mixed case ("SLH-DSA-SHAKE-128s"); foreign runners match on that string, so never uppercase it.
const ALL = ['SHA2-128s', 'SHA2-128f', 'SHA2-192s', 'SHA2-192f', 'SHA2-256s', 'SHA2-256f',
  'SHAKE-128s', 'SHAKE-128f', 'SHAKE-192s', 'SHAKE-192f', 'SHAKE-256s', 'SHAKE-256f'];
const setName = ALL.find((s) => s.toLowerCase() === String(opt.set ?? 'SHAKE-128s').toLowerCase());
if (!setName) throw new Error(`unknown --set: ${opt.set}`);
const paramSet = `SLH-DSA-${setName}`;
const suffix = paramSet.replace(/^SLH-DSA-/, '').toLowerCase().replace(/-/g, '');
const limit = Number(opt.limit ?? 99);
const suite = opt.suite ?? 'keygen';
const slh = new SLHDSA(paramSet);

function load(name) {
  return JSON.parse(readFileSync(join(here, '..', 'vectors', name), 'utf8'));
}

function rows() {
  const out = [];
  if (suite === 'keygen') {
    for (const t of load(`kat-keygen-${suffix}.json`).tests.slice(0, limit)) {
      const { sk, pk } = slh.keygenInternal(fromHex(t.skSeed), fromHex(t.skPrf), fromHex(t.pkSeed));
      out.push({
        id: `keygen/${t.tcId}`, set: paramSet, op: 'keygen',
        seed: `${t.skSeed}:${t.skPrf}:${t.pkSeed}`,
        sk: toHex(sk).toLowerCase(), pk: toHex(pk).toLowerCase(),
      });
    }
  } else if (suite === 'siggen') {
    for (const g of load(`kat-siggen-${suffix}.json`)) {
      for (const t of g.tests.slice(0, limit)) {
        const rec = {
          id: `siggen/${g.tgId}/${t.tcId}`, set: paramSet, op: 'sign',
          iface: g.signatureInterface, prehash: g.preHash ?? '-', deterministic: String(!!g.deterministic),
          msg: t.message, ctx: t.context ?? '', addrnd: t.addrnd ?? '', sk: t.sk,
        };
        if (opt['inputs-only']) {
          out.push(rec);
          continue;
        }
        const opts = { ctx: rec.ctx ? fromHex(rec.ctx) : new Uint8Array(0), addrnd: rec.addrnd ? fromHex(rec.addrnd) : null };
        const sig = rec.iface === 'internal'
          ? slh.signInternal(fromHex(t.message), fromHex(t.sk), opts.addrnd)
          : rec.prehash === 'preHash'
            ? slh.hashSign(fromHex(t.message), fromHex(t.sk), t.hashAlg, opts)
            : slh.sign(fromHex(t.message), fromHex(t.sk), opts);
        // §3.4: sk = sk_seed || sk_prf || pk_seed || pk_root, so the public key is the tail of sk.
        const pk = toHex(fromHex(t.sk).slice(2 * slh.n)).toLowerCase();
        out.push({ ...rec, pk, sig: toHex(sig).toLowerCase() });
      }
    }
  } else {
    throw new Error(`unknown --suite: ${suite}`);
  }
  return out;
}

// A wrong-length answer is more useful as a length error than as an offset into nothing.
function diffField(id, field, mine, theirs) {
  if (mine === theirs) return null;
  const a = fromHex(mine);
  const b = fromHex(theirs);
  if (a.length !== b.length) return `${id} ${field}: length ${b.length} vs ours ${a.length}`;
  let off = 0;
  while (off < a.length && a[off] === b[off]) off++;
  return `${id} ${field}: differs at byte ${off} (0x${a[off].toString(16).padStart(2, '0')} vs 0x${b[off].toString(16).padStart(2, '0')}) of ${a.length}`;
}

if (mode === 'emit') {
  const lines = rows().map((r) => JSON.stringify(Object.fromEntries(Object.entries(r).sort(([x], [y]) => (x < y ? -1 : 1)))));
  const text = lines.join('\n') + '\n';
  if (opt.out) writeFileSync(join(here, '..', opt.out), text);
  else process.stdout.write(text);
  if (opt.out) console.log(`wrote ${lines.length} records -> ${opt.out}`);
} else if (mode === 'diff') {
  const parse = (p) => new Map(readFileSync(join(here, '..', p), 'utf8').trim().split('\n')
    .filter(Boolean).map((l) => { const r = JSON.parse(l); return [r.id, r]; }));
  const mine = parse(opt.mine);
  const theirs = parse(opt.theirs);
  const fields = (opt.fields ?? 'sk,pk,sig').split(',');
  const stats = new Map(fields.map((f) => [f, { ok: 0, bad: 0 }]));
  const problems = [];
  for (const [id, m] of mine) {
    const t = theirs.get(id);
    if (!t) { problems.push(`${id}: missing from theirs`); continue; }
    for (const f of fields) {
      if (m[f] === undefined || t[f] === undefined) continue;
      const d = diffField(id, f, m[f], t[f]);
      if (d) { stats.get(f).bad++; problems.push(d); } else stats.get(f).ok++;
    }
  }
  for (const id of theirs.keys()) if (!mine.has(id)) problems.push(`${id}: unknown to ours (extra record)`);
  for (const [f, s] of stats) console.log(`${f}: match ${s.ok}  mismatch ${s.bad}`);
  for (const p of problems.slice(0, 25)) console.log('  ✗', p);
  if (problems.length > 25) console.log(`  … ${problems.length - 25} more`);
  process.exit(problems.length ? 1 : 0);
} else {
  console.log('usage: node tools/xvec.mjs emit|diff [options]  (see header comment)');
  process.exit(2);
}
