#!/usr/bin/env node
// Build or verify a post-quantum attestation for a Bitcoin transaction, or audit a wallet.
//
//   node tools/attest.mjs --seed=<hex> --index=N --set=SHAKE-128s --msg=<hex>
//   node tools/attest.mjs --verify --commit=<hex of OP_RETURN payload> --msg=<hex>
//   node tools/attest.mjs --audit --utxos=<listunspent.json> [--spends=<reuseCounts.json>]
//
// --msg is normally the 32-byte transaction digest the wallet already computed.
import { readFileSync, writeFileSync } from 'node:fs';
import { deriveKeyPair } from '../src/wallet/keys.mjs';
import { pqAddress, opReturnScript, encodeCommit, SET_IDS, PQ_WITNESS_VERSION } from '../src/wallet/output.mjs';
import { SLHDSA } from '../src/pq/slhdsa.mjs';
import { fromHex, toHex, cat } from '../src/pq/hash.mjs';
import { audit, classifyScript } from '../src/wallet/exposure.mjs';

// Bare flags (--verify) mean true; --key=value carries the value. Splitting on the first '='
// only, so a value containing '=' survives.
const argv = Object.fromEntries(process.argv.slice(2).map((a) => {
  const body = a.replace(/^--/, '');
  const i = body.indexOf('=');
  return i < 0 ? [body, true] : [body.slice(0, i), body.slice(i + 1)];
}));
const idToSet = Object.fromEntries(Object.entries(SET_IDS).map(([k, v]) => [v, k]));
const DOMAIN = new TextEncoder().encode('EcoOS-PQ-Attest/v1/');

if (argv.audit) {
  const utxos = JSON.parse(readFileSync(argv.audit, 'utf8'));
  const spends = argv.spends
    ? new Map(Object.entries(JSON.parse(readFileSync(argv.spends, 'utf8'))).map(([k, v]) => [k.toLowerCase(), v]))
    : new Map();
  const a = audit(utxos, spends);
  // Satoshis stay integers all the way to display; no float division.
  const btc = (s) => `${s < 0n ? '-' : ''}${(s < 0n ? -s : s) / 100000000n}.${((s % 100000000n) + 100000000n).toString().slice(1).padStart(8, '0')}`;
  console.log(`total ${btc(a.totalSats)} BTC over ${a.rows.length} outputs\n`);
  for (const [cls, g] of Object.entries(a.byClass)) {
    console.log(`${cls.padEnd(9)} ${String(g.count).padStart(4)} outputs  ${btc(g.sats)} BTC`);
    console.log(`          -> ${a.actions[cls]}`);
  }
  console.log('\norder of work:');
  for (const r of a.rows.slice(0, 20)) {
    console.log(`  ${r.class.padEnd(8)} ${btc(r.amountSats).padStart(13)} BTC  ${r.txid.slice(0, 16)}:${r.vout}  ${r.reasons.join('; ')}`);
  }
  process.exit(0);
}

const msg = cat(DOMAIN, fromHex(argv.msg ?? ''));

// A 50 KB signature cannot ride on a command line (ARG_MAX), so the build mode can hand the
// commitment to the verify mode through a file. The file is self-describing: the parameter set
// id is inside the payload, which is the whole point of putting it in the output.
function readCommit() {
  if (!argv.commit) throw new Error('--verify needs --commit=<payload hex or file>');
  let text = argv.commit;
  try {
    text = readFileSync(argv.commit, 'utf8');
    const j = JSON.parse(text);
    if (j.payload) return fromHex(j.payload);
    text = j.hex ?? j.script ?? text;
  } catch { /* not a file path or not JSON: treat as inline hex */ }
  const m = /([0-9a-fA-F]+)/.exec(text.trim().split('\n').pop());
  if (!m) throw new Error('no hex found in --commit');
  return fromHex(m[1]);
}

if (argv.verify) {
  const c = readCommit();
  const known = idToSet[c[1]];
  if (!known) throw new Error(`unknown parameter-set id ${c[1]} in commitment`);
  const ver = new SLHDSA(known);
  const pk = c.subarray(2, 2 + ver.p.pkBytes);
  const sig = c.subarray(2 + ver.p.pkBytes);
  console.log(`parameter set   ${ver.name}`);
  console.log(`attestation valid: ${ver.verify(msg, sig, pk)}`);
  process.exit(0);
}

if (!argv.seed) {
  console.error('need --seed=<hex of at least 32 bytes>, or --verify, or --audit');
  process.exit(2);
}
const slh = new SLHDSA('SLH-DSA-' + (argv.set ?? 'SHAKE-128s'));
const kp = deriveKeyPair(fromHex(argv.seed), Number(argv.index ?? 0), slh.name);
const out = pqAddress(kp.pk, slh.name, argv.hrp ?? 'bc');
const sig = slh.sign(msg, kp.sk);
const payload = encodeCommit(slh.name, kp.pk, sig);
const script = opReturnScript(payload);
console.log(`parameter set   ${slh.name}`);
console.log(`pq address      ${out.address}   (pk ${kp.pk.length} B, program ${out.mode}, witness v${PQ_WITNESS_VERSION})`);
console.log(`                -> ${classifyScript(out.scriptPubKey).note}: commitment target, not custody`);
console.log(`signature       ${sig.length} B, verifies locally: ${slh.verify(msg, sig, kp.pk)}`);
console.log(`commit payload  ${payload.length} B`);
console.log(`op_return script ${script.length} B -> ${script.length * 4 + 44} WU added to the transaction`);
if (argv.out) {
  writeFileSync(argv.out, JSON.stringify({ paramSet: slh.name, index: Number(argv.index ?? 0), address: out.address,
    scriptPubKey: toHex(out.scriptPubKey), payload: toHex(payload), script: toHex(script) }, null, 2));
  console.log(`\nwrote ${argv.out}`);
} else {
  console.log(`\nhex script: ${toHex(script)}`);
}
