// Exposure audit for an existing Bitcoin Core wallet.
//
// Input is the JSON from `bitcoin-cli listunspent` (plus optional spend counts per output
// script). The point of this file is the classification, because the three risk classes have
// different fixes and only one of them needs post-quantum signatures at all:
//
//   revealed   the public key itself is already on-chain or in a spent input  -> Shor applies,
//              move now, no clock needed
//   short      only the 32/20-byte commitment is on-chain, key appears at spend -> race the block
//   hash160    legacy pkh/sh: attacker needs a 160-bit preimage, Grover makes it 80 bits
//
// Amounts stay in satoshis end to end; `amount` from listunspent is parsed as a decimal
// string so no float ever touches a value.
import { fromHex } from '../pq/hash.mjs';

export function btcToSats(value) {
  if (typeof value === 'number') value = value.toFixed(8);
  const s = String(value).trim();
  const m = /^(-?)(\d+)(?:\.(\d+))?$/.exec(s);
  if (!m) throw new Error(`not a decimal BTC amount: ${value}`);
  const whole = m[2].padStart(9, '0');
  const frac = (m[3] ?? '').padEnd(8, '0').slice(0, 8);
  const sats = BigInt(whole + frac);
  return m[1] === '-' ? -sats : sats;
}

export function classify(utxo, spendCounts = new Map()) {
  const desc = (utxo.desc || utxo.descriptors?.[0]?.desc || '').split('#')[0];
  const spkHex = (utxo.scriptPubKey ?? '').toLowerCase();
  const reasons = [];
  let { cls: base, note } = classifyScript(fromHex(spkHex));
  reasons.push(note);

  if (base === 'tr') {
    // A key-path-only taproot output commits to the internal key directly, so the moment it is
    // spent the x-only key is public; that is a short window, not a long one.
    base = 'short';
    reasons.push('internal key revealed at spend');
  }

  const usedBefore = spendCounts.get(spkHex) ?? 0;
  if (usedBefore > 0) {
    reasons.push(`output script already spent ${usedBefore}x (address reuse)`);
    if (base === 'short' || base === 'hash160') base = 'revealed';
  }

  const order = { revealed: 0, hash160: 1, short: 2, burned: 0, unknown: 3 };
  return {
    txid: utxo.txid,
    vout: utxo.vout,
    amountSats: btcToSats(utxo.amount),
    class: base,
    priority: order[base],
    descriptor: desc,
    reasons,
  };
}

// The output script is the ground truth; descriptors only add context.
//   76 a9 14 {20} 88 ac  P2PKH      25 B  -> 160-bit hash of the pubkey
//   21 {33} ac           bare key   35 B  -> the pubkey itself
//   a9 14 {20} 87        P2SH       23 B  -> 160-bit hash of the script
//   00 14 {20}           P2WPKH     22 B  -> 160-bit hash of the pubkey
//   00 20 {32}           P2WSH      34 B  -> 256-bit hash of the script
//   51 20 {32}           P2TR       34 B  -> 256-bit tweaked key, revealed at spend
export function classifyScript(spk) {
  if (spk.length === 25 && spk[0] === 0x76 && spk[1] === 0xa9 && spk[2] === 0x14 && spk[23] === 0x88 && spk[24] === 0xac) {
    return { cls: 'hash160', note: 'P2PKH' };
  }
  if (spk.length === 35 && spk[0] === 0x21 && spk[34] === 0xac) {
    return { cls: 'revealed', note: 'bare pubkey output: key is on-chain' };
  }
  if (spk.length === 23 && spk[0] === 0xa9 && spk[1] === 0x14 && spk[22] === 0x87) {
    return { cls: 'hash160', note: 'P2SH' };
  }
  if (spk.length === 22 && spk[0] === 0x00 && spk[1] === 0x14) {
    return { cls: 'hash160', note: 'P2WPKH' };
  }
  if (spk.length === 34 && spk[0] === 0x00 && spk[1] === 0x20) {
    return { cls: 'short', note: 'P2WSH' };
  }
  if (spk.length === 34 && spk[1] === 0x20 && spk[0] >= 0x51 && spk[0] <= 0x60) {
    const version = spk[0] - 0x50;
    if (version === 1) return { cls: 'tr', note: 'P2TR' };
    return { cls: 'burned', note: `witness v${version} is unassigned: anyone-can-spend until a fork` };
  }
  return { cls: 'unknown', note: 'unrecognised output script' };
}
// Value decides the order within a class; the class decides the fix.
export function audit(listunspent, spendCounts = new Map()) {
  const rows = listunspent.map((u) => classify(u, spendCounts));
  const total = rows.reduce((a, r) => a + r.amountSats, 0n);
  const byClass = {};
  for (const r of rows) {
    byClass[r.class] ??= { count: 0, sats: 0n };
    byClass[r.class].count++;
    byClass[r.class].sats += r.amountSats;
  }
  rows.sort((a, b) => a.priority - b.priority || (b.amountSats > a.amountSats ? 1 : -1));
  const actions = {
    revealed: 'Sweep immediately: the public key is already recoverable by an adversary.',
    hash160: 'Consolidate into P2TR; the 160-bit hash is only ~80-bit against Grover.',
    short: 'Adopt no-reuse policy and keep CLTV escape hatches on large balances.',
    burned: 'Unassigned witness version: consensus-valid but spendable by anyone. Do not fund.',
    unknown: 'Unrecognised script: inspect by hand before assuming anything about exposure.',
  };
  return { rows, totalSats: total, byClass, actions };
}
