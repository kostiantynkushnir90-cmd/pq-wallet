// Post-quantum key material for an existing Bitcoin Core wallet.
//
// FIPS 205 gives no HD derivation, so the wallet expands one master seed into the three
// n-byte values that fully determine a key pair (SK.seed, SK.prf, PK.seed) with a
// domain-separated SHAKE-256 expansion. Different PK.seed values give independent
// hypertrees, which is what makes per-index keys safe without any state.
import { shake256 } from '../pq/hash.mjs';
import { SLHDSA } from '../pq/slhdsa.mjs';
import { getParams } from '../pq/params.mjs';

const DOMAIN = new TextEncoder().encode('EcoOS-PQ-Wallet/v1/');

export function assertSeed(seed) {
  if (!(seed instanceof Uint8Array)) throw new Error('seed must be a Uint8Array');
  if (seed.length < 32) throw new Error(`seed is ${seed.length} bytes; the wallet requires at least 32`);
  return seed;
}

// index is a non-negative integer; 2^53 is the safe-integer ceiling for JS indexing.
export function deriveSeeds(master, index, paramSet) {
  assertSeed(master);
  if (!Number.isSafeInteger(index) || index < 0) throw new Error(`bad key index: ${index}`);
  const p = getParams(paramSet);
  const tag = new TextEncoder().encode(`${p.name}/`);
  const idx = new Uint8Array(8);
  new DataView(idx.buffer).setBigUint64(0, BigInt(index));
  // One 3n-byte stream, split in the order ACVP keyGen expects its inputs.
  const stream = shake256(3 * p.n, DOMAIN, tag, idx, master);
  return {
    skSeed: stream.subarray(0, p.n),
    skPrf: stream.subarray(p.n, 2 * p.n),
    pkSeed: stream.subarray(2 * p.n, 3 * p.n),
  };
}

export function deriveKeyPair(master, index, paramSet) {
  const slh = new SLHDSA(paramSet);
  const s = deriveSeeds(master, index, paramSet);
  const { sk, pk } = slh.keygenInternal(s.skSeed, s.skPrf, s.pkSeed);
  return { paramSet: slh.name, index, sk, pk, slh };
}
