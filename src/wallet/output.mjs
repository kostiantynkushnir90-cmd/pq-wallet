// Turning an SLH-DSA public key into something a Bitcoin wallet can actually produce.
//
// Two hard limits drive every choice here, both verified against current master:
//   - a witness program is 2..40 bytes (script.cpp, IsWitnessProgram), and pk = 2n is
//     32/48/64 bytes for n = 16/24/32 — so only the 128-bit sets can carry the key itself;
//   - OP_RETURN data carriers are standard up to MAX_OP_RETURN_RELAY = 100000 bytes
//     (policy.h:84, policy.cpp:137), so a full signature is relayable as a commitment.
import { shake256, cat } from '../pq/hash.mjs';
import { getParams } from '../pq/params.mjs';
import { witnessProgram, bech32Address } from './bech32.mjs';
import { deriveKeyPair } from './keys.mjs';

const PK_COMMIT = new TextEncoder().encode('EcoOS-PQ-Wallet/v1/pk-commit/');

// Witness v1 is Taproot's allocation: a 32-byte v1 program is byte-for-byte the shape of a real
// P2TR output, so a PQ key placed there is indistinguishable from a key-path spend by any tool
// that only reads the scriptPubKey. The PQ program needs an unassigned version, hence v2.
// The consequence has to be said out loud: until a soft fork defines v2 semantics, such an
// output is consensus-valid and spendable by anyone (BIP-141 skips unknown witnesses), so this
// address is a commitment target, not a custody address. Funding still lives on the classical
// output; the PQ evidence rides in that same transaction via opReturnScript below.
export const PQ_WITNESS_VERSION = 2;

// The program is what goes into the output. For n <= 16 it is the public key; otherwise it
// is a 32-byte hash commitment, which is the same trust model as P2WSH over P2WPKH.
export function pqProgram(pk, paramSet) {
  const p = getParams(paramSet);
  if (pk.length !== p.pkBytes) throw new Error(`pk is ${pk.length} bytes, ${p.name} needs ${p.pkBytes}`);
  if (p.pkBytes <= 40) return { program: pk, mode: 'direct' };
  return { program: shake256(32, PK_COMMIT, pk), mode: 'hashed' };
}

export function pqAddress(pk, paramSet, hrp = 'bc') {
  const { program, mode } = pqProgram(pk, paramSet);
  const script = witnessProgram(PQ_WITNESS_VERSION, program);
  return { address: bech32Address(hrp, PQ_WITNESS_VERSION, program), scriptPubKey: script, mode };
}

// OP_RETURN payload: version byte, parameter-set id, then the signature. Keeping the set id
// in the output is what lets a verifier pick the right parameter set 500 years from now.
export const SET_IDS = {
  'SLH-DSA-SHAKE-128s': 0x01, 'SLH-DSA-SHAKE-128f': 0x02,
  'SLH-DSA-SHAKE-192s': 0x03, 'SLH-DSA-SHAKE-192f': 0x04,
  'SLH-DSA-SHAKE-256s': 0x05, 'SLH-DSA-SHAKE-256f': 0x06,
  'SLH-DSA-SHA2-128s': 0x11, 'SLH-DSA-SHA2-128f': 0x12,
  'SLH-DSA-SHA2-192s': 0x13, 'SLH-DSA-SHA2-192f': 0x14,
  'SLH-DSA-SHA2-256s': 0x15, 'SLH-DSA-SHA2-256f': 0x16,
};

export function encodeCommit(paramSet, pk, sig) {
  const id = SET_IDS[paramSet];
  if (id === undefined) throw new Error(`no commitment id for parameter set ${paramSet}`);
  return cat(new Uint8Array([0x01, id]), pk, sig);
}

// Script evaluation stops at OP_RETURN, so the 520-byte script-element cap never applies to
// these pushes; only the push opcode encoding does.
export function opReturnScript(payload) {
  const parts = [];
  for (let off = 0; off < payload.length; off += 520) {
    const chunk = payload.subarray(off, Math.min(off + 520, payload.length));
    if (chunk.length <= 75) parts.push(new Uint8Array([chunk.length, ...chunk]));
    else parts.push(new Uint8Array([0x4d, chunk.length & 255, chunk.length >> 8, ...chunk]));
  }
  const script = new Uint8Array(1 + parts.reduce((a, p) => a + p.length, 0));
  script[0] = 0x6a;
  let off = 1;
  for (const p of parts) { script.set(p, off); off += p.length; }
  return script;
}

export function pqKeyFromSeed(master, index, paramSet) {
  const kp = deriveKeyPair(master, index, paramSet);
  const out = pqAddress(kp.pk, paramSet);
  return { ...kp, address: out.address, scriptPubKey: out.scriptPubKey, mode: out.mode };
}
