import { createHash, createHmac } from 'node:crypto';

export function toHex(b) {
  return Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString('hex');
}

export function fromHex(s) {
  return new Uint8Array(Buffer.from(s, 'hex'));
}

export function cat(...parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function shake256(outLen, ...parts) {
  const h = createHash('shake256', { outputLength: outLen });
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
}

export function shake128(outLen, ...parts) {
  const h = createHash('shake128', { outputLength: outLen });
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
}

export function sha256(...parts) {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
}

export function sha512(...parts) {
  const h = createHash('sha512');
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
}

export function hmac(algo, key, ...parts) {
  const h = createHmac(algo, Buffer.from(key.buffer, key.byteOffset, key.byteLength));
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
}

// FIPS 205 §11.2: MGF1 from RFC 8017 §B.2.1 over SHA-256 or SHA-512.
export function mgf1(algo, hashLen, seed, maskLen) {
  const counter = new Uint8Array(4);
  const out = new Uint8Array(maskLen);
  let off = 0;
  for (let c = 0; off < maskLen; c++) {
    const view = new DataView(counter.buffer);
    view.setUint32(0, c);
    const t = createHash(algo).update(seed).update(counter).digest();
    out.set(t.subarray(0, Math.min(hashLen, maskLen - off)), off);
    off += hashLen;
  }
  return out;
}

// Pre-hash functions accepted by FIPS 205 Algorithms 23/25. Every id lives under
// 2.16.840.1.101.3.4.2.<n>; the four spelled out in the standard (SHA-256=1, SHA-512=3,
// SHAKE128=11, SHAKE256=12) pin the encoding, and the ACVP vectors confirm the rest.
const NIST_HASH_ARC = '06096086480165030402';

function oid(lastByte) {
  return fromHex(NIST_HASH_ARC + lastByte.toString(16).padStart(2, '0'));
}

export const PH = {
  'SHA2-224': { oid: oid(4), run: (m) => digestOf('sha224', m, 28) },
  'SHA2-256': { oid: oid(1), run: (m) => digestOf('sha256', m, 32) },
  'SHA2-384': { oid: oid(2), run: (m) => digestOf('sha384', m, 48) },
  'SHA2-512': { oid: oid(3), run: (m) => digestOf('sha512', m, 64) },
  'SHA2-512/224': { oid: oid(5), run: (m) => digestOf('sha512-224', m, 28) },
  'SHA2-512/256': { oid: oid(6), run: (m) => digestOf('sha512-256', m, 32) },
  'SHA3-224': { oid: oid(7), run: (m) => digestOf('sha3-224', m, 28) },
  'SHA3-256': { oid: oid(8), run: (m) => digestOf('sha3-256', m, 32) },
  'SHA3-384': { oid: oid(9), run: (m) => digestOf('sha3-384', m, 48) },
  'SHA3-512': { oid: oid(10), run: (m) => digestOf('sha3-512', m, 64) },
  'SHAKE-128': { oid: oid(11), run: (m) => shake128(32, m) },
  'SHAKE-256': { oid: oid(12), run: (m) => shake256(64, m) },
};

function digestOf(algo, m, len) {
  return new Uint8Array(createHash(algo).update(m).digest().subarray(0, len));
}
