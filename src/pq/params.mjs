// FIPS 205, Table 2. All twelve sets; hash names which of the Section 11.1 (SHAKE) or
// Section 11.2 (SHA2) hash instantiations get applied to the primitives.
const SETS = {
  'SLH-DSA-SHAKE-128s': { hash: 'SHAKE', n: 16, h: 63, d: 7, a: 12, k: 14, lgw: 4, cat: 1, m: 30, pk: 32, sig: 7856 },
  'SLH-DSA-SHAKE-128f': { hash: 'SHAKE', n: 16, h: 66, d: 22, a: 6, k: 33, lgw: 4, cat: 1, m: 34, pk: 32, sig: 17088 },
  'SLH-DSA-SHAKE-192s': { hash: 'SHAKE', n: 24, h: 63, d: 7, a: 14, k: 17, lgw: 4, cat: 3, m: 39, pk: 48, sig: 16224 },
  'SLH-DSA-SHAKE-192f': { hash: 'SHAKE', n: 24, h: 66, d: 22, a: 8, k: 33, lgw: 4, cat: 3, m: 42, pk: 48, sig: 35664 },
  'SLH-DSA-SHAKE-256s': { hash: 'SHAKE', n: 32, h: 64, d: 8, a: 14, k: 22, lgw: 4, cat: 5, m: 47, pk: 64, sig: 29792 },
  'SLH-DSA-SHAKE-256f': { hash: 'SHAKE', n: 32, h: 68, d: 17, a: 9, k: 35, lgw: 4, cat: 5, m: 49, pk: 64, sig: 49856 },
  'SLH-DSA-SHA2-128s': { hash: 'SHA2', n: 16, h: 63, d: 7, a: 12, k: 14, lgw: 4, cat: 1, m: 30, pk: 32, sig: 7856 },
  'SLH-DSA-SHA2-128f': { hash: 'SHA2', n: 16, h: 66, d: 22, a: 6, k: 33, lgw: 4, cat: 1, m: 34, pk: 32, sig: 17088 },
  'SLH-DSA-SHA2-192s': { hash: 'SHA2', n: 24, h: 63, d: 7, a: 14, k: 17, lgw: 4, cat: 3, m: 39, pk: 48, sig: 16224 },
  'SLH-DSA-SHA2-192f': { hash: 'SHA2', n: 24, h: 66, d: 22, a: 8, k: 33, lgw: 4, cat: 3, m: 42, pk: 48, sig: 35664 },
  'SLH-DSA-SHA2-256s': { hash: 'SHA2', n: 32, h: 64, d: 8, a: 14, k: 22, lgw: 4, cat: 5, m: 47, pk: 64, sig: 29792 },
  'SLH-DSA-SHA2-256f': { hash: 'SHA2', n: 32, h: 68, d: 17, a: 9, k: 35, lgw: 4, cat: 5, m: 49, pk: 64, sig: 49856 },
};

export const setNames = Object.keys(SETS);

function ceilDiv(x, y) {
  return (x + y - 1) / y | 0;
}

// Algorithm 1: gen_len2(n, lgw)
function genLen2(n, lgw) {
  const w = 1 << lgw;
  const len1 = ceilDiv(8 * n, lgw);
  const maxChecksum = len1 * (w - 1);
  let len2 = 1;
  let capacity = w;
  while (capacity <= maxChecksum) {
    len2 += 1;
    capacity *= w;
  }
  return len2;
}

export function getParams(name) {
  const key = Object.keys(SETS).find((k) => k.toLowerCase() === String(name).toLowerCase());
  const s = SETS[key];
  if (!s) throw new Error(`unknown parameter set: ${name}`);
  const w = 1 << s.lgw;
  const len1 = ceilDiv(8 * s.n, s.lgw);
  const len2 = genLen2(s.n, s.lgw);
  const len = len1 + len2;
  const hp = s.h / s.d;
  if (hp !== Math.floor(s.h / s.d)) throw new Error(`h must be divisible by d for ${name}`);
  const m = ceilDiv(s.h - hp, 8) + ceilDiv(s.k * s.a, 8) + ceilDiv(hp, 8);
  const pk = 2 * s.n;
  const sig = (1 + s.k * (1 + s.a) + s.h + s.d * len) * s.n;
  // Table 2 is the authority; a derived mismatch means the derivation above is wrong.
  if (m !== s.m || pk !== s.pk || sig !== s.sig) {
    throw new Error(`${name}: derived m/pk/sig ${m}/${pk}/${sig} != Table 2 ${s.m}/${s.pk}/${s.sig}`);
  }
  return {
    name: key, hash: s.hash, n: s.n, h: s.h, d: s.d, a: s.a, k: s.k, lgw: s.lgw, cat: s.cat,
    w, len1, len2, len, hp, m, pkBytes: pk, sigBytes: sig,
    mdBytes: ceilDiv(s.k * s.a, 8),
    idxtreeBytes: ceilDiv(s.h - hp, 8),
    idxtleafBytes: ceilDiv(hp, 8),
    skBytes: 4 * s.n,
    forsSigBytes: s.k * (1 + s.a) * s.n,
    htSigBytes: (s.h + s.d * len) * s.n,
    xmssSigBytes: (hp + len) * s.n,
    wotsSigBytes: len * s.n,
    maxIdxtree: 2n ** BigInt(s.h - hp),
    maxIdxtleaf: 2n ** BigInt(hp),
  };
}
