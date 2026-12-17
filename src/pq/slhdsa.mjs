import { getParams } from './params.mjs';
import { shake256, sha256, sha512, hmac, mgf1, cat, toHex, PH } from './hash.mjs';

const WOTS_HASH = 0;
const WOTS_PK = 1;
const TREE = 2;
const FORS_TREE = 3;
const FORS_ROOTS = 4;
const WOTS_PRF = 5;
const FORS_PRF = 6;

const ZERO_ADRS = () => new Uint8Array(32);

function setLayer(a, l) {
  a[0] = (l >>> 24) & 255; a[1] = (l >>> 16) & 255; a[2] = (l >>> 8) & 255; a[3] = l & 255;
}
function setTreeAddr(a, t) {
  let v = typeof t === 'bigint' ? t : BigInt(t);
  for (let i = 15; i >= 4; i--) { a[i] = Number(v & 255n); v >>= 8n; }
}
function setTypeAndClear(a, y) {
  a[16] = 0; a[17] = 0; a[18] = 0; a[19] = y;
  a.fill(0, 20, 32);
}
function be32(a, off, i) {
  a[off] = (i / 16777216) & 255; a[off + 1] = (i >>> 16) & 255; a[off + 2] = (i >>> 8) & 255; a[off + 3] = i & 255;
}
function le32(a, off) {
  return a[off] * 16777216 + (a[off + 1] << 16) + (a[off + 2] << 8) + a[off + 3];
}
function setKeyPair(a, i) { be32(a, 20, i); }
function setChainOrHeight(a, i) { be32(a, 24, i); }
function setHashOrIndex(a, i) { be32(a, 28, i); }
function getKeyPair(a) { return le32(a, 20); }
function getTreeIndex(a) { return le32(a, 28); }
function eq(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}
function toIntBig(bytes) {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v;
}
function toByte(x, len) {
  const out = new Uint8Array(len);
  let v = typeof x === 'bigint' ? x : BigInt(x);
  for (let i = len - 1; i >= 0; i--) { out[i] = Number(v & 255n); v >>= 8n; }
  return out;
}

// Algorithm 4: base_2b(X, b, out_len)
function base2b(X, b, outLen) {
  const out = new Int32Array(outLen);
  let inIdx = 0;
  let bits = 0;
  let total = 0;
  for (let o = 0; o < outLen; o++) {
    while (bits < b) {
      total = (total << 8) | X[inIdx++];
      bits += 8;
    }
    total &= (1 << bits) - 1;
    bits -= b;
    out[o] = total >>> bits;
    total &= (1 << bits) - 1;
  }
  return out;
}

export class SLHDSA {
  constructor(name) {
    const p = getParams(name);
    this.p = p;
    this.name = p.name;
    this.n = p.n;
    this.sha2 = p.hash === 'SHA2';
    this.cat1 = p.cat === 1;
    this.pad256 = new Uint8Array(64 - p.n);
    this.cat512 = new Uint8Array(128 - p.n);
    this.hashCalls = 0;
    this.counting = false;
  }

  tick(n = 1) {
    if (this.counting) this.hashCalls += n;
  }

  // Section 11.1 — every function is SHAKE256 with a fixed output length.
  // Section 11.2 — the SHA2 sets take a 22-byte compressed ADRS and Trunc_n over SHA-2.
  f(pkSeed, adrs, m1) {
    this.tick();
    if (!this.sha2) return shake256(this.n, pkSeed, adrs, m1);
    return sha256(pkSeed, this.pad256, this.cAdrs(adrs), m1).subarray(0, this.n);
  }
  h(pkSeed, adrs, m2) {
    this.tick();
    if (!this.sha2) return shake256(this.n, pkSeed, adrs, m2);
    const big = this.cat512;
    return (this.cat1 ? sha256(pkSeed, this.pad256, this.cAdrs(adrs), m2) : sha512(pkSeed, big, this.cAdrs(adrs), m2)).subarray(0, this.n);
  }
  t(pkSeed, adrs, ml) {
    return this.h(pkSeed, adrs, ml);
  }
  prf(pkSeed, skSeed, adrs) {
    this.tick();
    if (!this.sha2) return shake256(this.n, pkSeed, adrs, skSeed);
    return sha256(pkSeed, this.pad256, this.cAdrs(adrs), skSeed).subarray(0, this.n);
  }
  prfMsg(skPrf, optRand, M) {
    this.tick();
    if (!this.sha2) return shake256(this.n, skPrf, optRand, M);
    return this.cat1 ? hmac('sha256', skPrf, optRand, M).subarray(0, this.n) : hmac('sha512', skPrf, optRand, M).subarray(0, this.n);
  }
  hMsg(R, pkSeed, pkRoot, M) {
    this.tick();
    if (!this.sha2) return shake256(this.p.m, R, pkSeed, pkRoot, M);
    const inner = this.cat1 ? sha256(R, pkSeed, pkRoot, M) : sha512(R, pkSeed, pkRoot, M);
    return mgf1(this.cat1 ? 'sha256' : 'sha512', this.cat1 ? 32 : 64, cat(R, pkSeed, inner), this.p.m);
  }

  // ADRS_c = ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32]  (Figure 18)
  cAdrs(a) {
    if (!this.sha2) return a;
    return cat(a.subarray(3, 4), a.subarray(8, 16), a.subarray(19, 20), a.subarray(20, 32));
  }

  // Algorithm 5: chain(X, i, s, PK.seed, ADRS)
  chain(X, i, s, pkSeed, adrs) {
    let tmp = X;
    for (let j = i; j < i + s; j++) {
      setHashOrIndex(adrs, j);
      tmp = this.f(pkSeed, adrs, tmp);
    }
    return tmp;
  }

  // Algorithm 6: wots_pkGen(SK.seed, PK.seed, ADRS)
  wotsPkGen(skSeed, pkSeed, adrs) {
    const { len, w, n } = this.p;
    const skAdrs = adrs.slice();
    setTypeAndClear(skAdrs, WOTS_PRF);
    setKeyPair(skAdrs, getKeyPair(adrs));
    const tmp = new Uint8Array(len * n);
    for (let i = 0; i < len; i++) {
      setChainOrHeight(skAdrs, i);
      const sk = this.prf(pkSeed, skSeed, skAdrs);
      setChainOrHeight(adrs, i);
      tmp.set(this.chain(sk, 0, w - 1, pkSeed, adrs), i * n);
    }
    const pkAdrs = adrs.slice();
    setTypeAndClear(pkAdrs, WOTS_PK);
    setKeyPair(pkAdrs, getKeyPair(adrs));
    return this.t(pkSeed, pkAdrs, tmp);
  }

  // Algorithms 7 and 8 share the message/checksum expansion.
  wotsMsgInts(M) {
    const { len1, len2, lgw, w, n } = this.p;
    const msg = base2b(M, lgw, len1);
    let csum = 0;
    for (let i = 0; i < len1; i++) csum += w - 1 - msg[i];
    csum = csum << ((8 - ((len2 * lgw) % 8)) % 8);
    const cs = base2b(toByte(csum, Math.ceil((len2 * lgw) / 8)), lgw, len2);
    const out = new Int32Array(len1 + len2);
    out.set(msg, 0);
    out.set(cs, len1);
    return out;
  }

  // Algorithm 7: wots_sign(M, SK.seed, PK.seed, ADRS)
  wotsSign(M, skSeed, pkSeed, adrs) {
    const { len, w, n } = this.p;
    const msg = this.wotsMsgInts(M);
    const skAdrs = adrs.slice();
    setTypeAndClear(skAdrs, WOTS_PRF);
    setKeyPair(skAdrs, getKeyPair(adrs));
    const sig = new Uint8Array(len * n);
    for (let i = 0; i < len; i++) {
      setChainOrHeight(skAdrs, i);
      const sk = this.prf(pkSeed, skSeed, skAdrs);
      setChainOrHeight(adrs, i);
      sig.set(this.chain(sk, 0, msg[i], pkSeed, adrs), i * n);
    }
    return sig;
  }

  // Algorithm 8: wots_pkFromSig(sig, M, PK.seed, ADRS)
  wotsPkFromSig(sig, M, pkSeed, adrs) {
    const { len, w, n } = this.p;
    const msg = this.wotsMsgInts(M);
    const tmp = new Uint8Array(len * n);
    for (let i = 0; i < len; i++) {
      setChainOrHeight(adrs, i);
      tmp.set(this.chain(sig.subarray(i * n, (i + 1) * n), msg[i], w - 1 - msg[i], pkSeed, adrs), i * n);
    }
    const pkAdrs = adrs.slice();
    setTypeAndClear(pkAdrs, WOTS_PK);
    setKeyPair(pkAdrs, getKeyPair(adrs));
    return this.t(pkSeed, pkAdrs, tmp);
  }

  // Algorithm 9: xmss_node(SK.seed, i, z, PK.seed, ADRS)
  xmssNode(skSeed, i, z, pkSeed, adrs) {
    if (z === 0) {
      setTypeAndClear(adrs, WOTS_HASH);
      setKeyPair(adrs, i);
      return this.wotsPkGen(skSeed, pkSeed, adrs);
    }
    const l = this.xmssNode(skSeed, 2 * i, z - 1, pkSeed, adrs);
    const r = this.xmssNode(skSeed, 2 * i + 1, z - 1, pkSeed, adrs);
    setTypeAndClear(adrs, TREE);
    setChainOrHeight(adrs, z);
    setHashOrIndex(adrs, i);
    return this.h(pkSeed, adrs, cat(l, r));
  }

  // Algorithm 10: xmss_sign(M, SK.seed, idx, PK.seed, ADRS)
  xmssSign(M, skSeed, idx, pkSeed, adrs) {
    const { hp, n, wotsSigBytes, xmssSigBytes } = this.p;
    const out = new Uint8Array(xmssSigBytes);
    for (let j = 0; j < hp; j++) {
      const k = Math.floor(idx / 2 ** j) ^ 1;
      out.set(this.xmssNode(skSeed, k, j, pkSeed, adrs), wotsSigBytes + j * n);
    }
    setTypeAndClear(adrs, WOTS_HASH);
    setKeyPair(adrs, idx);
    out.set(this.wotsSign(M, skSeed, pkSeed, adrs), 0);
    return out;
  }

  // Algorithm 11: xmss_pkFromSig(idx, SIG_XMSS, M, PK.seed, ADRS)
  xmssPkFromSig(idx, sigXmss, M, pkSeed, adrs) {
    const { hp, n, wotsSigBytes } = this.p;
    setTypeAndClear(adrs, WOTS_HASH);
    setKeyPair(adrs, idx);
    let node = this.wotsPkFromSig(sigXmss.subarray(0, wotsSigBytes), M, pkSeed, adrs);
    setTypeAndClear(adrs, TREE);
    setHashOrIndex(adrs, idx);
    for (let k = 0; k < hp; k++) {
      const auth = sigXmss.subarray(wotsSigBytes + k * n, wotsSigBytes + (k + 1) * n);
      setChainOrHeight(adrs, k + 1);
      if (Math.floor(idx / 2 ** k) % 2 === 0) {
        setHashOrIndex(adrs, getTreeIndex(adrs) / 2);
        node = this.h(pkSeed, adrs, cat(node, auth));
      } else {
        setHashOrIndex(adrs, (getTreeIndex(adrs) - 1) / 2);
        node = this.h(pkSeed, adrs, cat(auth, node));
      }
    }
    return node;
  }

  // Algorithm 14: fors_skGen(SK.seed, PK.seed, ADRS, idx)
  forsSkGen(skSeed, pkSeed, adrs, idx) {
    const skAdrs = adrs.slice();
    setTypeAndClear(skAdrs, FORS_PRF);
    setKeyPair(skAdrs, getKeyPair(adrs));
    setHashOrIndex(skAdrs, idx);
    return this.prf(pkSeed, skSeed, skAdrs);
  }

  // Algorithm 15: fors_node(SK.seed, i, z, PK.seed, ADRS)
  forsNode(skSeed, i, z, pkSeed, adrs) {
    if (z === 0) {
      const sk = this.forsSkGen(skSeed, pkSeed, adrs, i);
      setChainOrHeight(adrs, 0);
      setHashOrIndex(adrs, i);
      return this.f(pkSeed, adrs, sk);
    }
    const l = this.forsNode(skSeed, 2 * i, z - 1, pkSeed, adrs);
    const r = this.forsNode(skSeed, 2 * i + 1, z - 1, pkSeed, adrs);
    setChainOrHeight(adrs, z);
    setHashOrIndex(adrs, i);
    return this.h(pkSeed, adrs, cat(l, r));
  }

  // Algorithm 16: fors_sign(md, SK.seed, PK.seed, ADRS)
  forsSign(md, skSeed, pkSeed, adrs) {
    const { a, k, n } = this.p;
    const indices = base2b(md, a, k);
    const out = new Uint8Array(k * (a + 1) * n);
    for (let i = 0; i < k; i++) {
      out.set(this.forsSkGen(skSeed, pkSeed, adrs, i * 2 ** a + indices[i]), i * (a + 1) * n);
      for (let j = 0; j < a; j++) {
        const s = Math.floor(indices[i] / 2 ** j) ^ 1;
        out.set(this.forsNode(skSeed, i * 2 ** (a - j) + s, j, pkSeed, adrs), (i * (a + 1) + 1 + j) * n);
      }
    }
    return out;
  }

  // Algorithm 17: fors_pkFromSig(SIG_FORS, md, PK.seed, ADRS)
  forsPkFromSig(sigFors, md, pkSeed, adrs) {
    const { a, k, n } = this.p;
    const indices = base2b(md, a, k);
    const roots = new Uint8Array(k * n);
    for (let i = 0; i < k; i++) {
      const base = i * (a + 1) * n;
      const sk = sigFors.subarray(base, base + n);
      setChainOrHeight(adrs, 0);
      setHashOrIndex(adrs, i * 2 ** a + indices[i]);
      let node = this.f(pkSeed, adrs, sk);
      for (let j = 0; j < a; j++) {
        const auth = sigFors.subarray(base + (1 + j) * n, base + (2 + j) * n);
        setChainOrHeight(adrs, j + 1);
        if (Math.floor(indices[i] / 2 ** j) % 2 === 0) {
          setHashOrIndex(adrs, getTreeIndex(adrs) / 2);
          node = this.h(pkSeed, adrs, cat(node, auth));
        } else {
          setHashOrIndex(adrs, (getTreeIndex(adrs) - 1) / 2);
          node = this.h(pkSeed, adrs, cat(auth, node));
        }
      }
      roots.set(node, i * n);
    }
    const forsPkAdrs = adrs.slice();
    setTypeAndClear(forsPkAdrs, FORS_ROOTS);
    setKeyPair(forsPkAdrs, getKeyPair(adrs));
    return this.t(pkSeed, forsPkAdrs, roots);
  }

  // Algorithm 12: ht_sign(M, SK.seed, PK.seed, idx_tree, idx_leaf)
  htSign(M, skSeed, pkSeed, idxTree, idxLeaf) {
    const { d, hp, xmssSigBytes } = this.p;
    const adrs = ZERO_ADRS();
    setTreeAddr(adrs, idxTree);
    let out = this.xmssSign(M, skSeed, idxLeaf, pkSeed, adrs);
    let root = this.xmssPkFromSig(idxLeaf, out, M, pkSeed, adrs);
    for (let j = 1; j < d; j++) {
      const leaf = Number(BigInt(idxTree) % this.p.maxIdxtleaf);
      idxTree = BigInt(idxTree) >> BigInt(hp);
      setLayer(adrs, j);
      setTreeAddr(adrs, idxTree);
      const sig = this.xmssSign(root, skSeed, leaf, pkSeed, adrs);
      out = cat(out, sig);
      if (j < d - 1) root = this.xmssPkFromSig(leaf, sig, root, pkSeed, adrs);
    }
    return out;
  }

  // Algorithm 13: ht_verify(M, SIG_HT, PK.seed, idx_tree, idx_leaf, PK.root)
  htVerify(M, sigHt, pkSeed, idxTree, idxLeaf, pkRoot) {
    const { d, hp, xmssSigBytes } = this.p;
    const adrs = ZERO_ADRS();
    setTreeAddr(adrs, idxTree);
    let node = this.xmssPkFromSig(idxLeaf, sigHt.subarray(0, xmssSigBytes), M, pkSeed, adrs);
    for (let j = 1; j < d; j++) {
      const leaf = Number(BigInt(idxTree) % this.p.maxIdxtleaf);
      idxTree = BigInt(idxTree) >> BigInt(hp);
      setLayer(adrs, j);
      setTreeAddr(adrs, idxTree);
      node = this.xmssPkFromSig(leaf, sigHt.subarray(j * xmssSigBytes, (j + 1) * xmssSigBytes), node, pkSeed, adrs);
    }
    return eq(node, pkRoot);
  }

  splitSk(sk) {
    const n = this.n;
    if (sk.length !== 4 * n) throw new Error(`SK must be ${4 * n} bytes, got ${sk.length}`);
    return { skSeed: sk.subarray(0, n), skPrf: sk.subarray(n, 2 * n), pkSeed: sk.subarray(2 * n, 3 * n), pkRoot: sk.subarray(3 * n, 4 * n) };
  }

  // Algorithm 18: slh_keygen_internal
  keygenInternal(skSeed, skPrf, pkSeed) {
    const adrs = ZERO_ADRS();
    setLayer(adrs, this.p.d - 1);
    const pkRoot = this.xmssNode(skSeed, 0, this.p.hp, pkSeed, adrs);
    return {
      sk: cat(skSeed, skPrf, pkSeed, pkRoot),
      pk: cat(pkSeed, pkRoot),
    };
  }

  // Algorithm 19: slh_sign_internal(M, SK, addrnd)
  signInternal(M, sk, addrnd = null) {
    const { n, mdBytes, idxtreeBytes, idxtleafBytes } = this.p;
    const { skSeed, skPrf, pkSeed, pkRoot } = this.splitSk(sk);
    const optRand = addrnd ?? pkSeed;
    const R = this.prfMsg(skPrf, optRand, M);
    const digest = this.hMsg(R, pkSeed, pkRoot, M);
    const md = digest.subarray(0, mdBytes);
    const idxTree = toIntBig(digest.subarray(mdBytes, mdBytes + idxtreeBytes)) % this.p.maxIdxtree;
    const idxLeaf = Number(toIntBig(digest.subarray(mdBytes + idxtreeBytes, mdBytes + idxtreeBytes + idxtleafBytes)) % this.p.maxIdxtleaf);
    const adrs = ZERO_ADRS();
    setTreeAddr(adrs, idxTree);
    setTypeAndClear(adrs, FORS_TREE);
    setKeyPair(adrs, idxLeaf);
    const sigFors = this.forsSign(md, skSeed, pkSeed, adrs);
    const pkFors = this.forsPkFromSig(sigFors, md, pkSeed, adrs);
    const sigHt = this.htSign(pkFors, skSeed, pkSeed, idxTree, idxLeaf);
    return cat(R, sigFors, sigHt);
  }

  // Algorithm 20: slh_verify_internal(M, SIG, PK)
  verifyInternal(M, sig, pk) {
    if (pk.length !== this.p.pkBytes) return false;
    if (sig.length !== this.p.sigBytes) return false;
    const { n, mdBytes, idxtreeBytes, idxtleafBytes, forsSigBytes, htSigBytes } = this.p;
    const pkSeed = pk.subarray(0, n);
    const pkRoot = pk.subarray(n, 2 * n);
    const R = sig.subarray(0, n);
    const sigFors = sig.subarray(n, n + forsSigBytes);
    const sigHt = sig.subarray(n + forsSigBytes, n + forsSigBytes + htSigBytes);
    const digest = this.hMsg(R, pkSeed, pkRoot, M);
    const md = digest.subarray(0, mdBytes);
    const idxTree = toIntBig(digest.subarray(mdBytes, mdBytes + idxtreeBytes)) % this.p.maxIdxtree;
    const idxLeaf = Number(toIntBig(digest.subarray(mdBytes + idxtreeBytes, mdBytes + idxtreeBytes + idxtleafBytes)) % this.p.maxIdxtleaf);
    const adrs = ZERO_ADRS();
    setTreeAddr(adrs, idxTree);
    setTypeAndClear(adrs, FORS_TREE);
    setKeyPair(adrs, idxLeaf);
    const pkFors = this.forsPkFromSig(sigFors, md, pkSeed, adrs);
    return this.htVerify(pkFors, sigHt, pkSeed, idxTree, idxLeaf, pkRoot);
  }

  // Algorithm 21: slh_keygen
  keygen(randomBytes) {
    const n = this.n;
    const rnd = randomBytes ?? (() => { throw new Error('no random source supplied'); });
    const skSeed = rnd(n);
    const skPrf = rnd(n);
    const pkSeed = rnd(n);
    if (!skSeed || !skPrf || !pkSeed) return null;
    return this.keygenInternal(skSeed, skPrf, pkSeed);
  }

  // Algorithms 22 and 24: pure interface
  sign(M, sk, { ctx = new Uint8Array(0), addrnd = null } = {}) {
    if (ctx.length > 255) return null;
    const m = cat(Uint8Array.of(0, ctx.length), ctx, M);
    return this.signInternal(m, sk, addrnd);
  }

  verify(M, sig, pk, { ctx = new Uint8Array(0) } = {}) {
    if (ctx.length > 255) return false;
    return this.verifyInternal(cat(Uint8Array.of(0, ctx.length), ctx, M), sig, pk);
  }

  // Algorithms 23 and 25: pre-hash interface
  preHashMsg(M, phName, ctx) {
    const ph = PH[phName];
    if (!ph) throw new Error(`unsupported pre-hash function: ${phName}`);
    return cat(Uint8Array.of(1, ctx.length), ctx, ph.oid, ph.run(M));
  }

  hashSign(M, sk, phName, { ctx = new Uint8Array(0), addrnd = null } = {}) {
    if (ctx.length > 255) return null;
    return this.signInternal(this.preHashMsg(M, phName, ctx), sk, addrnd);
  }

  hashVerify(M, sig, pk, phName, { ctx = new Uint8Array(0) } = {}) {
    if (ctx.length > 255) return false;
    return this.verifyInternal(this.preHashMsg(M, phName, ctx), sig, pk);
  }
}

export { toHex, fromHex } from './hash.mjs';
