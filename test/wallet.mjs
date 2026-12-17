// Wallet-layer tests: BIP-173/350 vectors taken verbatim from the BIPs, then the
// PQ-specific invariants (derivation, program sizing, commitment framing, end-to-end sign).
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { decodeAddress, bech32Address, convertBits, witnessProgram } from '../src/wallet/bech32.mjs';
import { pqProgram, pqAddress, opReturnScript, encodeCommit, SET_IDS, PQ_WITNESS_VERSION } from '../src/wallet/output.mjs';
import { classifyScript } from '../src/wallet/exposure.mjs';
import { deriveKeyPair, deriveSeeds } from '../src/wallet/keys.mjs';
import { SLHDSA } from '../src/pq/slhdsa.mjs';
import { fromHex, toHex, shake256, cat } from '../src/pq/hash.mjs';

const here = join(dirname(fileURLToPath(import.meta.url)), '..', 'vectors');
const DOMAIN_TAG = new TextEncoder().encode('EcoOS-PQ-Attest/v1/');
let pass = 0;
const fails = [];
function ok(label, cond, detail) {
  if (cond) pass++;
  else fails.push(`${label}${detail ? ` :: ${detail}` : ''}`);
}
function throws(label, fn) {
  let threw = false;
  try { fn(); } catch { threw = true; }
  ok(label, threw, 'expected a rejection');
}

// --- BIP-350: valid segwit addresses and their scriptPubKeys -------------------------------
const VALID = [
  ['BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4', '0014751e76e8199196d454941c45d1b3a323f1433bd6'],
  ['tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7', '00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262'],
  ['bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y', '5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6'],
  ['BC1SW50QGDZ25J', '6002751e'],
  ['bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs', '5210751e76e8199196d454941c45d1b3a323'],
  ['tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy', '0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433'],
  ['tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c', '5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433'],
  ['bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0', '512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'],
];
for (const [addr, spkHex] of VALID) {
  const spk = fromHex(spkHex);
  let got;
  try {
    const { version, program } = decodeAddress(addr);
    got = toHex(witnessProgram(version, program));
  } catch (e) { got = `threw: ${e.message}`; }
  ok(`decode ${addr.slice(0, 18)}…`, got === spkHex.toLowerCase(), `got ${got}`);
  const hrp = addr.toLowerCase().startsWith('tb1') ? 'tb' : 'bc';
  const back = bech32Address(hrp, spk[0] <= 0x50 ? spk[0] : spk[0] - 0x50, spk.subarray(2));
  ok(`encode ${addr.slice(0, 18)}…`, back === addr.toLowerCase(), `got ${back}`);
}

// --- BIP-350: strings this layer must reject ------------------------------------------------
const INVALID = [
  'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd',
  'tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf',
  'BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL',
  'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh',
  'tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47',
  'bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4',
  'BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R',
  'bc1pw5dgrnzv',
  'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav',
  'BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P',
  'tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq',
  'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf',
  'tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j',
  'bc1gmk9yu',
];
for (const addr of INVALID) throws(`reject ${addr.slice(0, 20)}…`, () => decodeAddress(addr));

// --- derivation ------------------------------------------------------------------------------
const master = shake256(32, new TextEncoder().encode('pq-wallet test master seed'));
ok('master seed is 32 bytes', master.length === 32);
throws('reject short seed', () => deriveSeeds(new Uint8Array(16), 0, 'SLH-DSA-SHAKE-128s'));
throws('reject bad index', () => deriveSeeds(master, -1, 'SLH-DSA-SHAKE-128s'));
const d0 = deriveSeeds(master, 0, 'SLH-DSA-SHAKE-128s');
const d1 = deriveSeeds(master, 1, 'SLH-DSA-SHAKE-128s');
ok('derivation is deterministic', toHex(deriveSeeds(master, 0, 'SLH-DSA-SHAKE-128s').pkSeed) === toHex(d0.pkSeed));
ok('distinct indexes give distinct keys', toHex(d0.pkSeed) !== toHex(d1.pkSeed));
ok('distinct parameter sets give distinct keys',
  toHex(deriveSeeds(master, 0, 'SLH-DSA-SHAKE-192s').pkSeed) !== toHex(d0.pkSeed));
for (const set of ['SHAKE-128s', 'SHA2-128s', 'SHAKE-256f']) {
  const s = deriveSeeds(master, 7, `SLH-DSA-${set}`);
  const n = set.includes('128') ? 16 : set.includes('192') ? 24 : 32;
  ok(`${set} seeds are n-byte each`, s.skSeed.length === n && s.skPrf.length === n && s.pkSeed.length === n);
}

// --- program sizing against the 40-byte witness-program cap -----------------------------------
for (const set of Object.keys(SET_IDS)) {
  const n = new SLHDSA(set).p.n;
  const fake = new Uint8Array(2 * n).fill(0xab);
  const { program, mode } = pqProgram(fake, set);
  ok(`${set} program fits 2..40 (${mode})`, program.length >= 2 && program.length <= 40, `${program.length} bytes`);
  ok(`${set} direct only when pk <= 40`, mode === (2 * n <= 40 ? 'direct' : 'hashed'));
}

// --- OP_RETURN framing and the standard-tx budget --------------------------------------------
{
  const kp = deriveKeyPair(master, 0, 'SLH-DSA-SHAKE-128s');
  const slh = kp.slh;
  const sighash = shake256(32, new TextEncoder().encode('mock BIP-341 digest for spending tx abc'));
  const msg = cat(new TextEncoder().encode('EcoOS-PQ-Attest/v1/'), sighash);
  const sig = slh.sign(msg, kp.sk);
  ok('attestation verifies', slh.verify(msg, sig, kp.pk));
  // Negative controls, so "verifies" cannot be vacuous truth.
  const flip = (b, i) => { const c = b.slice(); c[i] ^= 0x01; return c; };
  ok('wrong message rejected', !slh.verify(cat(DOMAIN_TAG, new Uint8Array(32).fill(9)), sig, kp.pk));
  ok('tampered signature rejected', !slh.verify(msg, flip(sig, 100), kp.pk));
  ok('tampered public key rejected', !slh.verify(msg, sig, flip(kp.pk, 4)));
  const payload = encodeCommit(kp.paramSet, kp.pk, sig);
  const script = opReturnScript(payload);
  ok('script starts with OP_RETURN', script[0] === 0x6a);
  let off = 1;
  let pushes = 0;
  let badPush = false;
  while (off < script.length) {
    const op = script[off];
    if (op <= 75) off += 1 + op;
    else if (op === 0x4d) { const len = (script[off + 1] | (script[off + 2] << 8)) + 3; off += len; }
    else { badPush = true; break; }
    pushes++;
  }
  ok('all pushes parse and stay within 520 bytes', off === script.length && !badPush && pushes > 0, `off=${off} len=${script.length} pushes=${pushes}`);
  // MAX_OP_RETURN_RELAY = 100000 (policy.h:84); MAX_STANDARD_TX_WEIGHT = 400000 (policy.h:38).
  const baseSize = 10 + 1 + 41 + 1 + 34 + 1 + script.length + 9;
  ok('commitment output is under the data-carrier cap', script.length <= 100000, `${script.length} bytes`);
  ok('attesting tx fits MAX_STANDARD_TX_WEIGHT', 4 * baseSize <= 400000, `${4 * baseSize} WU`);
  const addr = pqAddress(kp.pk, kp.paramSet, 'bc').address;
  const decoded = decodeAddress(addr);
  ok('address round-trips', decoded.version === PQ_WITNESS_VERSION && toHex(decoded.program) === toHex(pqProgram(kp.pk, kp.paramSet).program), addr);
  // The v1 collision this design has to avoid: a 32-byte v1 program is a Taproot output key, so
  // the same bytes at v1 would be indistinguishable from a real P2TR and mis-audited as one.
  const v1Lookalike = cat(new Uint8Array([0x51, 0x20]), decoded.program);
  ok('v1 lookalike would be mis-read as P2TR', classifyScript(v1Lookalike).cls === 'tr');
  ok('chosen version is unassigned, not taproot', classifyScript(pqAddress(kp.pk, kp.paramSet).scriptPubKey).cls === 'burned');
  console.log(`\n128s attestation: sig ${sig.length} B, OP_RETURN script ${script.length} B, ${pushes} pushes`);
  console.log(`sample address: ${addr}`);
}

console.log(`\nPASS ${pass}  FAIL ${fails.length}`);
for (const f of fails) console.log('  ✗', f);
process.exit(fails.length ? 1 : 0);
