// BIP-173 bech32 and BIP-350 bech32m, plus the witness-program framing Bitcoin uses.
const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32 = 1;
const BECH32M = 0x2bc830a3;

function polymod(values) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const b = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((b >>> i) & 1) chk ^= GEN[i];
  }
  return chk;
}

function hrpExpand(hrp) {
  const out = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >>> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

function createChecksum(hrp, data, spec) {
  const values = hrpExpand(hrp).concat(data).concat([0, 0, 0, 0, 0, 0]);
  const mod = polymod(values) ^ spec;
  return [0, 1, 2, 3, 4, 5].map((i) => (mod >>> (5 * (5 - i))) & 31);
}

export function encode(hrp, data, spec = BECH32) {
  const combined = data.concat(createChecksum(hrp, data, spec));
  let out = hrp + '1';
  for (const d of combined) out += CHARSET[d];
  return out;
}

export function decode(addr) {
  let lower = true;
  let upper = true;
  for (const c of addr) {
    if (c >= 'a' && c <= 'z') upper = false;
    else if (c >= 'A' && c <= 'Z') lower = false;
  }
  if (!lower && !upper) throw new Error('mixed case in bech32 string');
  const s = addr.toLowerCase();
  const pos = s.lastIndexOf('1');
  if (pos < 1 || pos + 7 > s.length || s.length > 90) throw new Error('invalid bech32 framing');
  const hrp = s.slice(0, pos);
  const data = [];
  for (const c of s.slice(pos + 1)) {
    const v = CHARSET.indexOf(c);
    if (v === -1) throw new Error(`invalid bech32 character: ${c}`);
    data.push(v);
  }
  const spec = polymod(hrpExpand(hrp).concat(data));
  if (spec !== BECH32 && spec !== BECH32M) throw new Error('bad bech32 checksum');
  return { hrp, data: data.slice(0, -6), spec };
}

// BIP-143 generalised group conversion (8 bits <-> 5 bits), pad=true for encoding.
export function convertBits(data, from, to, pad) {
  let acc = 0;
  let bits = 0;
  const out = [];
  const maxv = (1 << to) - 1;
  for (const value of data) {
    if (value < 0 || value >> from) throw new Error('value out of range in group conversion');
    acc = (acc << from) | value;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (to - bits)) & maxv);
  } else if (bits >= from || ((acc << (to - bits)) & maxv)) {
    throw new Error('padding group is non-zero or too long');
  }
  return out;
}

// A witness output script: <version op> <2..40 byte program>. Core rejects programs
// outside that range, and an unknown version is *anyone-can-spend* until a fork defines it.
export function witnessProgram(version, program) {
  if (!Number.isInteger(version) || version < 0 || version > 16) throw new Error(`bad witness version ${version}`);
  if (program.length < 2 || program.length > 40) {
    throw new Error(`witness program is ${program.length} bytes; consensus allows 2..40`);
  }
  const script = new Uint8Array(2 + program.length);
  script[0] = version === 0 ? 0x00 : 0x50 + version;
  script[1] = program.length;
  script.set(program, 2);
  return script;
}

export function bech32Address(hrp, version, program) {
  const spec = version === 0 ? BECH32 : BECH32M;
  return encode(hrp, [version].concat(convertBits(program, 8, 5, true)), spec);
}

export function decodeAddress(addr) {
  const { hrp, data, spec } = decode(addr);
  const version = data[0];
  const program = Uint8Array.from(convertBits(data.slice(1), 5, 8, false));
  if (version > 16) throw new Error(`bad witness version ${version}`);
  if ((version === 0 && spec !== BECH32) || (version !== 0 && spec !== BECH32M)) {
    throw new Error('checksum constant does not match the witness version (BIP 350)');
  }
  if (program.length < 2 || program.length > 40) throw new Error(`bad program length ${program.length}`);
  if (version === 0 && program.length !== 20 && program.length !== 32) {
    throw new Error('v0 programs must be 20 or 32 bytes');
  }
  return { hrp, version, program };
}
