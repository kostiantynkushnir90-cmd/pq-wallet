// Wall-clock cost per parameter set, for the migration decision: sign time is how long a
// spend takes, verify time is what every node pays forever, keygen is wallet setup.
//
// Run this with nothing else on the CPU — timings under contention are meaningless here.
//   node test/bench.mjs                 # all 12 sets, 3 reps
//   node test/bench.mjs --set=SHA2-256s --reps=5
import { SLHDSA } from '../src/pq/slhdsa.mjs';
import { setNames } from '../src/pq/params.mjs';
import { shake256 } from '../src/pq/hash.mjs';

const argv = Object.fromEntries(process.argv.slice(2).map((a) => {
  const body = a.replace(/^--/, '');
  const i = body.indexOf('=');
  return i < 0 ? [body, true] : [body.slice(0, i), body.slice(i + 1)];
}));

const sets = argv.set ? ['SLH-DSA-' + String(argv.set).toUpperCase()] : setNames;
const reps = Number(argv.reps ?? 3);
const msg = shake256(32, new TextEncoder().encode('bench message'));

function median(xs) {
  const s = [...xs].sort((a, b) => a - b);
  return s.length % 2 ? s[(s.length - 1) >> 1] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2;
}

console.log('set'.padEnd(21) + 'keygen ms'.padStart(10) + 'sign ms'.padStart(10) + 'verify ms'.padStart(11) + 'sig B'.padStart(8) + 'hashes/sign'.padStart(13));
for (const name of sets) {
  const slh = new SLHDSA(name);
  slh.counting = true;
  const kg = [], sg = [], vf = [];
  let signOps = 0;
  for (let r = 0; r < reps; r++) {
    let t = process.hrtime.bigint();
    slh.hashCalls = 0;
    let part = 0;
    const { sk, pk } = slh.keygen((len) => new Uint8Array(len).fill(0x11 + r * 3 + part++));
    kg.push(Number(process.hrtime.bigint() - t) / 1e6);
    const kgOps = slh.hashCalls;
    t = process.hrtime.bigint();
    slh.hashCalls = 0;
    const sig = slh.sign(msg, sk);
    sg.push(Number(process.hrtime.bigint() - t) / 1e6);
    signOps = slh.hashCalls;
    t = process.hrtime.bigint();
    slh.hashCalls = 0;
    const ok = slh.verify(msg, sig, pk);
    vf.push(Number(process.hrtime.bigint() - t) / 1e6);
    if (!ok) throw new Error(`${name}: bench verify failed`);
    if (r === 0) process.stderr.write(`${slh.name}: keygen ${kgOps} hashes, verify ${slh.hashCalls}\n`);
  }
  console.log(
    slh.name.padEnd(21) +
    median(kg).toFixed(1).padStart(10) +
    median(sg).toFixed(1).padStart(10) +
    median(vf).toFixed(1).padStart(11) +
    String(slh.p.sigBytes).padStart(8) +
    String(signOps).padStart(13)
  );
}
