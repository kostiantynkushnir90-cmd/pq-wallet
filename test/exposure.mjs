// Exposure audit tests: fixture UTXOs use real output-script shapes, arbitrary payloads.
import { classify, classifyScript, audit, btcToSats } from '../src/wallet/exposure.mjs';
import { fromHex, toHex } from '../src/pq/hash.mjs';

let pass = 0;
const fails = [];
const ok = (label, cond, detail) => {
  if (cond) pass++;
  else fails.push(`${label}${detail ? ` :: ${detail}` : ''}`);
};
const H = (hex, times) => hex.repeat(times);
const J = (x) => JSON.stringify(x, (k, v) => (typeof v === 'bigint' ? String(v) : v));

ok('exact decimal sats', btcToSats('0.12345678') === 12345678n, String(btcToSats('0.12345678')));
ok('whole coins', btcToSats('21000000') === 2100000000000000n);
ok('short fraction pads', btcToSats('1.5') === 150000000n);
ok('float input survives toFixed', btcToSats(0.1 + 0.2) === 30000000n, String(btcToSats(0.1 + 0.2)));
ok('rejects exponent form', (() => { try { btcToSats('1e-8'); return false; } catch { return true; } })());
ok('rejects garbage', (() => { try { btcToSats('abc'); return false; } catch { return true; } })());

const CASES = [
  ['76a914' + H('01', 20) + '88ac', 'hash160'],
  ['a914' + H('02', 20) + '87', 'hash160'],
  ['0014' + H('03', 20), 'hash160'],
  ['0020' + H('04', 32), 'short'],
  ['5120' + H('05', 32), 'tr'],
  ['21' + H('06', 33) + 'ac', 'revealed'],
  ['5220' + H('07', 32), 'burned'],
  ['6a26' + H('08', 36), 'unknown'],
];
for (const [spk, want] of CASES) {
  const got = classifyScript(fromHex(spk));
  ok(`script ${spk.slice(0, 10)}… -> ${want}`, got.cls === want, `got ${got.cls} (${got.note})`);
}
ok('bare key length guard', classifyScript(fromHex('21' + H('06', 33) + 'ad')).cls === 'unknown');
ok('P2PKH checksum byte guard', classifyScript(fromHex('76a914' + H('01', 20) + '88ad')).cls === 'unknown');

const mk = (spk, amount, desc) => ({
  txid: toHex(fromHex(spk)).padEnd(64, '0').slice(0, 64),
  vout: 0,
  amount,
  scriptPubKey: spk,
  desc,
});
const rows = [
  mk('76a914' + H('11', 20) + '88ac', '0.5', 'pkh([d3/44h/0h/0h]xpub…/0/*)'),
  mk('5120' + H('12', 32), '1.25', 'tr([d3/86h/0h/0h]xpub…/0/*)'),
  mk('21' + H('13', 33) + 'ac', '0.001', 'pk(02…)'),
  mk('0020' + H('14', 32), '3.0', 'wsh(sortedmulti(2,…))'),
  mk('0014' + H('15', 20), '0.25', 'wpkh([d3/84h/0h/0h]xpub…/0/*)'),
];
// Reuse: the P2TR script was spent once before -> it must escalate to revealed.
const reuse = new Map([['5120' + H('12', 32), 1]]);
const a = audit(rows, reuse);

ok('total is exact in sats', a.totalSats === 50000000n + 125000000n + 100000n + 300000000n + 25000000n, String(a.totalSats));
ok('bare pubkey classed revealed', a.rows.find((r) => r.amountSats === 100000n).class === 'revealed');
ok('reused taproot escalated to revealed', a.byClass.revealed.count === 2, J(a.byClass));
ok('hash160 group holds pkh + wpkh', a.byClass.hash160.count === 2 && a.byClass.hash160.sats === 75000000n);
ok('wsh stays short', a.byClass.short.count === 1 && a.byClass.short.sats === 300000000n);
ok('no tr class survives classify', a.byClass.tr === undefined);
ok('revealed sorts first', a.rows[0].class === 'revealed');
ok('value orders inside a class', a.rows[0].amountSats === 125000000n, String(a.rows[0].amountSats));
ok('every class has an action', ['revealed', 'hash160', 'short', 'burned', 'unknown'].every((k) => a.actions[k]));
ok('priority set for every class', a.rows.every((r) => Number.isInteger(r.priority)), J(a.rows.map((r) => [r.class, r.priority])));

const burned = classify(mk('5220' + H('16', 32), '9.0', ''), new Map());
ok('unassigned witness flagged top priority', burned.class === 'burned' && burned.priority === 0, J(burned.reasons));

console.log(`\nPASS ${pass}  FAIL ${fails.length}`);
for (const f of fails) console.log('  x', f);
process.exit(fails.length ? 1 : 0);
