# pq-wallet

Post-quantum layer for an **existing** Bitcoin Core wallet: SLH-DSA (FIPS 205) in plain JavaScript,
key derivation, output formatting, UTXO quantum-exposure auditing and a CLI that produces verifiable
attestations.

Not an altcoin. Not a network fork. A POC for upgrading a wallet — the consensus-side change is
described in [`docs/pq-bitcoin-core-wallet.md`](docs/pq-bitcoin-core-wallet.md) (with `file:line`
references into Bitcoin Core master), and this repository is the part that can be executed today.

Українська версія: [`docs/ua-overview.md`](docs/ua-overview.md).

## Verified, not intended

Every number below is reproduced by a command in this repository. Conformance is against the official
NIST ACVP vectors for FIPS 205 (`revision: FIPS205`) — not against my own signing routine.

| surface | check | result |
|---|---|---|
| SLH-DSA keyGen | ACVP, all 12 parameter sets | **120 vectors / 240 comparisons**, byte-exact, 0 failures |
| SLH-DSA sigVer | ACVP, including 36 negative tests per set | **504 / 504** |
| SLH-DSA sigGen | ACVP, 52 vectors per set | **624 / 624** across all 12 sets |
| ACVP total | — | **1 248 vectors, 0 failures** |
| bech32 / bech32m | BIP-350 vectors (8 valid + 14 mutated) | inside **74 / 74** of `test/wallet.mjs` |
| key derivation | determinism, index and parameter-set independence | inside the same 74 |
| exposure classification | P2PKH/P2SH/P2WPKH/P2WSH/P2TR/bare + address reuse | **27 / 27** in `test/exposure.mjs` |

The point of external vectors: **self-verification does not find the two bugs that ACVP found.**
Signing and then verifying with your own code agrees with itself even when both halves deviate from
the standard the same way. Section 7 of the design document lists exactly which bugs that caught.

## Reproduce it

No dependencies — Node ≥ 20 only (`node:crypto` provides SHAKE128/256 and HMAC).

```sh
git clone https://github.com/kostiantynkushnir90-cmd/pq-wallet.git && cd pq-wallet
node test/kat.mjs                 # keyGen + sigVer for SLH-DSA-SHAKE-128s
node test/kat.mjs --suite=siggen  # 52 signature vectors, byte-exact
node test/kat.mjs --suite=keygen --set=SHA2-256f   # keyGen works for all 12 sets
node test/wallet.mjs              # wallet layer: 74 assertions
node test/exposure.mjs            # exposure auditor: 27 assertions
sh test/run-all.sh                # everything above in one go
```

### Cross-implementation checks

`tools/xvec.mjs` turns this implementation into one side of a differential test: it emits flat
JSONL records (sorted keys, lowercase hex, no nesting) that any other implementation can be asked
to match, and diffs the two files with a byte offset for the first difference.

```sh
node tools/xvec.mjs emit --suite=keygen --set=SHAKE-128s --limit=8 --out=ours.jsonl
node tools/xvec.mjs emit --suite=siggen --set=SHAKE-128s --limit=8 --out=ours.jsonl
node tools/xvec.mjs diff --mine=ours.jsonl --theirs=theirs.jsonl --fields=pk,sig
```

The `diff` output distinguishes a length disagreement from a content one, and for a content
difference names the record, the field and the first differing byte:

```
sig: match 10  mismatch 2
  ✗ siggen/25/215 sig: differs at byte 300 (0xed vs 0xad) of 7856
  ✗ siggen/26/221 sig: length 7852 vs ours 7856
```

`--inputs-only` emits the challenge without our answers, so a foreign implementation never sees the
expected value it is supposed to reproduce.

Expected last line: `PASS 52  FAIL 0` (sigGen), `PASS 74  FAIL 0` (wallet). The 12-set sigGen sweep is
`sh test/all-sets.sh`; its recorded output for all 12 sets is checked in at
`vectors/all-sets-12x52.summary` and `vectors/siggen-*.log`.

Only the vectors needed for the commands above are committed — see
[`vectors/README.md`](vectors/README.md) for how to regenerate the rest from the upstream dumps.

## Timing

Measured on an idle CPU (i9-9900K, single core, no SIMD, WASM or worker threads), median of 3, full
table in [`vectors/bench.out`](vectors/bench.out):

| set | keyGen | sign | verify | sig bytes | hash calls / sign |
|---|---|---|---|---|---|
| SLH-DSA-SHAKE-128s | 500 ms | 3 934 ms | 4.4 ms | 7 856 | 2 185 912 |
| SLH-DSA-SHAKE-128f | 8.6 ms | 185 ms | 11.8 ms | 17 088 | 104 922 |
| SLH-DSA-SHAKE-256s | 471 ms | 5 848 ms | 9.0 ms | 29 792 | 3 280 335 |
| SLH-DSA-SHA2-128s | 653 ms | 4 978 ms | 4.8 ms | 7 856 | 2 185 957 |

Three consequences that shaped the design: the `f` variants are the only tolerable interactive spend
path (a 100-input sweep is 0.3–1.4 min vs 6.6–15.1 min for `s`); the size ceiling that binds first is
transaction **weight**, not the OP_RETURN byte cap; and verification is not the soft-fork bottleneck
(~496 PQ inputs per block verify in 2.2–10.9 s on one core in JS).

## What the CLI does

```sh
# master seed -> SLH-DSA key -> output program -> OP_RETURN attestation, self-describing
node tools/attest.mjs --seed=<hex, >=32 bytes> --index=5 --set=SHAKE-128s \
                      --msg=<hex sighash> --out=vectors/att.json

# a verifier takes the parameter set from inside the commitment; nothing is passed by hand
node tools/attest.mjs --verify --commit=vectors/att.json --msg=<same sighash>      # true
node tools/attest.mjs --verify --commit=vectors/att.json --msg=<different sighash> # false

# audit a real wallet: bitcoin-cli listunspent > utxos.json
node tools/attest.mjs --audit=fixtures/listunspent.json --spends=fixtures/reuse.json
```

The audit sorts outputs by **risk class**, not by value, because the class decides the treatment:
`revealed` (public key already on chain — Shor, withdraw now), `hash160` (160-bit hash vs Grover ≈
80-bit — consolidate and fix address hygiene), `short` (only a commitment is on chain — you are racing
the block), `burned` (unassigned witness version — a validator accepts the output but anyone can spend
it). The checked-in fixtures produce 5 outputs worth 5.00100000 BTC in exactly that order, even
though the largest single amount sits in a different class.

## Limits, stated plainly

- **Not constant time.** No claim is made about timing or cache side channels. Do not use this where an
  adversary can measure your process. It is also unaudited.
- **Not a custody path.** PQ outputs use witness version 2, which consensus accepts today but treats as
  anyone-can-spend until a soft fork activates it. These addresses are commitment targets, not vaults.
- **An attestation proves one thing:** that this signature was produced over that sighash by that key.
  It proves nothing about the honesty of whoever made it.
- Only the 12 parameter sets in FIPS 205, because only those have official vectors. No exotic tuning.
- No consensus code, no `ScriptPubKeyMan`, no PSBT fields — those are changes to Bitcoin Core, not to
  this repository.

## Layout

```
src/pq/      params.mjs (FIPS 205 Table 2 + derived sizes)
             hash.mjs   (SHAKE/SHA2/HMAC/MGF1 + pre-hash OIDs)
             slhdsa.mjs (WOTS+, XMSS, hypertree, FORS, both hash instantiations, both interfaces)
src/wallet/  keys.mjs (SK.seed/SK.prf/PK.seed from a master seed)
             bech32.mjs (BIP-173/350, witness programs 2..40)
             output.mjs (output program, set_id, OP_RETURN framing, witness v2)
             exposure.mjs (risk classification from scriptPubKey + audit)
tools/attest.mjs   three modes: build / verify / audit
test/              kat.mjs, wallet.mjs, exposure.mjs, bench.mjs, extract.mjs, run-all.sh, all-sets.sh
docs/              the full analysis, with file:line references into Bitcoin Core master
```

## License

MIT — see [LICENSE](LICENSE).
