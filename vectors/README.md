# Test vectors

This directory holds three different kinds of file. Only the small ones are committed.

## Committed

| file | what it is |
|---|---|
| `kat-keygen-<set>.json` | ACVP keyGen vectors, all 12 parameter sets (~55 KB total) |
| `kat-sigver-shake128s.json` | ACVP sigVer vectors for SLH-DSA-SHAKE-128s, including negative tests |
| `kat-siggen-shake128s.json` | ACVP sigGen vectors for SLH-DSA-SHAKE-128s, 52 tests |
| `bench.out` | keygen/sign/verify timings and hash-call counts for all 12 sets, idle CPU |
| `all-sets-12x52.summary` | sigGen result line per parameter set, with exit codes |
| `siggen-<set>.log` | full stdout of the sigGen run that produced each line above |

So `node test/kat.mjs` (keyGen + sigVer for SHAKE-128s), `node test/kat.mjs --suite=keygen --set=<any
of the 12>` and `node test/kat.mjs --suite=siggen` all work on a fresh clone with nothing to download.

## Not committed

`SLH-DSA-{keyGen,sigGen,sigVer}-{prompt,expectedResults}.json` are the upstream ACVP dumps
(67 MB, one file is 31 MB), `FIPS-205.pdf` / `FIPS-205.txt` are the standard itself, and the
remaining `kat-sig*-*-*.json` slices are derived from the dumps. They are excluded by `.gitignore`:
bulk third-party data and a large PDF do not belong in a code repository, and the slices are
byte-reproducible from the dumps.

## Regenerating the slices

Put the upstream dumps in this directory under these exact names, then run the extractor:

```
SLH-DSA-keyGen-prompt.json      SLH-DSA-keyGen-expectedResults.json
SLH-DSA-sigVer-prompt.json      SLH-DSA-sigVer-expectedResults.json
SLH-DSA-sigGen-prompt.json      SLH-DSA-sigGen-expectedResults.json
```

```sh
node test/extract.mjs --set=SHAKE-128s   # one set
node test/extract.mjs --all              # all 12
```

The extractor pairs prompt and expected-result groups by `tgId`, because only the prompt carries the
`parameterSet`. It writes `kat-<suite>-<set>.json` with the set names lower-cased and de-dashed,
which is the naming `test/kat.mjs` expects.

These vectors are the official NIST ACVP vectors for FIPS 205 (`revision: FIPS205`), obtained from
NIST's ACVP test-vector distribution. Check NIST's current terms before redistributing them yourself.
