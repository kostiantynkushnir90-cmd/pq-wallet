#!/bin/sh
# All local verification in one command. Exits non-zero if anything fails.
set -e
cd "$(dirname "$0")/.."
echo "== ACVP (FIPS 205) =="
node test/kat.mjs                       # keyGen + sigVer на SHAKE-128s
node test/kat.mjs --suite=siggen        # sign — байт-в-байт з NIST, на найшвидшому наборі
echo "== wallet layer =="
node test/wallet.mjs
echo "== exposure audit =="
node test/exposure.mjs
echo
echo "sigGen по всім 12 наборах: sh test/all-sets.sh  (повільно, пише у vectors/siggen-*.log)"
