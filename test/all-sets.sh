#!/bin/sh
for s in SHAKE-128s SHAKE-128f SHAKE-192s SHAKE-192f SHAKE-256s SHAKE-256f SHA2-128s SHA2-128f SHA2-192s SHA2-192f SHA2-256s SHA2-256f; do
  out="vectors/siggen-$(echo "$s" | tr 'A-Z-' 'a-z_').log"
  node test/kat.mjs --set="$s" --suite=siggen > "$out" 2>&1
  printf "%-12s rc=%s %s\n" "$s" "$?" "$(grep -E '^PASS' "$out")"
done
