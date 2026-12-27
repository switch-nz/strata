#!/usr/bin/env bash
# fetch-freebsd.sh PATH SHA256 OUT
# Downloads a file of an old FreeBSD release. The project's archive can be out
# of reach for hours, so its mirrors are asked too. Whoever answers, the file
# must have the checksum of the one the archive gave.
set -euo pipefail
path=$1 want=$2 out=$3
for base in \
    https://archive.freebsd.org/old-releases \
    http://ftp-archive.freebsd.org/pub/FreeBSD-Archive/old-releases \
    https://download.freebsd.org/releases \
    https://ftp.riken.jp/FreeBSD/releases \
    https://ftp.halifax.rwth-aachen.de/pub/FreeBSD/releases \
    https://ftp.u-strasbg.fr/FreeBSD/releases \
    https://ftp.lv.freebsd.org/mirrors/ftp.freebsd.org/releases \
    https://ftp.nl.freebsd.org/FreeBSD/releases; do
  echo "Asking $base"
  if curl -sSfL --connect-timeout 20 --speed-limit 50000 --speed-time 60 \
      --retry 2 -o "$out" "$base/$path"; then
    if echo "$want  $out" | sha256sum -c -; then
      exit 0
    fi
  fi
done
echo "::error::No source has $path."
exit 1
