#!/usr/bin/env bash
# fetch-freebsd.sh PATH SHA256 OUT
# Downloads a file of an old FreeBSD release from the project's archive. It
# must have the checksum it had when these checks were first run. The archive
# can be out of reach for days, and no mirror has it, so the same file of the
# current release then stands in for one of 14.1, with the project's own
# checksum of it.
set -euo pipefail
path=$1 want=$2 out=$3
get() { curl -sSfL --connect-timeout 20 --speed-limit 50000 --speed-time 60 \
  --retry 3 --retry-all-errors "$@"; }

if get -o "$out" "https://archive.freebsd.org/old-releases/$path"; then
  echo "$want  $out" | sha256sum -c -
  exit
fi
now=14.5 path=${path//14.1/14.5}
if [[ $path != *$now* ]]; then
  echo "::error::The FreeBSD archive cannot be reached. Nothing else has $path."
  exit 1
fi
echo "::warning::The FreeBSD archive cannot be reached. This is FreeBSD $now."
base=https://download.freebsd.org/releases/${path%/*}
sums=CHECKSUM.SHA256
[[ $path != *ISO-IMAGES* ]] || sums+=-FreeBSD-$now-RELEASE-amd64
want=$(get "$base/$sums" | awk -v f="(${path##*/})" '$2 == f {print $4}')
[ -n "$want" ] || { echo "::error::No checksum for $path."; exit 1; }
get -o "$out" "https://download.freebsd.org/releases/$path"
echo "$want  $out" | sha256sum -c -
