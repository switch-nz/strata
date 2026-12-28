#!/bin/sh
# Builds Eric Zimmerman's command-line tools, each from a pinned commit of its
# public repository (MIT licensed), for the artefact cross-check
# (tests/crosscheck_ez.py). Needs git and the .NET 10 SDK; the tools then run
# on Linux, macOS or Windows under `dotnet`.
#
#   sh tests/eztools_build.sh [DIR]     DIR defaults to $STRATA_EZTOOLS, else
#                                       crosscheck-cache/eztools
#
# A tool already built from its pinned commit is left alone. To move to a
# newer release, change its commit here, rerun the cross-check, and explain
# any new difference in tests/crosscheck_artefacts_baseline.json.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-${STRATA_EZTOOLS:-$HERE/../crosscheck-cache/eztools}}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
SRC=$OUT/src
mkdir -p "$SRC"

# tool  repository  commit  project (relative to the repository)
while read -r tool repo commit project; do
  [ -n "$tool" ] || continue
  stamp="$OUT/$tool/.commit"
  if [ -f "$OUT/$tool/$tool.dll" ] && [ "$(cat "$stamp" 2>/dev/null)" = "$commit" ]; then
    echo "$tool: already built from $commit"
    continue
  fi
  dir="$SRC/$repo"
  if [ ! -d "$dir/.git" ]; then
    git init -q "$dir"
    git -C "$dir" remote add origin "https://github.com/EricZimmerman/$repo.git"
  fi
  git -C "$dir" fetch -q --depth 1 origin "$commit"
  git -C "$dir" checkout -q --force FETCH_HEAD
  echo "$tool: building $repo at $commit"
  rm -rf "${OUT:?}/$tool"
  dotnet publish "$dir/$project" -f net10.0 -c Release -o "$OUT/$tool" \
    -p:PublishSingleFile=false -p:SelfContained=false --nologo -v quiet
  echo "$commit" > "$stamp"
done <<'EOF'
PECmd                PECmd                c80db559ce3af28a481b8e2160d776edd621b941 PECmd/PECmd.csproj
LECmd                LECmd                379f3dc2997c47c62e0454987c3d9cb158aa7686 LECmd/LECmd.csproj
JLECmd               JLECmd               6e0c84a74ee04d84a3cfa3f08355744e91d8949c JLECmd/JLECmd.csproj
EvtxECmd             evtx                 d1364c1e59cc124d24643106cae7615476946372 EvtxECmd/EvtxECmd.csproj
RBCmd                RBCmd                404cd319d7d8760c5601be6873551b2aa4bbd6ad RBCmd/RBCmd.csproj
AppCompatCacheParser AppCompatCacheParser 71f5b15ea90ef396f61410894b0cc2a7cfaf6508 AppCompatCacheParser/AppCompatCacheParser.csproj
AmcacheParser        AmcacheParser        3906001e500c80f7b33e2592d0054746dd34f4c1 AmcacheParser/AmcacheParser.csproj
MFTECmd              MFTECmd              b6b90ae1c613ac71842549d44fd09c678bad48f5 MFTECmd/MFTECmd.csproj
RECmd                RECmd                f44327c464c6e07bd40e345243197d3d1dbae782 RECmd/RECmd.csproj
EOF

# The plugins of RECmd that tests/crosscheck_activity.py needs.
commit=76393bbefee571b2368f0a96f3134d9aebfca240
plugins="KnownNetworks RecentDocs RunMRU SAM TaskCache TimeZoneInformation
  TypedURLs Uninstall USBSTOR UserAssist MountedDevices Bam"
stamp="$OUT/RECmd/Plugins/.commit"
if [ "$(cat "$stamp" 2>/dev/null)" != "$commit $plugins" ]; then
  dir="$SRC/RegistryPlugins"
  if [ ! -d "$dir/.git" ]; then
    git init -q "$dir"
    git -C "$dir" remote add origin https://github.com/EricZimmerman/RegistryPlugins.git
  fi
  git -C "$dir" fetch -q --depth 1 origin "$commit"
  git -C "$dir" checkout -q --force FETCH_HEAD
  mkdir -p "$OUT/RECmd/Plugins"
  for plugin in $plugins; do
    project=RegistryPlugin.$plugin
    [ -d "$dir/$project" ] || project=RegistryExplorer.$plugin
    echo "RECmd plugin $plugin: building at $commit"
    dotnet build "$dir/$project" -c Release -o "$SRC/plugins/$plugin" \
      --nologo -v quiet
    cp "$SRC/plugins/$plugin"/Registry*."$plugin"*.dll "$OUT/RECmd/Plugins/"
  done
  echo "$commit $plugins" > "$stamp"
fi
