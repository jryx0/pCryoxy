#!/usr/bin/env bash
set -euo pipefail
set -x
W=$(cd "$(dirname "$0")/../../.." && pwd)
test "$#" = 6
A=$(realpath "$1")
S=$(realpath "$2")
G=$(realpath "$3")
Z=$(realpath "$4")
O=$(realpath -m "$5")
M=$(realpath "$6")
X="$S/delivery-replay"
B="$S/delivery-bridge"
P="$W/tests/integration/bridge"
export HOME="$S/home" TMPDIR=/tmp GOTMPDIR=/tmp
export GOPATH="$S/gopath" GOMODCACHE="$M" GOCACHE="$S/build-cache"
export ZIG_GLOBAL_CACHE_DIR="$S/zig-global" ZIG_LOCAL_CACHE_DIR="$S/zig-local"
export GOTOOLCHAIN=local GOENV=off GOWORK=off GOPROXY=off GOSUMDB=off GOTELEMETRY=off GOFLAGS=''
export GOOS=linux GOARCH=amd64 CGO_ENABLED=1 CC="$Z cc"
export PC04_TEST_SOCKET_ROOT=/tmp
export PC04_TEST_UNAUTHORIZED_UID=65534
mkdir -p "$S/home" "$S/scratch" "$S/scratch-first" "$S/scratch-second" "$S/gopath" "$S/build-cache" "$S/zig-global" "$S/zig-local"
case "$O" in
	"$W"/*) echo "artifact output must be outside the source tree" >&2; exit 1 ;;
esac
test "$(wc -c < "$A")" = 1318088
printf '%s  %s\n' 3932cefef227439f569eb3988ca206b505467be075967a4397452a3ffe9ef033 "$A" | sha256sum -c
test "$("$G" env GOVERSION)" = go1.27.4
test "$("$Z" version)" = 0.16.0
test -d "$M"
test ! -e "$X"
test ! -e "$B"
mkdir "$X" "$B"
tar -xzf "$A" -C "$X" --strip-components=1
cd "$X"
for patch in "$W"/upstream-patches/00*.patch; do
	if [[ ${patch##*/} == 0011-* ]]; then
		git apply --unidiff-zero --check "$patch"
		git apply --unidiff-zero "$patch"
	else
		git apply --check "$patch"
		git apply "$patch"
	fi
done
for f in entry_normalization hot_config route_view lua_geo_view dns_geo_candidate dns_route_epoch; do
	dest=app/router
	if [[ $f == dns_geo_candidate ]]; then dest=app/dns; fi
	cp "$P/${f}_test.go" "$dest/pc04_${f}_test.go"
done
for race in '' -race; do
	"$G" test $race -mod=readonly -count=1 -v -run '^(TestPC04|TestRouterScriptDNSDispatcherReentry)' ./app/router ./app/dns ./app/dispatcher ./proxy/dns ./common/geodata
done
cd "$B"
cp "$W/native/xray-bridge/"*.go "$W/native/xray-bridge/"go.{mod,sum} "$P/control_ipc_test.go" .
mkdir -p "$B/abi/cmd" "$B/abi/fixture" "$B/abi/include"
cp "$W/native/xray-bridge/abi/cmd/"*.go "$B/abi/cmd/"
cp "$W/native/xray-bridge/abi/cmd/"*.c "$B/abi/cmd/"
cp "$W/native/xray-bridge/abi/fixture/"*.go "$B/abi/fixture/"
cp "$W/native/xray-bridge/abi/include/"*.h "$B/abi/include/"
"$G" mod edit "-replace=github.com/xtls/xray-core=$X"
"$G" mod graph > "$B/module-graph.txt"
for race in '' -race; do
	"$G" test $race -mod=readonly -count=1 -v ./...
done
cmp go.sum "$W/native/xray-bridge/go.sum"
"$G" build -mod=readonly -trimpath -buildvcs=false -buildmode=c-shared -o "$B/libpc04_abi.so" ./abi/cmd
"$G" run -mod=readonly ./abi/fixture "$B/fixtures"
"$Z" version
sha256sum "$B/libpc04_abi.so"
"$Z" cc --version
"$Z" cc -std=c11 -O2 -pthread -I"$B/abi/include" "$P/pc04_preflight_abi_smoke.c" \
	-L"$B" -lpc04_abi -Wl,-rpath,"$B" -o "$B/pc04_preflight_abi_smoke"
"$B/pc04_preflight_abi_smoke"
"$Z" cc -std=c11 -O2 -pthread -I"$B/abi/include" "$P/pc04_runtime_abi_smoke.c" \
	-L"$B" -lpc04_abi -Wl,-rpath,"$B" -o "$B/pc04_runtime_abi_smoke"
"$B/pc04_runtime_abi_smoke" "$B/fixtures"
test ! -e "$O"
GOCACHE="$S/build-cache-first" GOTMPDIR="$S/scratch-first" "$G" build -mod=readonly -trimpath -buildvcs=false -buildmode=archive -o "$B/first.a" .
GOCACHE="$S/build-cache-second" GOTMPDIR="$S/scratch-second" "$G" build -mod=readonly -trimpath -buildvcs=false -buildmode=archive -o "$B/second.a" .
cmp "$B/first.a" "$B/second.a"
cp "$B/first.a" "$O"
wc -c "$O"
sha256sum "$O"
file "$O"
