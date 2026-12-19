#!/bin/sh
# Builds hev-socks5-tunnel (heiher, MIT: C + lwIP) into ios/Frameworks/HevSocks5Tunnel.xcframework for the PacketTunnel
# extension: iPhone arm64 (iOS 13+) and the simulator. Same recipe as hev's build-apple.sh. Run from ios/.
set -e
cd "$(dirname "$0")/.."
IOS_DIR="$(pwd)"
OUT="$IOS_DIR/Frameworks/HevSocks5Tunnel.xcframework"
SRC="${TMPDIR:-$IOS_DIR}/hev-socks5-tunnel-src"
rm -rf "$SRC"
git clone --depth 1 --branch "${HEV_REF:-main}" --recurse-submodules --shallow-submodules \
  https://github.com/heiher/hev-socks5-tunnel.git "$SRC"
cd "$SRC"
W="$SRC/apple_out"
rm -rf "$W"; mkdir -p "$W"
build() {   # sdk arch
  echo "== hev for $1 $2"
  make PP="xcrun --sdk $1 --toolchain $1 clang" CC="xcrun --sdk $1 --toolchain $1 clang" \
       CFLAGS="-arch $2 -m$1-version-min=13.0" LFLAGS="-arch $2 -m$1-version-min=13.0" static
  mkdir -p "$W/$1-$2"
  libtool -static -o "$W/$1-$2/libhev-socks5-tunnel.a" bin/libhev-socks5-tunnel.a \
    third-part/lwip/bin/liblwip.a third-part/yaml/bin/libyaml.a third-part/hev-task-system/bin/libhev-task-system.a
  make clean >/dev/null
}
build iphoneos arm64
build iphonesimulator arm64
build iphonesimulator x86_64
mkdir -p "$W/sim"
lipo -create "$W/iphonesimulator-arm64/libhev-socks5-tunnel.a" "$W/iphonesimulator-x86_64/libhev-socks5-tunnel.a" \
  -output "$W/sim/libhev-socks5-tunnel.a"
mkdir -p "$W/include/HevSocks5Tunnel"
cp src/hev-main.h module.modulemap "$W/include/HevSocks5Tunnel/"
rm -rf "$OUT"; mkdir -p "$IOS_DIR/Frameworks"
xcodebuild -create-xcframework \
  -library "$W/iphoneos-arm64/libhev-socks5-tunnel.a" -headers "$W/include" \
  -library "$W/sim/libhev-socks5-tunnel.a" -headers "$W/include" \
  -output "$OUT"
echo "Built $OUT"
