#!/bin/sh
# Builds the Go core (../gocore, package ajkcore) into ios/Frameworks/Ajkcore.xcframework with gomobile.
# Needs: macOS + Xcode, Go 1.22+.  Run from the ios/ folder:   sh tools/build_gocore.sh
set -e
cd "$(dirname "$0")/.."
IOS_DIR="$(pwd)"
GOCORE="$IOS_DIR/../gocore"
test -f "$GOCORE/go.mod" || { echo "gocore/ not found next to ios/"; exit 1; }
export PATH="$PATH:$(go env GOPATH)/bin"
command -v gomobile >/dev/null 2>&1 || go install golang.org/x/mobile/cmd/gomobile@latest
command -v gobind   >/dev/null 2>&1 || go install golang.org/x/mobile/cmd/gobind@latest
gomobile init
cd "$GOCORE"
go mod tidy                                 # go.sum for golang.org/x/crypto
go get golang.org/x/mobile/bind@latest      # gomobile bind needs it in the module graph (after tidy, which would drop it)
rm -rf "$IOS_DIR/Frameworks/Ajkcore.xcframework"
mkdir -p "$IOS_DIR/Frameworks"
# -target=ios = iPhone (arm64) + simulator. iOS 13 is the oldest system the app supports.
gomobile bind -target=ios -iosversion=13.0 -trimpath -ldflags="-s -w" \
  -o "$IOS_DIR/Frameworks/Ajkcore.xcframework" .
echo "Built $IOS_DIR/Frameworks/Ajkcore.xcframework"
