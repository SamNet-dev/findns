#!/usr/bin/env bash
# Builds every file of a release into dist/.
# Usage: ci/build.sh v1.2.3
set -euo pipefail
cd "$(dirname "$0")/.."
version=${1:?usage: ci/build.sh VERSION}
export CGO_ENABLED=0

rm -rf dist
mkdir dist
tmp=$(mktemp -d)
trap 'chmod -R u+w "$tmp"; rm -rf "$tmp"' EXIT

# dnstt-client: the upstream source plus the -mtu flag, which findns uses for
# --query-size. Go checks the download against its public checksum database.
dnstt=www.bamsoftware.com/git/dnstt.git@v1.20260501.0
src=$(cd "$tmp" && go mod download -json "$dnstt" | sed -n 's/^\t"Dir": "\(.*\)",$/\1/p')
cp -r "$src" "$tmp/dnstt"
chmod -R u+w "$tmp/dnstt"
patch -d "$tmp/dnstt" -p1 < ci/dnstt-mtu.patch
# Upstream pins old libraries with known vulnerabilities. These files come from
# "go get -u ./dnstt-client && go mod tidy".
cp ci/dnstt-go.mod "$tmp/dnstt/go.mod"
cp ci/dnstt-go.sum "$tmp/dnstt/go.sum"

# build GOOS GOARCH FINDNS_FILE DNSTT_FILE
build() {
  echo "building for $1 $2"
  GOOS=$1 GOARCH=$2 GOARM=7 go build -trimpath -ldflags "-s -w -X main.version=$version" -o "dist/$3" ./cmd
  (cd "$tmp/dnstt" && GOOS=$1 GOARCH=$2 GOARM=7 go build -mod=readonly -trimpath -ldflags "-s -w" -o "$OLDPWD/dist/$4" ./dnstt-client)
}
build linux amd64 findns-linux-amd64 dnstt-client-linux
build linux arm64 findns-linux-arm64 dnstt-client-linux-arm64
build linux arm findns-linux-armv7 dnstt-client-linux-armv7
build darwin amd64 findns-darwin-amd64 dnstt-client-darwin-amd64
build darwin arm64 findns-darwin-arm64 dnstt-client-darwin-arm64
build windows amd64 findns-windows-amd64.exe dnstt-client.exe

# slipstream-client: the last upstream release. The project is archived. Its
# release page has the builds for the other systems.
url=https://github.com/Mygod/slipstream-rust/releases/download/v0.1.1/slipstream-linux-x86_64.tar.gz
curl -fsSL --retry 3 -o "$tmp/slipstream.tar.gz" "$url"
echo "5572d407d685a4a87e4de5a7121566d48ac719068e50ad69705793dc6d9ff682  $tmp/slipstream.tar.gz" | sha256sum -c -
mkdir "$tmp/slipstream"
tar -xzf "$tmp/slipstream.tar.gz" -C "$tmp/slipstream"
install -m 755 "$(find "$tmp/slipstream" -type f -name slipstream-client)" dist/slipstream-client-linux-amd64

cd dist
sha256sum -- * > SHA256SUMS
ls -l
