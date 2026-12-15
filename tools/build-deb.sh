#!/bin/sh
# Native build for Kali Rolling amd64
set -eu
umask 022
cd "$(dirname "$0")/../src-tauri"
test "$(dpkg --print-architecture)" = amd64 || { echo 'Requires amd64' >&2; exit 1; }
version=$(python3 -c 'import json; print(json.load(open("tauri.conf.json"))["version"])')
export CARGO_TARGET_DIR="$PWD/target"
cargo build --locked --release --features tauri/custom-protocol --bin cvedeck
bin=target/release/cvedeck
file "$bin" | grep -q 'ELF 64-bit.*x86-64'
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
install -Dm755 "$bin" "$stage/usr/bin/cvedeck"
install -Dm644 ../LICENSE "$stage/usr/share/doc/cvedeck/copyright"
install -Dm644 icons/128x128.png "$stage/usr/share/icons/hicolor/128x128/apps/cvedeck.png"
mkdir -p "$stage/DEBIAN" "$stage/usr/share/applications" ../dist
cat > "$stage/usr/share/applications/cvedeck.desktop" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=CVEDeck
Comment=Browse public vulnerability records
Comment[ja]=公開された脆弱性情報を閲覧します
Exec=cvedeck
Icon=cvedeck
Terminal=false
Categories=Education;
DESKTOP
cat > "$stage/DEBIAN/control" <<CONTROL
Package: cvedeck
Version: $version-1+ja1
Architecture: amd64
Section: education
Priority: optional
Maintainer: sayorin99 <sayorin99@users.noreply.github.com>
Homepage: https://github.com/sayorin99/cvedeck
Depends: libc6 (>= 2.41), libgcc-s1, libgtk-3-0t64, libwebkit2gtk-4.1-0, libjavascriptcoregtk-4.1-0, libsoup-3.0-0, libglib2.0-0t64, libgdk-pixbuf-2.0-0, libcairo2, libdbus-1-3, ca-certificates
Recommends: fonts-noto-cjk
Description: CVEDeck desktop library with Japanese and English interfaces
CONTROL
chmod 755 "$stage"
out="../dist/cvedeck_${version}-1+ja1_amd64.deb"
dpkg-deb --root-owner-group -Zxz --build "$stage" "$out"
(cd ../dist && sha256sum "${out##*/}" > "${out##*/}.sha256")
