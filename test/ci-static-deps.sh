#!/bin/bash
# Prepares the libraries the release builds link statically.
#
#    test/ci-static-deps.sh <prefix>
#
# Builds a small static libcurl (HTTP and HTTPS only, which is all the miner
# uses) into <prefix>. On Linux it uses OpenSSL and the static OpenSSL, zlib,
# jansson and gmp libraries of the system are copied to <prefix>/lib, so that
# the linker finds only static libraries there. On Windows (MSYS2) libcurl
# uses the TLS code of Windows itself and the miner is linked with -static.
#
# The miner is then configured with
#
#    --with-curl=<prefix>
#    CPPFLAGS="$(<prefix>/bin/curl-config --cflags)"
#    LIBCURL="$(<prefix>/bin/curl-config --static-libs)"
set -euo pipefail

CURL_VERSION=8.24.0
CURL_SHA256=fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174

PREFIX=$1
CC=${CC:-gcc}
JOBS=${JOBS:-$(nproc)}
mkdir -p "$PREFIX/lib"
PREFIX=$(cd "$PREFIX" && pwd)

case "$("$CC" -dumpmachine)" in
   *mingw*)
      tls="--with-schannel"
      ;;
   *)
      tls="--with-openssl --without-ca-bundle --without-ca-path --with-ca-fallback"
      for lib in libssl.a libcrypto.a libz.a libjansson.a libgmp.a; do
         file=$("$CC" -print-file-name=$lib)
         [ -f "$file" ] || { echo "static library $lib not found" >&2; exit 1; }
         cp "$file" "$PREFIX/lib/"
      done
      ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 3 -o "$work/curl.tar.xz" \
   "https://github.com/curl/curl/releases/download/curl-${CURL_VERSION//./_}/curl-$CURL_VERSION.tar.xz"
echo "$CURL_SHA256  $work/curl.tar.xz" | sha256sum -c -
tar -C "$work" -xf "$work/curl.tar.xz"

cd "$work/curl-$CURL_VERSION"
# shellcheck disable=SC2086
./configure CC="$CC" --prefix="$PREFIX" --disable-shared --enable-static \
   $tls --with-zlib \
   --disable-ftp --disable-file --disable-ldap --disable-ldaps --disable-rtsp \
   --disable-dict --disable-telnet --disable-tftp --disable-pop3 \
   --disable-imap --disable-smb --disable-smtp --disable-gopher \
   --disable-mqtt --disable-ipfs --disable-websockets \
   --disable-manual --disable-docs --disable-alt-svc --disable-hsts \
   --disable-ntlm \
   --without-libpsl --without-libidn2 --without-nghttp2 --without-nghttp3 \
   --without-ngtcp2 --without-brotli --without-zstd --without-libssh2 \
   --without-librtmp --without-libgsasl > "$work/configure.log" \
   || { tail -40 "$work/configure.log"; exit 1; }
grep -E '^ +(SSL|Protocols|Features):' "$work/configure.log" || true
make -j "$JOBS" > "$work/make.log" 2>&1 || { tail -40 "$work/make.log"; exit 1; }
make install > /dev/null

echo "static libraries in $PREFIX/lib:"
ls "$PREFIX/lib"/*.a
echo "curl-config --static-libs: $("$PREFIX/bin/curl-config" --static-libs)"
