#!/bin/bash
# Names and packs one build for the build workflow.
#
#    test/ci-package.sh --name                           prints the build name
#    test/ci-package.sh <platform> <cpuminer binary>     writes dist/<archive>
#
# The version is the one in configure.ac, <cpuminer-opt version>-rin.<n>.
#
# For a pushed tag the build name is the tag. The tag must be v<version> or
# v<version>-rc<number> and its commit must be on master; anything else is
# an error. Every other build is named v<version>-dev.<short commit>.
#
# The archive is refused if the binary needs shared libraries that a plain
# system does not have.
set -euo pipefail
SRC=$(cd "$(dirname "$0")/.." && pwd)

build_name() {
   local version tag commit pattern
   version=$(sed -n 's/^AC_INIT(\[[^]]*\], *\[\([^]]*\)\]).*/\1/p' "$SRC/configure.ac")
   [ -n "$version" ] || { echo "no version found in configure.ac" >&2; exit 1; }
   case "${GITHUB_REF:-}" in
      refs/tags/*)
         tag=${GITHUB_REF#refs/tags/}
         pattern=$(echo "v$version" | sed 's/\./\\./g')
         if ! echo "$tag" | grep -Eqx "$pattern(-rc[0-9]+)?"; then
            echo "tag $tag does not match the version in configure.ac, $version" >&2
            exit 1
         fi
         git -C "$SRC" fetch -q origin master
         if ! git -C "$SRC" merge-base --is-ancestor "$GITHUB_SHA" FETCH_HEAD; then
            echo "the commit of tag $tag is not on master" >&2
            exit 1
         fi
         echo "$tag"
         ;;
      *)
         commit=${GITHUB_SHA:-$(git -C "$SRC" rev-parse HEAD)}
         echo "v$version-dev.$(echo "$commit" | cut -c1-7)"
         ;;
   esac
}

if [ "$1" = "--name" ]; then
   build_name
   exit 0
fi

platform=$1
binary=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
# The workflow passes the name: the MSYS2 shell on Windows has no git.
name=cpuminer-opt-rin-${BUILD_NAME:-$(build_name)}-$platform

case $platform in
   linux-*)
      extra=$(ldd "$binary" | grep -Ev 'linux-vdso|ld-linux|lib(c|m|dl|rt|pthread)\.so' || true)
      ;;
   windows-*)
      extra=$(ldd "$binary" | grep -Ei '/(ucrt64|mingw64|usr)/' || true)
      ;;
   *)
      extra=
      ;;
esac
if [ -n "$extra" ]; then
   echo "the binary needs shared libraries that were meant to be linked statically:" >&2
   echo "$extra" >&2
   exit 1
fi

rm -rf "$SRC/dist"
mkdir -p "$SRC/dist/$name"
cp "$binary" "$SRC/dist/$name/"
cp "$SRC/README.md" "$SRC/RELEASE_NOTES" "$SRC/COPYING" "$SRC/LICENSE" "$SRC/dist/$name/"

cd "$SRC/dist"
case $platform in
   windows-*) zip -q -r "$name.zip" "$name" ;;
   *)         tar -czf "$name.tar.gz" "$name" ;;
esac
rm -rf "$name"
ls -l
