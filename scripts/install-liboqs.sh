#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Build and install the liboqs C library that liboqs-python loads, at a pinned commit.
#
# Without it, importing oqs clones and builds liboqs by itself, from the network, at
# import time. seal refuses to let that happen (see seal.signers.slh_dsa): run this
# script once per machine instead. CI runs it too, and caches the result.
#
# Usage: scripts/install-liboqs.sh   (installs into $OQS_INSTALL_PATH, default ~/_oqs)
set -euo pipefail

# Bump all three together, with the liboqs-python version in pyproject.toml.
LIBOQS_VERSION="0.17.0"
LIBOQS_COMMIT="53cad902c0e2b9104de2497c0cf2c86d1f6a2b83"
CMAKE_VERSION="4.1.2"

# Only the signature seal uses: a much shorter build, and less code loaded.
ALGORITHMS="SIG_slh_dsa_pure_sha2_128s"

prefix="${OQS_INSTALL_PATH:-$HOME/_oqs}"
stamp="$prefix/.seal-liboqs-$LIBOQS_COMMIT"
if [ -f "$stamp" ]; then
    echo "liboqs $LIBOQS_VERSION is already installed in $prefix"
    exit 0
fi

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

git clone --quiet --depth 1 --branch "$LIBOQS_VERSION" \
    https://github.com/open-quantum-safe/liboqs "$work/src"
actual="$(git -C "$work/src" rev-parse HEAD)"
if [ "$actual" != "$LIBOQS_COMMIT" ]; then
    # A tag can be moved: the commit is what was reviewed.
    echo "liboqs tag $LIBOQS_VERSION is now $actual, expected $LIBOQS_COMMIT" >&2
    exit 1
fi

cmake=(uvx --from "cmake==$CMAKE_VERSION" cmake)
"${cmake[@]}" -S "$work/src" -B "$work/build" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$prefix" \
    -DBUILD_SHARED_LIBS=ON \
    -DOQS_BUILD_ONLY_LIB=ON \
    -DOQS_USE_OPENSSL=OFF \
    -DOQS_MINIMAL_BUILD="$ALGORITHMS"
"${cmake[@]}" --build "$work/build" --parallel "$(nproc)"
"${cmake[@]}" --install "$work/build"
touch "$stamp"
echo "liboqs $LIBOQS_VERSION installed in $prefix"
