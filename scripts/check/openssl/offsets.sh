#!/bin/bash

#
# Licensed to the Apache Software Foundation (ASF) under one or more
# contributor license agreements.  See the NOTICE file distributed with
# this work for additional information regarding copyright ownership.
# The ASF licenses this file to You under the Apache License, Version 2.0
# (the "License"); you may not use this file except in compliance with
# the License.  You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

# Measures, from the sources of OpenSSL releases, the offsets the eBPF programs read in the OpenSSL objects
# (openSSLLayouts in pkg/tools/ssl/openssl.go): the BIOs and the role in the SSL (in the SSL_CONNECTION it starts
# since 3.2), the fd in the BIO, and since 3.2 the type of the SSL, which tells a TLS connection from a QUIC object.
# Nothing is built or run but the generated headers: the offsets are read from the assembly clang emits, so another
# architecture is measured from its libc headers alone.
#
# usage: offsets.sh <version>...            e.g. offsets.sh 3.5.10 4.1.1
# env:   ARCH=x86_64|aarch64 (default: the host), SYSROOT=<libc headers of ARCH> (default /usr/<ARCH>-linux-gnu when
#        ARCH is not the host, from libc6-dev-arm64-cross on Debian/Ubuntu), WORKDIR=<dir> (default a temporary one,
#        removed at the end), CONFIGURE_OPTIONS=<options of Configure> (default none: the default build; e.g.
#        no-deprecated for a build without the deprecated APIs)
# needs: curl, sha256sum, tar, git (a release without a tarball, such as the withdrawn 3.0.6), perl, make, clang
#
# prints the fields of OpenSSLSymbolAddresses:
#   <version> BIOReadOffset=<n> BIOWriteOffset=<n> CheckSSLType=<0|1> FDOffset=<n> RoleOffset=<n> SSLTypeOffset=<n>

set -e -o pipefail

[ $# -gt 0 ] || { echo "usage: $0 <version>..." >&2; exit 1; }

ARCH=${ARCH:-$(uname -m)}
case "$ARCH" in
  x86_64|amd64) ARCH=x86_64; CONFIGURE_TARGET=linux-x86_64 ;;
  aarch64|arm64) ARCH=aarch64; CONFIGURE_TARGET=linux-aarch64 ;;
  *) echo "unsupported ARCH: $ARCH" >&2; exit 1 ;;
esac
if [ "$ARCH" != "$(uname -m)" ]; then
  SYSROOT=${SYSROOT:-/usr/$ARCH-linux-gnu}
fi
SYSTEM_INCLUDES=()
if [ -n "$SYSROOT" ]; then
  [ -d "$SYSROOT/include" ] || { echo "no libc headers of $ARCH in $SYSROOT/include" >&2; exit 1; }
  SYSTEM_INCLUDES=(-nostdinc -isystem "$(clang -print-resource-dir)/include" -isystem "$SYSROOT/include")
fi

if [ -z "$WORKDIR" ]; then
  WORKDIR=$(mktemp -d)
  trap 'rm -rf "$WORKDIR"' EXIT
fi
mkdir -p "$WORKDIR/src"

cat > "$WORKDIR/offsets_ssl.c" <<'EOF'
#include <stddef.h>
#include "ssl/ssl_local.h"
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
/* the SSL of SSL_read and SSL_write is the head of the SSL_CONNECTION: the offsets count from it */
_Static_assert(offsetof(SSL_CONNECTION, ssl) == 0, "the SSL is not the head of the SSL_CONNECTION");
/* the BPF programs skip an SSL whose type is that of another object, from 1 to OPENSSL_SSL_TYPE_MAX
   (bpf/include/symbol_offsets.h): the script checks the types of every object the release defines */
_Static_assert(SSL_TYPE_SSL_CONNECTION == 0, "SSL_TYPE_SSL_CONNECTION is not 0");
_Static_assert(sizeof(((SSL *)0)->type) == 4, "the type of the SSL is not an int");
# define CONNECTION SSL_CONNECTION
const unsigned long rover_CheckSSLType = 1;
const unsigned long rover_SSLTypeOffset = offsetof(SSL, type);
#else
# define CONNECTION SSL
const unsigned long rover_CheckSSLType = 0;
const unsigned long rover_SSLTypeOffset = 0;
#endif
const unsigned long rover_BIOReadOffset = offsetof(CONNECTION, rbio);
const unsigned long rover_BIOWriteOffset = offsetof(CONNECTION, wbio);
const unsigned long rover_RoleOffset = offsetof(CONNECTION, server);
EOF
cat > "$WORKDIR/offsets_bio.c" <<'EOF'
/* bio_local.h must come first */
#include "crypto/bio/bio_local.h"
#include <stddef.h>
const unsigned long rover_FDOffset = offsetof(BIO, num);
EOF

for v in "$@"; do
  name=openssl-$v
  src=$WORKDIR/src/$name
  if [ ! -d "$src" ]; then
    url=https://github.com/openssl/openssl/releases/download/$name/$name.tar.gz
    status=$(curl -sSL -o "$WORKDIR/$name.tar.gz" -w '%{http_code}' "$url") || status=failed
    if [ "$status" = 200 ]; then
      curl -fsSL -o "$WORKDIR/$name.tar.gz.sha256" "$url.sha256"
      want=$(grep -oE '[0-9a-f]{64}' "$WORKDIR/$name.tar.gz.sha256" | head -1)
      got=$(sha256sum "$WORKDIR/$name.tar.gz" | cut -d' ' -f1)
      [ -n "$want" ] && [ "$want" = "$got" ] || { echo "$name: the SHA-256 does not match" >&2; exit 1; }
      tar xzf "$WORKDIR/$name.tar.gz" -C "$WORKDIR/src"
    elif [ "$status" = 404 ]; then
      # a release with no tarball (3.0.6 was withdrawn): its tag
      echo "$name: no release tarball, cloning its tag" >&2
      git clone -q -c advice.detachedHead=false --depth 1 --branch "$name" https://github.com/openssl/openssl.git "$src"
    else
      echo "$name: could not download the release tarball ($status)" >&2
      exit 1
    fi
  fi
  # the generated headers (configuration.h, ...), with the default options of a distribution build unless others given
  marker=.rover-$(echo "$CONFIGURE_TARGET $CONFIGURE_OPTIONS" | tr -c 'A-Za-z0-9_\n-' '_')
  if [ ! -f "$src/$marker" ]; then
    # shellcheck disable=SC2086 # the options are words
    (cd "$src" && ./Configure "$CONFIGURE_TARGET" $CONFIGURE_OPTIONS && make -s build_generated) \
      >"$WORKDIR/$name.configure.log" 2>&1 || { cat "$WORKDIR/$name.configure.log" >&2; exit 1; }
    rm -f "$src"/.rover-*
    touch "$src/$marker"
  fi
  # the types of the other objects (QUIC ones) the BPF programs skip: every one the release defines is a small value
  while read -r type value; do
    [ "$type" = SSL_TYPE_SSL_CONNECTION ] && continue
    if ! [[ "$value" =~ ^(0[xX][0-9a-fA-F]+|0|[1-9][0-9]*)$ ]] || (( value < 1 || value > 255 )); then
      echo "$name: $type is $value, not within the 1-255 the BPF programs skip" >&2
      exit 1
    fi
  done < <(sed -nE 's/^[[:space:]]*#[[:space:]]*define[[:space:]]+(SSL_TYPE_[A-Z0-9_]+)[[:space:]]+([^[:space:]]+).*/\1 \2/p' \
    "$src/ssl/ssl_local.h")
  offsets=$(for f in offsets_ssl offsets_bio; do
    clang --target="$ARCH-linux-gnu" "${SYSTEM_INCLUDES[@]}" -O0 -S -o - -I"$src" -I"$src/include" "$WORKDIR/$f.c" \
      | awk '/^rover_[A-Za-z]+:/ {name=substr($1, 7, length($1) - 7)}
             name && /\.(quad|xword|8byte)/ {print name"="$2; name=""}
             name && /\.zero/ {print name"=0"; name=""}'
  done | sort | tr '\n' ' ')
  [ "$(echo "$offsets" | wc -w)" -eq 6 ] || { echo "$name: could not measure the offsets: $offsets" >&2; exit 1; }
  echo "$v $offsets"
done
