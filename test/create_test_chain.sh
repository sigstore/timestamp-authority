#!/bin/sh

# Copyright 2026 The Sigstore Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Creates a signing key (key.pem) and its certificate chain (ts_chain.pem) in the
# given folder, for running timestamp-server locally. Don't use them in production.

set -eu

out=$1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
umask 077

openssl ecparam -name secp384r1 -genkey -noout -out "$tmp/root.key"
openssl req -new -key "$tmp/root.key" -subj "/O=local/CN=Test TSA Root" -out "$tmp/root.csr"
cat > "$tmp/root.ext" <<EOF
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF
openssl x509 -req -in "$tmp/root.csr" -signkey "$tmp/root.key" -sha256 -days 365 \
    -extfile "$tmp/root.ext" -out "$tmp/root.pem"

openssl ecparam -name secp384r1 -genkey -noout -out "$tmp/key.pem"
openssl req -new -key "$tmp/key.pem" -subj "/O=local/CN=Test TSA" -out "$tmp/leaf.csr"
cat > "$tmp/leaf.ext" <<EOF
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
openssl x509 -req -in "$tmp/leaf.csr" -CA "$tmp/root.pem" -CAkey "$tmp/root.key" -set_serial 1 \
    -sha256 -days 365 -extfile "$tmp/leaf.ext" -out "$tmp/leaf.pem"

mkdir -p "$out"
cat "$tmp/leaf.pem" "$tmp/root.pem" > "$out/ts_chain.pem"
cp "$tmp/key.pem" "$out/key.pem"
