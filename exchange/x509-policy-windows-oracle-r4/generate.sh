#!/usr/bin/env bash
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"; C="$D/certs"; X="$D/config"
rm -rf "$C" "$X"; mkdir -p "$C" "$X"
A=1.2.3.4; B=1.2.3.5
make_key_csr(){ local n="$1" subj="$2"; openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$C/$n.key" >/dev/null 2>&1; openssl req -new -key "$C/$n.key" -subj "$subj" -out "$C/$n.csr" >/dev/null 2>&1; }
cat > "$X/root.ext" <<EOF
basicConstraints=critical,CA:TRUE,pathlen:4
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always,issuer
EOF
make_key_csr root '/CN=Missing Policy Lab Root/O=Authorized Research'
openssl x509 -req -in "$C/root.csr" -signkey "$C/root.key" -days 3 -sha256 -set_serial 1001 -extfile "$X/root.ext" -out "$C/root.pem" >/dev/null 2>&1
for branch in valid absent any wrong; do
  cat > "$X/$branch-ca1.ext" <<EOF
basicConstraints=critical,CA:TRUE,pathlen:2
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
certificatePolicies=critical,$A
EOF
  make_key_csr "$branch-ca1" "/CN=$branch Policy CA1/O=Authorized Research"
  openssl x509 -req -in "$C/$branch-ca1.csr" -CA "$C/root.pem" -CAkey "$C/root.key" -set_serial $((2000+${#branch})) -days 3 -sha256 -extfile "$X/$branch-ca1.ext" -out "$C/$branch-ca1.pem" >/dev/null 2>&1
  cat > "$X/$branch-ca2.ext" <<EOF
basicConstraints=critical,CA:TRUE,pathlen:1
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
certificatePolicies=critical,$A
EOF
  make_key_csr "$branch-ca2" "/CN=$branch Policy CA2/O=Authorized Research"
  openssl x509 -req -in "$C/$branch-ca2.csr" -CA "$C/$branch-ca1.pem" -CAkey "$C/$branch-ca1.key" -set_serial $((3000+${#branch})) -days 3 -sha256 -extfile "$X/$branch-ca2.ext" -out "$C/$branch-ca2.pem" >/dev/null 2>&1
  {
    echo 'basicConstraints=critical,CA:FALSE'
    echo 'keyUsage=critical,digitalSignature,keyEncipherment'
    echo 'extendedKeyUsage=serverAuth'
    echo 'subjectKeyIdentifier=hash'
    echo 'authorityKeyIdentifier=keyid,issuer'
    echo "subjectAltName=DNS:$branch.policy.test"
    if [[ "$branch" == valid ]]; then echo "certificatePolicies=critical,$A"; fi
    if [[ "$branch" == any ]]; then echo "certificatePolicies=critical,2.5.29.32.0"; fi
    if [[ "$branch" == wrong ]]; then echo "certificatePolicies=critical,$B"; fi
  } > "$X/$branch-leaf.ext"
  make_key_csr "$branch-leaf" "/CN=$branch.policy.test/O=Authorized Research"
  openssl x509 -req -in "$C/$branch-leaf.csr" -CA "$C/$branch-ca2.pem" -CAkey "$C/$branch-ca2.key" -set_serial $((4000+${#branch})) -days 3 -sha256 -extfile "$X/$branch-leaf.ext" -out "$C/$branch-leaf.pem" >/dev/null 2>&1
  { cat "$C/$branch-ca2.pem"; echo; cat "$C/$branch-ca1.pem"; echo; } > "$C/$branch-untrusted.pem"
done
openssl x509 -in "$C/absent-leaf.pem" -noout -text | grep -q 'Certificate Policies' && { echo 'unexpected certificatePolicies on absent leaf' >&2; exit 1; } || true
printf 'CERT_GENERATION=PASS\n'
