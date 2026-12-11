#!/usr/bin/env bash
set -Eeuo pipefail

: "${EXCHANGE_ID:?EXCHANGE_ID is required}"
: "${OUTPUT_ENC_LABEL:?OUTPUT_ENC_LABEL is required}"
: "${OUTPUT_MAC_LABEL:?OUTPUT_MAC_LABEL is required}"

work="$RUNNER_TEMP/$EXCHANGE_ID"
plain="$RUNNER_TEMP/plain-results"
encrypted="$RUNNER_TEMP/encrypted-results"
mkdir -p "$work" "$plain" "$encrypted" exchange
umask 077

git config user.name 'Ephemeral Linux clean-room exchange'
git config user.email '80965714+zerodaybugs@users.noreply.github.com'
git pull --rebase origin main

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$work/private.pem"
openssl pkey -in "$work/private.pem" -pubout -out "exchange/$EXCHANGE_ID-public.pem"
sha256sum "exchange/$EXCHANGE_ID-public.pem" > "exchange/$EXCHANGE_ID-public.sha256"
git add "exchange/$EXCHANGE_ID-public.pem" "exchange/$EXCHANGE_ID-public.sha256"
git commit -m "ci: publish ephemeral Linux payload public key $EXCHANGE_ID"
git push origin HEAD:main

prefix="exchange/$EXCHANGE_ID"
files=("$prefix-payload-key.enc.b64" "$prefix-payload.iv.b64" "$prefix-payload.enc" "$prefix-payload.hmac")
found=0
for _ in $(seq 1 360); do
  git fetch --quiet origin main
  found=1
  for file in "${files[@]}"; do
    git cat-file -e "origin/main:$file" 2>/dev/null || { found=0; break; }
  done
  [[ "$found" == 1 ]] && break
  sleep 5
done
[[ "$found" == 1 ]] || { echo 'Encrypted payload was not supplied in time.'; exit 3; }

for file in "${files[@]}"; do
  name=$(basename "$file")
  name=${name#"$EXCHANGE_ID-"}
  git show "origin/main:$file" > "$work/$name"
done

base64 -d "$work/payload-key.enc.b64" > "$work/payload-key.enc"
openssl pkeyutl -decrypt -inkey "$work/private.pem" \
  -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 \
  -in "$work/payload-key.enc" -out "$work/master-key.bin"
[[ $(stat -c %s "$work/master-key.bin") == 64 ]]
base64 -d "$work/payload.iv.b64" > "$work/payload.iv"

python3 - "$work" <<'PY'
import hashlib, hmac, pathlib, sys
w = pathlib.Path(sys.argv[1])
master = (w / 'master-key.bin').read_bytes()
iv = (w / 'payload.iv').read_bytes()
cipher = (w / 'payload.enc').read_bytes()
expected = (w / 'payload.hmac').read_text().strip().lower()
actual = hmac.new(master[32:], iv + cipher, hashlib.sha256).hexdigest()
if not hmac.compare_digest(actual, expected):
    raise SystemExit('Payload HMAC mismatch')
PY

keyhex=$(head -c 32 "$work/master-key.bin" | xxd -p -c 256)
ivhex=$(xxd -p -c 256 "$work/payload.iv")
openssl enc -d -aes-256-cbc -K "$keyhex" -iv "$ivhex" \
  -in "$work/payload.enc" -out "$work/payload.zip"
mkdir -p "$work/payload"
unzip -q "$work/payload.zip" -d "$work/payload"

if [[ -f "$work/payload/PAYLOAD_SHA256SUMS.txt" ]]; then
  payload_root="$work/payload"
else
  mapfile -t roots < <(find "$work/payload" -mindepth 1 -maxdepth 1 -type d -print)
  [[ ${#roots[@]} == 1 && -f "${roots[0]}/PAYLOAD_SHA256SUMS.txt" ]] || {
    echo 'Payload archive must contain PAYLOAD_SHA256SUMS.txt at root or one single top-level directory.'
    exit 4
  }
  payload_root="${roots[0]}"
fi
(cd "$payload_root" && sha256sum -c PAYLOAD_SHA256SUMS.txt)

set +e
bash "$payload_root/run-matrix.sh" "$plain" > "$plain/payload-run.log" 2>&1
payload_rc=$?
set -e
printf '%s\n' "$payload_rc" > "$plain/PAYLOAD_EXIT_CODE.txt"
echo "PAYLOAD_RC=$payload_rc" >> "$GITHUB_ENV"

(cd "$plain" && zip -qr "$work/results.zip" .)
python3 - "$work" "$OUTPUT_ENC_LABEL" "$OUTPUT_MAC_LABEL" <<'PY'
import hashlib, hmac, pathlib, sys
w = pathlib.Path(sys.argv[1])
master = (w / 'master-key.bin').read_bytes()
(w / 'out-aes.bin').write_bytes(hmac.new(master, sys.argv[2].encode(), hashlib.sha256).digest())
(w / 'out-mac.bin').write_bytes(hmac.new(master, sys.argv[3].encode(), hashlib.sha256).digest())
PY

openssl rand 16 > "$work/results.iv"
keyhex=$(xxd -p -c 256 "$work/out-aes.bin")
ivhex=$(xxd -p -c 256 "$work/results.iv")
openssl enc -aes-256-cbc -K "$keyhex" -iv "$ivhex" \
  -in "$work/results.zip" -out "$encrypted/$EXCHANGE_ID-results.enc"
base64 -w0 "$work/results.iv" > "$encrypted/$EXCHANGE_ID-results.iv.b64"
printf '\n' >> "$encrypted/$EXCHANGE_ID-results.iv.b64"

python3 - "$work" "$encrypted/$EXCHANGE_ID-results.enc" "$encrypted/$EXCHANGE_ID-results.hmac" <<'PY'
import hashlib, hmac, pathlib, sys
w = pathlib.Path(sys.argv[1])
key = (w / 'out-mac.bin').read_bytes()
iv = (w / 'results.iv').read_bytes()
cipher = pathlib.Path(sys.argv[2]).read_bytes()
pathlib.Path(sys.argv[3]).write_text(hmac.new(key, iv + cipher, hashlib.sha256).hexdigest() + '\n')
PY
sha256sum "$encrypted"/* > "$encrypted/$EXCHANGE_ID-encrypted.sha256"

rm -rf "$plain" "$work/payload"
rm -f "$work/private.pem" "$work/master-key.bin" "$work/results.zip" "$work/payload.zip" "$work/payload.enc"
exit 0
