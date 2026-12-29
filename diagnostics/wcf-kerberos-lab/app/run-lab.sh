#!/usr/bin/env bash
set -Eeuo pipefail

result_root=/results
mkdir -p "$result_root"
export KRB5_CONFIG=/app/krb5.conf
export KRB5_KTNAME=FILE:/shared/target.keytab
export KRB5CCNAME=FILE:/tmp/krb5cc_zdb
export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_NOLOGO=1

for attempt in $(seq 1 120); do
    [[ -s /shared/target.keytab && -s /shared/ready.json ]] && break
    sleep 1
    if [[ "$attempt" == 120 ]]; then
        echo 'KDC readiness timeout' >&2
        exit 4
    fi
done

printf '%s\n' 'ZdbVictim-20261229!' | kinit testuser@LINUX.CONTOSO.COM
klist -e > "$result_root/klist.txt"
klist -k -e /shared/target.keytab > "$result_root/keytab.txt"
cp /shared/ready.json "$result_root/kdc-ready.json"

set +e
dotnet /app/KerberosCbtLab.dll "$result_root" > "$result_root/app.stdout.log" 2> "$result_root/app.stderr.log"
rc=$?
set -e
printf '%s\n' "$rc" > "$result_root/exit-code.txt"
kdestroy || true
exit "$rc"
