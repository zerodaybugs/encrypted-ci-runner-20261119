#!/usr/bin/env bash
set -Eeuo pipefail

realm=LINUX.CONTOSO.COM
master_password='ZdbKdcMaster-20261229!'
admin_password='ZdbKdcAdmin-20261229!'
user_password='ZdbVictim-20261229!'
shared=/shared

install -d -m 700 /var/lib/krb5kdc /etc/krb5kdc
install -d -m 755 "$shared"
rm -f /var/lib/krb5kdc/principal* /etc/krb5kdc/stash "$shared/target.keytab" "$shared/ready.json"

kdb5_util create -s -P "$master_password" -r "$realm"
kadmin.local -q "addprinc -pw $admin_password admin/admin@$realm"
kadmin.local -q "addprinc -pw $user_password testuser@$realm"
kadmin.local -q "addprinc -randkey HTTP/target.linux.contoso.com@$realm"
kadmin.local -q "ktadd -k $shared/target.keytab -norandkey HTTP/target.linux.contoso.com@$realm"
chmod 0644 "$shared/target.keytab"

cat > "$shared/ready.json" <<JSON
{"ready":true,"realm":"$realm","user":"testuser@$realm","service":"HTTP/target.linux.contoso.com@$realm"}
JSON
chmod 0644 "$shared/ready.json"

exec krb5kdc -n -r "$realm"
