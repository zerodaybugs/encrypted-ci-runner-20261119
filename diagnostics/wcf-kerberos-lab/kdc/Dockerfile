FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends krb5-kdc krb5-admin-server krb5-user && rm -rf /var/lib/apt/lists/*
COPY krb5.conf /etc/krb5.conf
COPY kdc.conf /etc/krb5kdc/kdc.conf
COPY kadm5.acl /etc/krb5kdc/kadm5.acl
COPY setup-kdc.sh /setup-kdc.sh
RUN chmod 700 /setup-kdc.sh
EXPOSE 88/tcp 88/udp 749/tcp
ENTRYPOINT ["/setup-kdc.sh"]
