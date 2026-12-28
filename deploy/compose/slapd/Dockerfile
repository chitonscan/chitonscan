# A test directory for the sign-in test: OpenLDAP from Debian's slapd, with the entries of seed.ldif. Scaffolding only:
# ChitonScan speaks OIDC and never LDAP, and Dex reads this directory. The administrator's password is a test credential.
FROM docker.io/library/debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN printf '%s\n' \
      'slapd slapd/internal/generated_adminpw password admin-secret' \
      'slapd slapd/internal/adminpw password admin-secret' \
      'slapd slapd/password1 password admin-secret' \
      'slapd slapd/password2 password admin-secret' \
      'slapd slapd/domain string example.org' \
      'slapd shared/organization string Example' \
      'slapd slapd/purge_database boolean false' \
    | debconf-set-selections \
 && apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends slapd ldap-utils \
 && rm -rf /var/lib/apt/lists/*
COPY seed.ldif /seed.ldif
COPY entrypoint.sh /entrypoint.sh
EXPOSE 389
ENTRYPOINT ["/entrypoint.sh"]
