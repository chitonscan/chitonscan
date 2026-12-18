# A test directory for the M4 exit test: OpenLDAP from Debian's slapd, with the entries of seed.ldif. Scaffolding only:
# ChitonScan speaks OIDC and never LDAP, and Dex reads this directory. The administrator's password is a test credential.
FROM docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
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
