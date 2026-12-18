#!/bin/sh
# Loads the entries, then serves. The database the package made holds only the base entry.
set -e
# slapd sizes tables by the open-files limit, which a container may set very high.
ulimit -n 1024
install -d -o openldap -g openldap /var/run/slapd
runuser -u openldap -- slapadd -l /seed.ldif
exec slapd -d 0 -h "ldap://0.0.0.0:389/" -u openldap -g openldap
