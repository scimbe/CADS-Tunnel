#!/bin/bash
# Entrypoint wrapper of the Keycloak service: no client may be imported with an EMPTY secret.
#
# The realm file has optional clients whose secret is `"${KC_<CLIENT>_CLIENT_SECRET:}"`. With the
# variable unset (the compose default is the empty string), Keycloak imports the client with an
# empty secret -- and the token endpoint then accepts `grant_type=client_credentials&client_id=<id>&
# client_secret=` from anyone, issuing a service-account token (verified on 26.7.3: 4 of the
# clients). Declaring them disabled in the JSON is not possible per installation, so before
# Keycloak starts every `"secret": "${NAME:<default>}"` placeholder whose variable is unset or
# empty and whose default is empty receives a random value that nobody knows. The client then
# exists but cannot be used until its real secret is set (apply-realm-*.sh / admin console),
# exactly like a client that was never configured. A secret that IS set is left untouched.
#
# Only the realm IMPORT is affected (first boot, new installation): an existing realm is not
# re-imported (IGNORE_EXISTING).
set -eu
realm="${CT_REALM_FILE:-/opt/keycloak/data/import/ct-demo-realm.json}"
re='"secret"[[:space:]]*:[[:space:]]*"\$\{([A-Za-z0-9_]+):([^}]*)\}"'
if [ -r "$realm" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    if [[ $line =~ $re ]]; then
      name="${BASH_REMATCH[1]}"
      default="${BASH_REMATCH[2]}"
      if [ -z "$default" ] && [ -z "${!name:-}" ]; then
        export "$name=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
        echo "ensure-client-secrets: $name was empty -- imported with a random secret nobody knows" >&2
      fi
    fi
  done < "$realm"
fi
exec "${CT_KC_BIN:-/opt/keycloak/bin/kc.sh}" "$@"
