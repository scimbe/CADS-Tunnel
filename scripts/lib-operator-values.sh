# CADS-Tunnel -- values that name an OPERATOR (a domain, a mailbox, an IP, a backup repository) have no
# default anywhere in the stack. Sourced by scripts/deploy-selfhost.sh and scripts/restore-selfhost.sh;
# scripts/check-provider-neutral.py keeps the defaults from coming back.
#
# Not executable on its own -- `source` it. Pure: reads the environment and an env file, runs nothing.

# operator_value NAME [ENV_FILE]: the value from the environment, else from ENV_FILE, else empty.
operator_value() {
  local name="$1" file="${2:-}" v="${!1:-}"
  if [ -z "$v" ] && [ -n "$file" ] && [ -f "$file" ]; then
    v="$(grep -E "^${name}=" "$file" 2>/dev/null | tail -1 | cut -d= -f2- | tr -d '"' || true)"
  fi
  printf '%s' "$v"
}

# operator_values_missing ENV_FILE NAME...: prints each NAME that has no value (one per line); returns 1
# if any is missing, so a caller can `|| die "... $(operator_values_missing ...)"`.
operator_values_missing() {
  local file="$1" name missing=0
  shift
  for name in "$@"; do
    if [ -z "$(operator_value "$name" "$file")" ]; then
      printf '%s\n' "$name"
      missing=1
    fi
  done
  return "$missing"
}
