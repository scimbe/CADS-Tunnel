# CADS-Tunnel — shared Let's Encrypt cert issuance via acme.sh + deSEC DNS-01.
# Sourced by scripts/deploy-selfhost.sh and scripts/authorize-pipeline.sh so
# there is one implementation, not two that can drift. See docs/dns01-desec.md.
#
# Not executable on its own — `source` it. Callers must already have
# log()/ok()/warn()/die() defined. Reads STAGING/SKIP_CERT if set (default 0).

# #933: acme.sh is pinned by version AND sha256 in scripts/acme-sh.pin and is never
# fetched through a mutable ref or piped into a shell. Preferred source is the verified
# tree baked into the production image at build time (ACME_SH_SRC, default /opt/acme-sh);
# without it (host installs) scripts/install-acme-sh.sh downloads the pinned release and
# verifies the checksum BEFORE anything is executed. There is no version override.
_ACME_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

ensure_acme_sh() {
  local acme_email="${1:?ensure_acme_sh needs an ACME account email}"
  if [ ! -x "$HOME/.acme.sh/acme.sh" ]; then
    local src="${ACME_SH_SRC:-/opt/acme-sh}" tmp_dir=""
    if [ ! -x "$src/acme.sh" ]; then
      tmp_dir="$(mktemp -d)"
      "$_ACME_LIB_DIR/install-acme-sh.sh" "$tmp_dir/acme.sh" >&2 \
        || { rm -rf "$tmp_dir"; die "could not obtain a checksum-verified acme.sh (see scripts/acme-sh.pin)"; }
      src="$tmp_dir/acme.sh"
    fi
    # Without a crontab binary (the control-plane image) acme.sh refuses to install
    # ("Pre-check failed"). Renewal there is the control plane's job, not cron's, so
    # install without the cron entry; on a host with crontab nothing changes.
    local cron_flag=()
    command -v crontab >/dev/null 2>&1 || cron_flag=(--nocron)
    # The installer step runs WITHOUT the zone-wide deSEC token in its environment;
    # only the issue/renew calls in issue_cert get it.
    (cd "$src" && env -u DESEC_TOKEN -u DEDYN_TOKEN ./acme.sh --install -m "$acme_email" ${cron_flag[@]+"${cron_flag[@]}"} >/dev/null) \
      || { [ -z "$tmp_dir" ] || rm -rf "$tmp_dir"; die "acme.sh --install failed"; }
    [ -z "$tmp_dir" ] || rm -rf "$tmp_dir"
  fi
  [ -n "${DESEC_TOKEN:-}" ] || die "DESEC_TOKEN not set for acme.sh"
  # acme.sh's dns_desec hook uses the legacy dedyn.io variable name, not DESEC_TOKEN.
  export DEDYN_TOKEN="$DESEC_TOKEN"
}

# True when the certificate's issuer is one of Let's Encrypt's staging CAs (untrusted by browsers).
_cert_issued_by_staging() {
  openssl x509 -in "$1" -noout -issuer 2>/dev/null | grep -qi 'staging'
}

# issue_cert HOST DIR RELOAD_CMD ACME_EMAIL
# Issues (or reuses) a Let's Encrypt cert for HOST into DIR/{fullchain,privkey}.pem.
issue_cert() {
  local host="$1" dir="$2" reload_cmd="$3" acme_email="$4"
  local full="$dir/fullchain.pem" key="$dir/privkey.pem"
  mkdir -p "$dir"

  if [ "${SKIP_CERT:-0}" = "1" ]; then
    [ -f "$full" ] && [ -f "$key" ] || die "--skip-cert given but $full / $key missing"
    if _cert_issued_by_staging "$full" && [ "${STAGING:-0}" != "1" ]; then
      warn "the existing cert in $dir comes from the Let's Encrypt STAGING CA — browsers will reject it"
    fi
    ok "using existing cert in $dir (--skip-cert)"
    return 0
  fi
  # Which CA issued the existing files decides whether they may be reused (#950): a --staging
  # run followed by a normal one used to keep the untrusted staging cert and call it fine
  # (and the reverse silently kept a production cert for a staging run). Judged from the
  # certificate itself -- Let's Encrypt's staging intermediates all carry "(STAGING)" in their
  # name -- so certs issued before this check need no marker file.
  local want_staging=0 force_flag=()
  [ "${STAGING:-0}" = "1" ] && want_staging=1
  if [ -f "$full" ] && [ -f "$key" ] && openssl x509 -in "$full" -checkend 604800 -noout >/dev/null 2>&1; then
    local have_staging=0
    _cert_issued_by_staging "$full" && have_staging=1
    if [ "$have_staging" = "$want_staging" ]; then
      ok "existing cert in $dir is valid for >7 days — skipping issuance"
      return 0
    fi
    warn "existing cert in $dir was issued by the Let's Encrypt $([ "$have_staging" = "1" ] && echo staging || echo production) CA, this run wants $([ "$want_staging" = "1" ] && echo staging || echo production) — re-issuing"
    # acme.sh keeps the old CA per domain and answers "not due for renewal" otherwise.
    force_flag=(--force)
  fi

  log "obtaining a Let's Encrypt cert for $host via deSEC DNS-01 (acme.sh)"
  ensure_acme_sh "$acme_email"

  local server_flag=(--server letsencrypt)
  [ "$want_staging" = "1" ] && server_flag=(--server letsencrypt_test)

  # Leaf key: P-384 by default (acme.sh's own default is ec-256). Chrome has announced
  # distrust of P-256 CA keys, so new leaf keys move to P-384 proactively. ec-384 keeps
  # the same `<host>_ecc` directory as ec-256. Override with CT_ACME_KEYLENGTH
  # (ec-256, ec-384, 2048, ...). An already-issued cert keeps its key until renewed with
  # --force; acme.sh persists the chosen Le_Keylength for later renewals.
  "$HOME/.acme.sh/acme.sh" --issue --dns dns_desec -d "$host" "${server_flag[@]}" \
    ${force_flag[@]+"${force_flag[@]}"} \
    --keylength "${CT_ACME_KEYLENGTH:-ec-384}" \
    || die "acme.sh issuance failed for $host"
  # The reloadcmd only matters on RENEWAL (restart whatever's serving the cert so
  # it picks up the new one); on first issuance there's nothing running yet to
  # restart, so a reload failure here is not fatal as long as the files landed.
  "$HOME/.acme.sh/acme.sh" --install-cert -d "$host" \
    --fullchain-file "$full" --key-file "$key" \
    --reloadcmd "$reload_cmd" \
    || warn "acme.sh install-cert reload step failed (fine on first issuance — verifying cert files below)"
  [ -f "$full" ] && [ -f "$key" ] || die "cert files missing after acme.sh install-cert"
  # Owner-only key perms (#668): not 644 (world-readable -- more permissive than
  # every other secret in this repo, which is 600) and not 600 either -- 600
  # silently breaks TLS termination on the next container recreate, because
  # whatever serves this cert (edge, control-plane) reads it via a host bind
  # mount as its own non-root container uid 65532 (compose.selfhost.yml's
  # `user: "65532:65532"`), not as the host user issuing it (found live,
  # 2026-08-25, ADR-0024 M4: the masque cert this same function issued came up
  # with the edge logging "MASQUE TLS cert configured but UNUSABLE (Permission
  # denied)" and falling back to unterminated/plaintext proxying -- #657/#658).
  # 640 + group-owned by that same uid/gid closes both gaps: the container
  # matches on group and can still read it, but no other local account can.
  # uid/gid 65532 has no corresponding host account (getent passwd/group 65532
  # both empty), so the host user issuing the cert can't chgrp there directly
  # without root -- route it through a throwaway root container instead (the
  # Docker daemon runs as root regardless of the invoking host user, the same
  # pattern backup-verify.sh/backup-selfhost.sh already use). Deliberately only
  # chgrp, never chown: acme.sh's own renewal path does an in-place `cat >
  # "$_real_key"` truncate-write, which needs the file's *owner* write bit --
  # chowning the key itself to the container's uid would silently break every
  # future renewal run as this host user.
  if command -v docker >/dev/null 2>&1 \
      && docker run --rm -v "$dir":/certs alpine chgrp 65532 /certs/privkey.pem >/dev/null 2>&1; then
    chmod 640 "$key"
  else
    warn "could not chgrp $key to the container gid via docker -- falling back to 644 (world-readable, see #668)"
    chmod 644 "$key"
  fi
  ok "cert installed at $dir ($([ "${STAGING:-0}" = "1" ] && echo staging || echo production))"
}
