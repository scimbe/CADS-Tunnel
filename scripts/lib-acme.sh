# CADS-Tunnel — shared Let's Encrypt cert issuance via acme.sh + deSEC DNS-01.
# Sourced by scripts/deploy-selfhost.sh and scripts/authorize-pipeline.sh so
# there is one implementation, not two that can drift. See docs/dns01-desec.md.
#
# Not executable on its own — `source` it. Callers must already have
# log()/ok()/warn()/die() defined. Reads STAGING/SKIP_CERT if set (default 0).

# #1030: pinned release tag for the installer below, instead of piping
# get.acme.sh into sh. Bump deliberately, not on every run.
ACME_SH_VERSION="${ACME_SH_VERSION:-3.1.6}"

ensure_acme_sh() {
  local acme_email="${1:?ensure_acme_sh needs an ACME account email}"
  if [ ! -x "$HOME/.acme.sh/acme.sh" ]; then
    # #1030: this host and shell also hold the zone-wide DESEC_TOKEN -- a
    # changed or compromised get.acme.sh endpoint could otherwise run
    # arbitrary code right next to it. Install from a pinned release tag
    # instead of piping an unpinned, mutable URL into sh.
    local tmp_dir
    tmp_dir="$(mktemp -d)"
    # The RETURN trap stays armed after this function returns and fires again when the
    # CALLER (issue_cert) returns, where the local tmp_dir no longer exists: under
    # `set -u` that aborted every first issuance with "tmp_dir: unbound variable"
    # AFTER the cert was already issued. Disarm it on first use.
    trap 'rm -rf "${tmp_dir:-}"; trap - RETURN' RETURN
    if command -v git >/dev/null 2>&1; then
      git clone --depth 1 --branch "$ACME_SH_VERSION" https://github.com/acmesh-official/acme.sh "$tmp_dir/acme.sh" >/dev/null 2>&1 \
        || die "could not clone acme.sh $ACME_SH_VERSION"
    else
      # The control-plane image has no git (only curl/tar), and cert_issuer.rs runs this
      # script inside it: the clone above failed there on every first issuance
      # ("could not clone acme.sh"), found on the core rollout of ebded93. Same pinned
      # tag, fetched as the release tarball instead.
      mkdir -p "$tmp_dir/acme.sh"
      curl -fsSL "https://github.com/acmesh-official/acme.sh/archive/refs/tags/$ACME_SH_VERSION.tar.gz" \
        | tar xz -C "$tmp_dir/acme.sh" --strip-components=1 \
        || die "could not download acme.sh $ACME_SH_VERSION"
    fi
    # Without a crontab binary (the control-plane image) acme.sh refuses to install
    # ("Pre-check failed"). Renewal there is the control plane's job, not cron's, so
    # install without the cron entry; on a host with crontab nothing changes.
    local cron_flag=()
    command -v crontab >/dev/null 2>&1 || cron_flag=(--nocron)
    (cd "$tmp_dir/acme.sh" && ./acme.sh --install -m "$acme_email" ${cron_flag[@]+"${cron_flag[@]}"} >/dev/null) || die "acme.sh --install failed"
  fi
  [ -n "${DESEC_TOKEN:-}" ] || die "DESEC_TOKEN not set for acme.sh"
  # acme.sh's dns_desec hook uses the legacy dedyn.io variable name, not DESEC_TOKEN.
  export DEDYN_TOKEN="$DESEC_TOKEN"
}

# issue_cert HOST DIR RELOAD_CMD ACME_EMAIL
# Issues (or reuses) a Let's Encrypt cert for HOST into DIR/{fullchain,privkey}.pem.
issue_cert() {
  local host="$1" dir="$2" reload_cmd="$3" acme_email="$4"
  local full="$dir/fullchain.pem" key="$dir/privkey.pem"
  mkdir -p "$dir"

  if [ "${SKIP_CERT:-0}" = "1" ]; then
    [ -f "$full" ] && [ -f "$key" ] || die "--skip-cert given but $full / $key missing"
    ok "using existing cert in $dir (--skip-cert)"
    return 0
  fi
  if [ -f "$full" ] && [ -f "$key" ] && openssl x509 -in "$full" -checkend 604800 -noout >/dev/null 2>&1; then
    ok "existing cert in $dir is valid for >7 days — skipping issuance"
    return 0
  fi

  log "obtaining a Let's Encrypt cert for $host via deSEC DNS-01 (acme.sh)"
  ensure_acme_sh "$acme_email"

  local server_flag=(--server letsencrypt)
  [ "${STAGING:-0}" = "1" ] && server_flag=(--server letsencrypt_test)

  # Leaf key: P-384 by default (acme.sh's own default is ec-256). Chrome has announced
  # distrust of P-256 CA keys, so new leaf keys move to P-384 proactively. ec-384 keeps
  # the same `<host>_ecc` directory as ec-256. Override with CT_ACME_KEYLENGTH
  # (ec-256, ec-384, 2048, ...). An already-issued cert keeps its key until renewed with
  # --force; acme.sh persists the chosen Le_Keylength for later renewals.
  "$HOME/.acme.sh/acme.sh" --issue --dns dns_desec -d "$host" "${server_flag[@]}" \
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
