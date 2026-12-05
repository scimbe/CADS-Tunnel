# ct-wrap quickstart for providers (`expose`)

You run a legacy service: a database, an SSH or RDP host, an application server
with old TLS. You want named users to reach it through a channel whose
end-to-end handshake is hybrid, without touching the service.

> **State.** This page describes the command interface fixed in the ct-wrap
> build order. The commands are delivered by the agent work stream and are not
> in a `ct-agent` release yet; nothing below has been replayed on a fresh
> machine. See [State of the delivery](README.md#state-of-the-delivery).

## Before you start

1. **Where the agent runs.** On the same host as the service. The leg from the
   agent to the service carries the unchanged, weak protocol
   ([N7](../adr/0028-ct-wrap-pq-commitment.md)). A target that is not on
   loopback needs `--allow-remote`, and then that leg crosses your network in
   the original protocol.
2. **What the service will see.** Every connection arrives from 127.0.0.1.
   IP allowlists, rate limits and audit logs of the service no longer see the
   user's address, and a service that trusts loopback (PostgreSQL `trust` in
   `pg_hba.conf`, Redis without authentication, MySQL `root@localhost` without
   password) gives every member the rights of a local user
   ([N8](../adr/0028-ct-wrap-pq-commitment.md)). `expose` checks for the common
   cases and refuses to start until you pass `--accept-loopback-trust`. Fix the
   service's authentication instead where you can.
3. **Network.** Outbound 443 to the edge is enough. No inbound port.
4. **Licence.** Operating `expose` commercially needs a commercial licence; the
   text is a [draft](../licensing/ct-wrap-commercial-DRAFT.md) and not in force.
   Noncommercial use is covered by the PolyForm Noncommercial licence in
   `LICENSE`.

## 1. Install

### Linux

```bash
curl -fsSL https://raw.githubusercontent.com/scimbe/ct-agent/main/scripts/setup.sh -o setup.sh
bash setup.sh --client-only
```

`--client-only` installs the binary and nothing else; `expose` does the rest.
Download first, read, then run. Piping the script into a shell is shorter and
gives up that check ([N12](../adr/0028-ct-wrap-pq-commitment.md)).

### macOS

The same two commands in Terminal. Builds exist for Apple silicon and Intel.

### Windows

In PowerShell. `setup.ps1` has no binary-only mode at ct-agent v0.8.1, so take
the release asset directly (`x86_64`, `i686` or `aarch64`):

```powershell
$dir = "$env:LOCALAPPDATA\ct-agent"
New-Item -ItemType Directory -Force $dir | Out-Null
Invoke-WebRequest https://github.com/scimbe/ct-agent/releases/latest/download/ct-agent-windows-x86_64.exe -OutFile "$dir\ct-agent.exe"
$env:Path += ";$dir"
```

Add the directory to your user `Path` permanently if you want `ct-agent` in
every new shell.

## 2. Expose the service

The command is the same on all three systems.

```bash
ct-agent expose 127.0.0.1:5432 --name pg-prod
```

In one run this:

- signs you in (OIDC device code, first time only),
- creates the operator key (Ed25519 and ML-DSA-65), the holder key, the X25519
  key and the static ML-KEM-768 key of this channel, all on this host,
- derives the channel id from them and registers the channel with the profile
  `legacy-forward`,
- sets the forward allowlist to exactly `127.0.0.1:5432` under the name
  `pg-prod`,
- starts serving and prints the channel fingerprint.

The profile fixes three things you cannot switch off: the hybrid handshake
(`pq=required`), revocation checks in `require` mode with a 5-second re-check,
and the edge CA pin. `expose` sets the corresponding `CT_CHANNEL_*` variables
itself; you set none by hand.

Write the fingerprint down. It is 20 characters in four groups, and it is what
you and a user compare if you want to be sure you are on the same channel.

Options you may need:

| option | effect |
|---|---|
| `--allow-remote` | permit a target that is not on loopback |
| `--accept-loopback-trust` | expose a service that trusts loopback, knowingly |
| `--confirm` | you confirm the fingerprint of every new member before it gets a grant |
| `--observe` | report which connections would be accepted without connecting to the service; for a staged introduction |
| `--install` | install as a service with the supervisor (step 4) |

UDP services are exposed by name in the same way; the user's side then offers a
local UDP port.

## 3. Invite a user

```bash
ct-agent expose invite pg-prod --ttl 30d
```

This prints an **invite code** starting with `ctw1-`. The code contains the
channel id and a one-time seed: whoever holds it can redeem the invitation,
once. Treat it like a password.

**How you hand the code over decides what you are protected against.**

- Over a path the operator of the edge and control plane does not control
  (in person, your own messenger, a phone call for the fingerprint): the
  operator can neither read the traffic nor place itself in the middle (Z2 in
  [ADR-0028](../adr/0028-ct-wrap-pq-commitment.md)).
- With `--to <mail>` or through the portal: convenient, and the code passes
  through the control plane, the identity provider and the mail provider. The
  protection against a recording adversary (Z1) is unaffected. The protection
  against an operator who actively interferes does not hold.

`expose` must be running when the user redeems the code: it is `expose`, on your
host, that checks the proof and signs the grant. The control plane only stores
the request and the answer. If `expose` is offline, the redemption waits.

## 4. Run it as a service

```bash
ct-agent expose 127.0.0.1:5432 --name pg-prod --install
```

| system | what `--install` sets up |
|---|---|
| Linux | a systemd user unit with the supervisor |
| macOS | a launchd agent |
| Windows | a Windows service; run the command in an elevated PowerShell |

Several services on one host go into `wrap.toml`, one entry per service, served
by one process.

## 5. Check

```bash
ct-agent expose members pg-prod
```

lists the members with their fingerprints and the time of their last
connection. For the first user, have them run their quickstart and read one row
from the database; the status line on their side must name the suite
`X25519+ML-KEM-768`.

## A web application without installation on the user's side

```bash
ct-agent expose --web 127.0.0.1:8080 --hostname app.example.org
```

The agent terminates TLS 1.3 for the hostname and serves the application as a
reverse proxy. This needs a hostname with a certificate issued to the agent.
Read N6 and N14 in [ADR-0028](../adr/0028-ct-wrap-pq-commitment.md) first: the
certificate is classical, and the browser path is not the one for a high need
for protection.

## What next

- Revoking a member, rotating keys, changing the edge CA, removing everything:
  [operations guide](operations.md).
- What does not work through the channel (replica sets that announce addresses,
  FTP, fixed IP addresses and more): N17 in
  [ADR-0028](../adr/0028-ct-wrap-pq-commitment.md).
