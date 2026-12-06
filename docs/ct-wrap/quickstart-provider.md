# ct-wrap quickstart for providers (`expose`)

You run a legacy service: a database, an SSH or RDP host, an application server
with old TLS. You want named users to reach it through a channel whose
end-to-end handshake is hybrid, without touching the service.

> **State.** The commands of steps 2, 3 and 5 are the ones of the branch
> `ct-wrap/integration` of `ct-agent` and were replayed there on Linux (gates
> G13 and G18). They are in the candidate `v0.9.0-ctwrap.rc.3`, a pre-release that is
> not for production: step 1 installs it by name. Without `--version` the
> installers install v0.8.1, which has neither `expose` nor `wrap`. The install
> command and one command per side were replayed on Linux, macOS and Windows
> (gate G13). See [State of the delivery](README.md#state-of-the-delivery).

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
3. **Network.** Through a control plane and its edge relay the provider's host
   needs outbound connections only: HTTPS to the control plane and UDP to the
   relay. No inbound port. Without them (`--listen`, `--advertise`) members
   dial this host directly and the port must be reachable.
4. **Licence.** Operating `expose` commercially needs a commercial licence, see
   [`LICENSE-COMMERCIAL.md`](../../LICENSE-COMMERCIAL.md). Noncommercial use is
   covered by the PolyForm Noncommercial licence in `LICENSE`.

## 1. Install

### Linux

```bash
curl -fsSL https://raw.githubusercontent.com/scimbe/ct-agent/v0.9.0-ctwrap.rc.3/scripts/setup.sh -o setup.sh
bash setup.sh --client-only --version 0.9.0-ctwrap.rc.3
```

The script checks the checksum and the release signature (Ed25519 and
ML-DSA-65) and puts `ct-agent` into the current directory. An installed agent
of this line moves to another release with `ct-agent update --version <V>` and
back with `ct-agent update --rollback`.

#### Before you install: Python 3

The script needs `curl` and Python 3. It checks both halves of the release
signature itself, with a verifier it carries, and not through the file it has
just downloaded. It looks for Python 3 first: where there is none it stops
before it downloads anything, says what is missing and why, and installs
nothing. The same holds for `setup.ps1` on Windows.

| System | Command |
|--------|---------|
| Debian, Ubuntu | `sudo apt install python3` |
| macOS | `brew install python` |
| Windows | `winget install Python.Python.3` |

Any other system: <https://www.python.org/downloads/>. Instead of Python you
can name a `ct-agent` that is already on the machine as the checker:
`CT_AGENT_VERIFIER=/path/to/ct-agent`.

`--client-only` installs the binary and nothing else; `expose` does the rest.
Download first, read, then run. Piping the script into a shell is shorter and
gives up that check ([N12](../adr/0028-ct-wrap-pq-commitment.md)).

### macOS

The same two commands in Terminal. Builds exist for Apple silicon and Intel.

### Windows

In PowerShell (replayed on `x86_64`):

```powershell
$dir = "$env:LOCALAPPDATA\ct-agent"
New-Item -ItemType Directory -Force $dir | Out-Null
Set-Location $dir
Invoke-WebRequest https://raw.githubusercontent.com/scimbe/ct-agent/v0.9.0-ctwrap.rc.3/scripts/setup.ps1 -OutFile setup.ps1
.\setup.ps1 -ClientOnly -Version 0.9.0-ctwrap.rc.3
$env:Path += ";$dir"
```

Add the directory to your user `Path` permanently if you want `ct-agent` in
every new shell.

## 2. Expose the service

Sign in once (`ct-agent login`); the control plane accepts the channel under
that account. Then one command, the same on all three systems:

```bash
ct-agent expose 127.0.0.1:5432 --name pg-prod \
    --control-plane https://cp.example.org --edge edge.example.org:4436 --edge-ca edge-ca.pem
```

`--control-plane`, `--edge` and `--edge-ca` say where members find the channel.
Set them once as `CT_WRAP_CONTROL_PLANE`, `CT_WRAP_EDGE` and `CT_WRAP_EDGE_CA`
and the command is `ct-agent expose 127.0.0.1:5432 --name pg-prod`. `--edge` is
the channel relay listener of an edge of that control plane, `--edge-ca` the CA
certificate (PEM or DER) its certificate is issued under. Without a control
plane, a host that members can dial serves the channel itself:
`--listen IP:PORT --advertise HOST:PORT`.

In one run this:

- creates the operator key (Ed25519 and ML-DSA-65), the holder key, the X25519
  key and the static ML-KEM-768 key of this channel, all on this host,
- derives the channel id from them, from the policy and from the edge CA, and
  signs the manifest,
- sets the forward allowlist to exactly `127.0.0.1:5432` under the name
  `pg-prod`,
- publishes manifest and membership at the control plane and waits for members
  at the edge relay,
- prints the channel fingerprint, and on standard output the first **invite
  code**.

A later start with the same name serves the same channel and prints a new
code. The profile fixes three things you cannot switch off: the hybrid
handshake, revocation, and the edge CA pin. You set no `CT_CHANNEL_*` variable
by hand.

Write the fingerprint down. It is 20 characters in four groups, and it is what
you and a user compare if you want to be sure you are on the same channel.
`ct-agent expose show pg-prod` prints it again.

Options you may need:

| option | effect |
|---|---|
| `--allow-remote` | permit a target that is not on loopback |
| `--accept-loopback-trust` | expose a service that trusts loopback, knowingly |
| `--confirm` | you confirm every new member (`expose confirm`) before it gets a grant |
| `--observe` | report which services members ask for without connecting to any; for a staged introduction |

Several services, or a UDP service, go into one channel with
`ct-agent expose init <name> --service NAME=[udp:]HOST:PORT ...` (or
`--config wrap.toml`) followed by `ct-agent expose run <name>`.

## 3. Invite a user

The first code is the one step 2 printed. Every further one:

```bash
ct-agent expose invite pg-prod --label alice --valid 24h --grant-valid 90d
```

This prints an **invite code** starting with `ctw1-`. The code contains the
channel id and a one-time seed: whoever holds it can redeem the invitation,
once, within `--valid`. Treat it like a password.

**How you hand the code over decides what you are protected against.**

- Over a path the operator of the edge and control plane does not control
  (in person, your own messenger, a phone call for the fingerprint): the
  operator can neither read the traffic nor place itself in the middle (Z2 in
  [ADR-0028](../adr/0028-ct-wrap-pq-commitment.md)).
- By e-mail or through a portal: convenient, and the code passes through
  whoever runs them. The protection against a recording adversary (Z1) is
  unaffected. The protection against an operator who actively interferes does
  not hold. `expose` itself sends the code nowhere.

`expose` must be running when the user redeems the code: it is `expose`, on your
host, that checks the proof and signs the grant. The control plane only stores
the request and the answer. If `expose` is offline, the redemption waits.

## 4. Run it as a service

`expose` has no installer of its own in this build. Run
`ct-agent expose run pg-prod` under the service manager of the host (a systemd
unit with `Restart=on-failure`, the account that owns the state directory, and
`CT_OIDC_TOKEN_FILE` or a stored login for the control plane). Exit status 64
(configuration) is not worth a restart.

## 5. Check

```bash
ct-agent expose members pg-prod
```

lists the members with their state and label (`--json` for scripts). For the
first user, have them run their quickstart and read one row from the database;
`ct-agent wrap status` on their side shows the path (`direct` or `relay`) and
the key-exchange group of the hop, `X25519MLKEM768`.

## A web application without installation on the user's side

Read N6 and N14 in [ADR-0028](../adr/0028-ct-wrap-pq-commitment.md) first: the
browser path is not the one for a high need for protection.

`expose --web` makes a browser a member of the channel. The agent delivers a
page, a service worker and a wasm module (the shell bundle); the browser runs
the hybrid handshake itself and reaches the application through the tunnel
only. The channel then has exactly one service, the web application.

```bash
ct-agent expose --web 127.0.0.1:8080 --web-listen 0.0.0.0:8443 \
    --web-tls-cert fullchain.pem --web-tls-key privkey.pem \
    --web-origin https://app.example
```

creates the channel on the first start, serves it, prints one invite code on
standard output and, on standard error, the link the member opens once:
`https://app.example/#<code>`. Further codes: `ct-agent expose invite <name>`
(the name is `web<port>` unless `--name` is given).

- With `--web-tls-cert` and `--web-tls-key` the entrance speaks TLS 1.3 with
  the key-exchange group X25519MLKEM768 and no other; a browser without it
  gets no connection. Without them it speaks plain HTTP, which is meant for a
  loopback entrance behind a TLS terminator on the same host (then
  `--web-forwarded-for`). Browsers run a service worker on `https://` and on
  localhost only. The certificate is classical (N6).
- The shell bundle is read from `--web-bundle DIR`, else from
  `CT_WRAP_WEB_BUNDLE`, else from `ct-wrap-web` next to the binary. It is built
  with `wasm/web/build.sh DIR` in the `ct-agent` repository; no release carries
  it yet. Every file is checked against the bundle's manifest before a port is
  bound, and with `--web-signed-by FILE` the manifest's hybrid signature too; a
  bundle that fails is not served (exit 65).
- A browser holds a short grant (`--web-grant-valid`, default 1h) that is
  renewed over the session; membership lasts as `invite --grant-valid` says.
  `ct-agent expose revoke <name> <id>` ends the member's session within two
  seconds and every grant the member ever got is refused from then on.
- `ct-agent expose web <name> off` is the emergency stop: running browser
  sessions end and every browser that comes back deletes its keys and
  unregisters the worker. `on` takes it back; members then need a new
  invitation.

This was replayed on Linux with Chromium (gate G17) from a build of the branch,
not from a release.

## What next

- Revoking a member, rotating keys, changing the edge CA, removing everything:
  [operations guide](operations.md).
- What does not work through the channel (replica sets that announce addresses,
  FTP, fixed IP addresses and more): N17 in
  [ADR-0028](../adr/0028-ct-wrap-pq-commitment.md).
