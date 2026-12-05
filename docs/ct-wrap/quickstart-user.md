# ct-wrap quickstart for users (`wrap`)

Someone gave you an invite code that starts with `ctw1-`. With it your
unchanged application reaches their service through a channel whose end-to-end
handshake is hybrid.

> **State.** This page describes the command interface fixed in the ct-wrap
> build order. The commands are delivered by the agent work stream and are not
> in a `ct-agent` release yet; nothing below has been replayed on a fresh
> machine. See [State of the delivery](README.md#state-of-the-delivery).

## Before you start

- The invite code is a secret and works once. If you received it by e-mail or
  through the portal, read "How much the code protects" at the end.
- Outbound 443 is enough.
- The leg from your application to `wrap` is on your own machine and carries the
  application's unchanged protocol.

## 1. Install

### Linux

```bash
curl -fsSL https://raw.githubusercontent.com/scimbe/ct-agent/main/scripts/setup.sh -o setup.sh
bash setup.sh --client-only
```

### macOS

The same two commands in Terminal.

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

## 2. Redeem the code

The command is the same on all three systems. Quote the code.

```bash
ct-agent wrap 'ctw1-…'
```

In one run this:

- signs you in (OIDC device code, first time only),
- fetches the channel's manifest and checks it against the channel id in your
  code; a manifest with another operator key, another edge CA or without the
  PQ requirement makes `wrap` stop before it connects anywhere,
- creates your own keys on your machine (holder key, X25519 key, static
  ML-KEM-768 key),
- proves possession of the code and waits for the provider's `expose` to issue
  your grant,
- shows the channel fingerprint and pins it,
- opens one local port per service and prints a line such as

```text
pg-prod -> 127.0.0.1:15432 | E2E: X25519+ML-KEM-768 | Hop: X25519MLKEM768
```

Compare the fingerprint with the one the provider has if you can. From the
second start on, `wrap` refuses a channel whose fingerprint differs from the
pinned one.

If `wrap` waits at "waiting for the provider", the provider's `expose` is not
running or the provider has to confirm you (`expose --confirm`). Nothing is lost;
the redemption completes when it comes back.

## 3. Point the application at it

The application stays as it is. Only its target changes. Three ways, from the
least to the most intrusive:

**Loopback port (default).** Change host and port in the application to the
printed address, here `127.0.0.1:15432`.

```bash
psql "host=127.0.0.1 port=15432 dbname=app user=alice"
```

**Hostname redirection.** For applications that check the server name, for
example TLS clients that verify the certificate:

```bash
ct-agent wrap 'ctw1-…' --hostname db.example.org
```

`wrap` maps the original name to a loopback address of its own and keeps the
original port, so server name, port and certificate check stay valid.

| system | what it needs |
|---|---|
| Linux | `sudo` once, for the entry in `/etc/hosts` and the loopback address |
| macOS | administrator rights once, for `/etc/hosts` and the alias on `lo0` |
| Windows | an elevated PowerShell once, for the `hosts` file |

If `wrap` ends hard, the name keeps pointing at loopback and the application
cannot connect until `wrap` runs again or you run `ct-agent wrap remove`. That
is deliberate: nothing leaves your machine past the channel.

**SOCKS5.** For browsers and programs that can use a proxy, without
administrator rights:

```bash
ct-agent wrap 'ctw1-…' --socks 127.0.0.1:1080
```

The proxy accepts only the service names of your grant as targets. Everything
else is refused.

## 4. Run it as a service

```bash
ct-agent wrap 'ctw1-…' --install
```

| system | what `--install` sets up |
|---|---|
| Linux | a systemd user unit |
| macOS | a launchd agent |
| Windows | a Windows service; run the command in an elevated PowerShell |

## 5. Check, and find faults

```bash
ct-agent wrap status
ct-agent wrap doctor
```

`status` shows each service, the end-to-end suite of the current session and the
key-exchange group of the hop. `doctor` names the cause when something does not
work.

| what you see | what it means |
|---|---|
| `pq_refused_by_peer`, "peer closed the stream; it does not speak ct-e2e/1" | the other end is not a ct-wrap `expose`. There is no classical fallback; ask the provider. |
| "manifest does not belong to the channel id of the invite code" | the manifest you were served is not the provider's. Do not continue; tell the provider. |
| "invite code checksum mismatch" | a typo or a truncated paste |
| "invitation was already redeemed by another member" | someone else used the code first. Tell the provider at once. |
| the process ends with exit status 77 | your grant ended or was revoked. The service installation does not restart it. |
| a connection drops after long silence | idle streams end; see N16 in [ADR-0028](../adr/0028-ct-wrap-pq-commitment.md) |

## 6. Remove

```bash
ct-agent wrap remove
```

removes the service, the hosts entries, the loopback addresses and the local
state.

## How much the code protects

- Against someone who records the traffic now to decrypt it with a quantum
  computer later: fully, however you received the code.
- Against the operator of the edge and control plane actively interfering: only
  if the code reached you over a path that operator does not control. A code
  from the portal or from an e-mail does not give you that. If it matters,
  compare the fingerprint with the provider over another path.

What ct-wrap does not promise is listed as N1 to N17 in
[ADR-0028](../adr/0028-ct-wrap-pq-commitment.md).
