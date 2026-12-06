# ct-wrap quickstart for users (`wrap`)

Someone gave you an invite code that starts with `ctw1-`. With it your
unchanged application reaches their service through a channel whose end-to-end
handshake is hybrid.

> **State.** The commands of steps 2 to 6 are the ones of the branch
> `ct-wrap/integration` of `ct-agent` and were replayed there on Linux (gates
> G13 and G18). They are in the candidate `v0.9.0-ctwrap.rc.3`, a pre-release that is
> not for production: step 1 installs it by name. Without `--version` the
> installers install v0.8.1, which has neither `expose` nor `wrap`. The install
> command and one command per side were replayed on Linux, macOS and Windows
> (gate G13). See [State of the delivery](README.md#state-of-the-delivery).

## Before you start

- The invite code is a secret and works once. If you received it by e-mail or
  through the portal, read "How much the code protects" at the end.
- Outbound connections are enough: HTTPS to the control plane the code names,
  UDP to the provider or to its edge relay.
- The leg from your application to `wrap` is on your own machine and carries the
  application's unchanged protocol.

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

### macOS

The same two commands in Terminal.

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

## 2. Redeem the code

The command is the same on all three systems. Quote the code.

```bash
ct-agent wrap 'ctw1-…'
```

In one run this:

- fetches the channel's manifest and checks it against the channel id in your
  code; a manifest with another operator key, another edge CA or without the
  PQ requirement makes `wrap` stop before it connects anywhere,
- creates your own keys on your machine (holder key, X25519 key, static
  ML-KEM-768 key),
- proves possession of the code and waits for the provider's `expose` to issue
  your grant,
- shows the channel fingerprint and pins it,
- opens one local port per service and prints lines such as

```text
ct-agent wrap: pg-prod (tcp) on 127.0.0.1:5432
ct-agent event: pq_e2e_established channel=ec2db3ac495ffc83 hop_key_exchange=X25519MLKEM768 path=relay peer=edge.example.org:4436 side=wrap suite=ct-e2e/1
```

You need no account: the code is your proof. The local port is the one the
provider suggests; `--map pg-prod=15432` chooses another. Started again with the
same code, the command runs the channel it joined before. `--name` gives the
channel a name of your own; without it the name is derived from the channel id
and `ct-agent wrap status` shows it.

Compare the fingerprint with the one the provider has if you can. From the
second start on, `wrap` refuses a channel whose fingerprint differs from the
pinned one.

If `wrap` prints "waiting for the provider's confirmation", the provider's
`expose` is not running or the provider has to confirm you (`expose confirm`).
Nothing is lost: `wrap` asks again every few seconds and starts when the grant
is there.

## 3. Point the application at it

The application stays as it is. Only its target changes. Three ways, from the
least to the most intrusive:

**Loopback port (default).** Change host and port in the application to the
printed address.

```bash
psql "host=127.0.0.1 port=5432 dbname=app user=alice"
```

**Hostname redirection.** For applications that check the server name, for
example TLS clients that verify the certificate:

```bash
sudo ct-agent wrap run <name> --hostname --alias db.example.org=pg-prod
```

`--hostname` writes `<service>.<name>.wrap.internal`, and with `--alias` the
name the application already uses, into the hosts file for the time `wrap run`
is up, pointing at loopback. It needs the right to write that file.

**SOCKS5.** For browsers and programs that can use a proxy, without
administrator rights:

```bash
ct-agent wrap run <name> --socks 1080
```

The proxy on 127.0.0.1:1080 accepts `<service>.<name>.wrap.internal` and
nothing else; a PAC file is written next to the state.

## 4. Run it as a service

```bash
ct-agent wrap install <name>
```

sets up a systemd user unit that runs `wrap run <name>` (Linux; with the
options of `run`, except `--hostname`). `ct-agent wrap uninstall <name>` removes
it. macOS and Windows have no installer in this build.

## 5. Check, and find faults

```bash
ct-agent wrap status
ct-agent wrap doctor <name>
```

`status` shows each channel, whether it is connected, the path of the current
session (`direct` or `relay`) and the key-exchange group of the hop. `doctor` names the cause when something does not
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
ct-agent wrap uninstall <name>     # if you installed the service
ct-agent wrap remove <name> --yes
```

removes the local state of the channel: your keys, the grant and the pin.

## How much the code protects

- Against someone who records the traffic now to decrypt it with a quantum
  computer later: fully, however you received the code.
- Against the operator of the edge and control plane actively interfering: only
  if the code reached you over a path that operator does not control. A code
  from the portal or from an e-mail does not give you that. If it matters,
  compare the fingerprint with the provider over another path.

What ct-wrap does not promise is listed as N1 to N17 in
[ADR-0028](../adr/0028-ct-wrap-pq-commitment.md).
