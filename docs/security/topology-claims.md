# Signed topology: statements that may be made

Binding for interface text, help, README and marketing about topologies of
format 2 (ADR-0029). A sentence about what the provider can see or do may be
used **only if it is in section 1**, in that wording, and only from the work
package named in its "from" column. Everything else is in section 2 or 3 or
must not be said. The ADR-0002 rule stays: no "we see nothing".

"From" means: the sentence is true only once that package is delivered and
tested. Before that the product must not say it. The measurement of AP-09 (one
host, no network latency, one run per cell) supports no sentence on its own.

## 1. Allowed

| # | Sentence | Against | Condition, limit | From | Basis |
|---|---|---|---|---|---|
| A1 | The provider cannot read or change the data between two agents. | active provider | peer keys come from the signed part, mode `pq-required`; not for the admission window of browser host names (ADR-0002). The handshake has a symbolic proof and no computational proof (ADR-0028 N13); say so when asked for the basis | AP-13, AP-16 | AP-09: 18 of 18 cells, 8 of 8 refusals; keys from the signed part are not built yet |
| A2 | The provider cannot add a machine or a connection. | active control plane, edge, database, login service | the agent was not installed by a script of the provider; the code came from the keeper, or the fingerprint was compared on another path | AP-15, AP-16, AP-23 | design; to be shown by the adversary test AP-23 |
| A3 | A removed machine stops working at the latest when the freshness proof of the topology expires. The period is shown next to it. | active provider | the number is the configured period (`lease_secs`, default 24 hours, at most 7 days); only for readers that follow the chain and act on a head only with a valid proof; the proof also ends with the delegation of the key that signed the head | AP-16 | design; AP-09 measured no removal time |
| A4 | Names, services, rules, tests and measured values are not visible to the provider. | active provider | only with the local editor; a draft kept at the provider is opaque | AP-20, AP-22 | design |
| A5 | A connection uses a hybrid handshake (X25519 and ML-KEM-768); a classical handshake is refused, not downgraded. | recorder today, quantum computer later | mode `pq-required` on both ends; always with the reservation of A1 | AP-13 | AP-09: classical initiator against `pq-required` refused (2 of 2 edges) |

## 2. Not promised (must be stated when the topic comes up)

The provider sees: the account, that the topology exists, which pseudonymous
keys share a channel, IP addresses, times, volumes, and whether an agent
reports. It can store this. Direct paths and an own edge reduce it, never to
zero.

Sealed objects (ADR-0029 D20) hide their content from whoever stores them, not their
existence: the provider still sees how big each object is (to a bucket of 16, 64, 256
or 1 024 KiB), how many recipients it has and which pseudonymous keys they are, which
key wrote it, which topology, kind, epoch and serial it belongs to, and when it is
stored and fetched. There is **no forward secrecy**: an object is wrapped to the
recipient's static keys, because a stored object has to open later for a recipient that
was offline when it was written, so an object recorded today opens if both static secrets
of a recipient (X25519 and ML-KEM) leak later. Removing a recipient does not take back
what it read. The commitment to the content key in the signed header gives exactly this:
every recipient that opens an object reads the same plaintext, and an author who wrapped
another key for one recipient is caught by that recipient with a named error. It does
not make the author honest (wrong content, garbage entries for others, a recipient left
out are possible) and does not tell a recipient that the others can open. Key material
of a running process: we wipe our own copies, but the Noise library (`snow` 0.9.7) does
not wipe its internal keys, so a memory dump can still contain them. The format
`ct-seal/1` has had one independent review, which found no forgery, swap, replay or
operator read and led to the fixes above; say nothing about it beyond this.

A reader's time comes only from signed dates, never from its own clock; a clock held back inside the window of the last freshness proof keeps that proof alive, which only whoever controls the machine's clock can do, not a provider. A reader that has seen nothing starts from an owner's checkpoint no older than a limit
its caller sets (default 30 days); a provider can hand it any checkpoint inside that
age, so a new reader may start up to that far behind until a proof for the current
head reaches it. A stolen key of the issuer can change the topology, within the limits
the owner's delegation gives it, until the owner replaces it. The owner's checkpoint ends that
for every reader that receives it; a reader it is kept from is bounded by the end of
the delegation and by the freshness proof, nothing sooner (ADR-0029 D11, D13).

## 3. Not carried by the measurement: do not say

| Do not say | Because |
|---|---|
| "removed in seconds", "immediately" | no removal time was measured; the only number is the freshness period (A3) |
| "connections stay up", "no interruption", "seamless" | a `mesh-pq` session ends at 1 GiB over both directions (about 0.5 GiB each way) or after 1 hour; a TCP connection inside it is cut and a new one is possible after 0.6 to 4.7 s. Lifts with AP-17 and a repeat of the measurement |
| any speed, throughput or latency figure, "fast", "low latency" | one host, no network latency; MCP over `:443` was twice as slow as over the relay there, which is not a WAN figure |
| "works behind any firewall", "falls back to :443 when UDP is blocked" | the `:443` path was forced by configuration; a real UDP block was not tested |
| "hundreds of machines", "scales to N" | memory measured up to 50 channel processes per side, pipe over relay at 16 KiB/s only; not MCP, not forward; the load test is AP-30 |
| "a guest cannot starve others" in a star | a greedy member in a star was not measured; guests are allowed in pairs only for that reason |
| "quantum-safe" without reservation, "proven secure" | ADR-0028: symbolic proof only; for `mesh-pq` the binding to the channel id is open until AP-17 (ADR-0029 D4) |
| "slow recovery of forwards is fixed" (ct-agent#502 part B) | not reproduced in six cells, which is not a repair; the conditions of the report (relay-only peer in a larger group) were not covered |
| "a stolen key is ended at once", "the owner can always take back a theft" | the checkpoint reaches only the readers that receive it; the provider can withhold it. Without it the bound is the delegation period and the freshness proof (D11, D13) |
| "works with wrap tickets" | the agent cannot address the edge feature; only "an edge with the feature carries classical and `mesh-pq` channels alike" was measured |
