# ct-wrap commercial licence for service providers: standard terms, working paper

This paper is not a licence. The licences of this software are the PolyForm
Noncommercial License 1.0.0 in [`LICENSE`](../../LICENSE) and, for commercial
use, a commercial licence as described in
[`LICENSE-COMMERCIAL.md`](../../LICENSE-COMMERCIAL.md), whose terms are agreed
individually and in writing (contact: scimbe@gmail.com).

What follows is the licensor's proposal for the standard terms of such an
agreement. It was not written or reviewed by a lawyer, grants no rights and
binds nobody; square brackets mark values that are open, and the open points
are listed at the end. An individual agreement may differ from it in every
point.

Working paper of 2026-12-05.

## Why two licences

The software stays source-available under the PolyForm Noncommercial License
1.0.0 (`LICENSE`). That licence permits every noncommercial purpose, including
research, teaching, evaluation and personal use, and reserves all commercial
use. This paper does not change it, narrow it, or apply to anything
retroactively.

The commercial licence is for one group: whoever operates ct-wrap as part of a
business. The intent of the licensor is that service providers pay and that
their users do not.

## Who needs which licence

| you | licence |
|---|---|
| use, study or modify the software for a noncommercial purpose | PolyForm Noncommercial (`LICENSE`); nothing else needed |
| are a noncommercial organisation as PolyForm defines it (school, university, charity, public research, government institution) | PolyForm Noncommercial; nothing else needed |
| evaluate the software in a business, without productive use, for up to [60] days | Evaluation (section 3) |
| run `ct-agent expose`, or otherwise offer a service through a ct-wrap channel, as part of a commercial activity | **Commercial licence** |
| run `ct-agent wrap` only to reach a service whose provider holds a commercial licence | covered by the provider's licence (section 2.2); nothing else needed |
| embed the software or parts of it in a product you distribute or host for third parties | individual agreement; not covered by this document |

"Commercial activity" follows PolyForm Noncommercial: any purpose that is not a
permitted noncommercial purpose under that licence. A lawyer must check that the
two texts leave no gap and no overlap [open point 1].

## 1. Definitions

- **Licensor**: the copyright holder named in the Required Notice of `LICENSE`.
- **Software**: `ct-agent`, `ct-common` and the other components of the
  CADS-Tunnel and ct-agent repositories, in source and binary form, as far as
  they are needed to run ct-wrap.
- **Provider**: the legal entity that holds this licence.
- **Exposed Service**: one service made reachable with `expose` under one
  service name.
- **Member**: one holder of a grant for a channel of the Provider.
- **Order**: the document in which Licensor and Provider agree on scope, fee and
  term.

## 2. Grant

2.1 For the term and against payment of the fee, the Licensor grants the
Provider a non-exclusive, non-transferable right to install and run the
Software, in unmodified or modified form, to operate Exposed Services for the
Provider's own business and for the Provider's customers, within the scope of
the Order.

2.2 The Provider may allow its Members to install and run the Software as far
as needed to reach the Provider's Exposed Services. Members need no licence of
their own for that. The Provider answers for its Members' compliance with
section 4.

2.3 Modifications remain subject to this licence. The Provider is not obliged
to publish them. [Open point 2: grant-back of modifications to the Licensor,
yes or no.]

2.4 All rights not expressly granted remain with the Licensor.

## 3. Evaluation

A business may run the Software without fee for up to [60] days to evaluate it,
without productive data of third parties and without offering a service for
payment. Section 7 applies in full.

## 4. Restrictions

The Provider must not:

a. offer the Software itself, or a service whose main value is the Software, to
   third parties as a hosted or managed tunnel, relay or channel service;
b. sublicense, sell or rent the Software, apart from section 2.2;
c. remove or alter licence, copyright or security notices, including the
   licence notice printed by `ct-agent expose`;
d. make statements about the security of the Software that go beyond the
   commitments and non-commitments published in
   `docs/adr/0028-ct-wrap-pq-commitment.md`, in particular call a deployment
   "post-quantum secure" without naming the attacker and the conditions stated
   there;
e. use the Licensor's names or marks beyond a truthful statement that the
   Provider uses the Software.

## 5. Fee

5.1 The fee is set in the Order. [Open point 3: the metric. Candidates: per
Exposed Service and month; per active Member and month; a flat annual fee by
company size. Per Exposed Service is the simplest to verify.]

5.2 Reporting: the Provider reports the metric [quarterly] in text form. The
Software transmits no licence telemetry. [Open point 4: audit right, yes or no,
and how.]

5.3 Prices are net of taxes. [Open point 5: payment terms, late payment,
price changes.]

## 6. Updates and support

This licence covers the versions of the Software published during the term. It
includes no obligation to maintain, update or support the Software. Support and
service levels are agreed separately. [Open point 6: whether security fixes
during the term are owed.]

## 7. No warranty; limits of the commitment

7.1 The Software's security properties are described in
`docs/adr/0027-hybrid-e2e-handshake.md`,
`docs/adr/0028-ct-wrap-pq-commitment.md` and `docs/security/threat-model.md`,
including the non-commitments N1 to N17. They describe the design. They are not
a guarantee, a warranted characteristic or an assurance of fitness for a
particular purpose.

7.2 In particular the Provider acknowledges: the handshake is a design of the
Licensor that has been proved in a symbolic model and has not been reviewed by
an external cryptographer (N13); the legs between application and agent and
between agent and service are not protected by the Software (N7); connections
reach the Exposed Service from the agent's address (N8); revocation depends on
the availability of the control plane (N4).

7.3 [Open point 7: warranty and liability clause under the governing law. The
PolyForm text excludes both "as far as the law allows"; for a paid licence under
German law an exclusion to that extent is not available, in particular for
intent, gross negligence, injury to life, body or health, and under the Product
Liability Act. Liability cap, if any. To be drafted by the lawyer.]

## 8. Term and termination

8.1 The term is set in the Order. [Open point 8: renewal and notice periods.]

8.2 Either party may terminate for cause, in particular if the other party
breaches a material obligation and does not remedy the breach within [30] days
of notice.

8.3 When the licence ends, the Provider stops the commercial operation of the
Software within [30] days. Rights under the PolyForm Noncommercial License are
unaffected as far as its conditions are met.

## 9. Compliance and export

The Software contains cryptography. The Provider is responsible for complying
with the export, import and usage rules that apply to it. [Open point 9:
classification under the EU Dual-Use Regulation and whether the public
availability of the source changes it.]

## 10. General

10.1 [Open point 10: governing law and venue.]

10.2 [Open point 11: data protection. The Licensor processes no personal data
of the Provider's Members through this licence. If the Provider also uses an
edge or control plane operated by the Licensor, that is a separate service with
its own terms and data-processing agreement.]

10.3 Changes and side agreements need text form. If a provision is invalid, the
rest stands.

## Open points for the lawyer, in one list

1. Boundary to PolyForm Noncommercial: no gap, no overlap; whether "commercial
   activity" needs a definition of its own.
2. Grant-back of modifications.
3. Fee metric.
4. Audit right.
5. Payment terms and price changes.
6. Security fixes during the term.
7. Warranty and liability under the governing law.
8. Term, renewal, notice.
9. Export classification.
10. Governing law and venue.
11. Data protection, and the relation to hosted edge and control-plane
    services.
12. Third-party licences of the dependencies added for ct-wrap
    (`libcrux-ml-kem` and `libcrux-ml-dsa` are Apache-2.0 only): attribution in
    binaries and compatibility with both licences of this software.
13. Whether contributions by others exist in either repository that would need
    a contributor agreement before the Licensor can license commercially.
14. Whether the licence notice in `ct-agent expose --help` and at start is
    enforceable as section 4c assumes.
