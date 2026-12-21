//! #928: a co-signed receipt from convene 1 must not pay out convene 2's hold.
//!
//! Uses only API that exists both before and after the fix, so the same file can be run against
//! the pre-fix tree to show the replay succeeding there.

use ct_common::channel::{CapacityKind, CapacityOffer, ServiceType, UsageReceipt};
use ct_common::pipeline::{holds_for_convened, PipelineSpec, RequiredRole, SelectionPolicy};
use ct_common::settlement::Escrow;
use ed25519_dalek::SigningKey;
use std::collections::BTreeMap;

#[test]
fn receipt_from_convene_1_does_not_release_convene_2_928() {
    let spec = PipelineSpec {
        id: "flappy".into(),
        roles: vec![RequiredRole { service: ServiceType::TextGeneration, units: 1, tag: "physics".into(), selection_policy: None }],
        operator_pubkey_hex: None,
        selection_policy: SelectionPolicy::LowestFloor,
    };
    let provider_key = SigningKey::from_bytes(&[1; 32]);
    let buyer_key = SigningKey::from_bytes(&[9; 32]);
    let buyer = buyer_key.verifying_key().to_bytes();
    let provider = provider_key.verifying_key().to_bytes();
    let offer = CapacityOffer::sign_new_with_services(
        &provider_key, CapacityKind::CloudApiQuota, vec!["m".into()], 20, 40, "cur".into(), 0, 1000,
        vec![ServiceType::TextGeneration],
    );

    let mut escrow = Escrow::new(BTreeMap::from([(buyer, 1000)]));

    // Convene 1: lock, deliver, co-signed receipt, provider paid. Legitimate.
    let a1 = spec.convene(std::slice::from_ref(&offer), 100).expect("convene 1 clears");
    let h1 = holds_for_convened("flappy", &a1, &buyer_key, 0, 500);
    escrow.lock(&h1[0], 0).expect("hold 1 locks");
    let receipt1 = UsageReceipt::co_sign(
        &provider_key, &buyer_key, CapacityKind::CloudApiQuota, "m".into(), 1, h1[0].match_ref, 200,
    );
    escrow.release(&receipt1).expect("receipt 1 pays convene 1");
    assert_eq!(escrow.balance(&provider), 40);

    // Convene 2: same pipeline, same winner, same terms. The buyer's next escrow nonce is 1.
    let a2 = spec.convene(std::slice::from_ref(&offer), 100).expect("convene 2 clears");
    let h2 = holds_for_convened("flappy", &a2, &buyer_key, 1, 900);
    escrow.lock(&h2[0], 0).expect("hold 2 locks");

    // The provider delivers nothing for convene 2 and replays receipt 1 instead.
    let paid_without_delivery = escrow.release(&receipt1);
    assert!(paid_without_delivery.is_err(), "replayed receipt 1 must not release hold 2, got {paid_without_delivery:?}");
    assert_eq!(escrow.balance(&provider), 40, "provider got paid only for convene 1");
    assert_eq!(escrow.held_amount(&h2[0].match_ref), 40, "hold 2 is still held for the buyer");
}
