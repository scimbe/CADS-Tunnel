//! `slices_root`: the one definition of what a revision commits to for its sealed slices.

mod support;
use ct_topology::revision::{slices_root, DuplicateSlot};
use support::golden::{check, hex};

fn a() -> ([u8; 32], Vec<u8>) {
    ([0x0A; 32], b"sealed object a".to_vec())
}
fn b() -> ([u8; 32], Vec<u8>) {
    ([0x0B; 32], b"sealed object b".to_vec())
}

#[test]
fn no_slices_give_zero_and_nothing_else_does() {
    assert_eq!(slices_root::<Vec<u8>>(&[]).unwrap(), [0; 32]);
    assert_ne!(slices_root(&[([0; 32], Vec::<u8>::new())]).unwrap(), [0; 32], "an empty object at the zero place is still a slice");
}

#[test]
fn the_order_the_slices_come_in_does_not_matter() {
    assert_eq!(slices_root(&[a(), b()]).unwrap(), slices_root(&[b(), a()]).unwrap());
}

#[test]
fn every_part_is_committed_to() {
    let base = slices_root(&[a(), b()]).unwrap();
    let mut changed = b();
    changed.1[0] ^= 1;
    assert_ne!(base, slices_root(&[a(), changed]).unwrap(), "one bit of an object");
    assert_ne!(base, slices_root(&[a()]).unwrap(), "one slice missing");
    assert_ne!(base, slices_root(&[a(), b(), ([0x0C; 32], vec![])]).unwrap(), "one slice more");
    assert_ne!(base, slices_root(&[(a().0, b().1), (b().0, a().1)]).unwrap(), "objects swapped between places");
    assert_ne!(base, slices_root(&[(a().0, a().1), ([0x0D; 32], b().1)]).unwrap(), "a place renamed");
}

#[test]
fn bytes_cannot_move_between_neighbours() {
    // Without length framing, a longer first object and a shorter second one could give the same
    // input to the hash.
    let x = slices_root(&[([1; 32], b"ab".to_vec()), ([2; 32], b"c".to_vec())]).unwrap();
    let y = slices_root(&[([1; 32], b"a".to_vec()), ([2; 32], b"bc".to_vec())]).unwrap();
    assert_ne!(x, y);
}

#[test]
fn a_place_listed_twice_gets_refused() {
    let (slot, bytes) = a();
    assert_eq!(slices_root(&[(slot, bytes.clone()), (slot, bytes.clone())]), Err(DuplicateSlot(slot)));
    assert_eq!(slices_root(&[(slot, bytes), b(), (slot, b"other".to_vec())]), Err(DuplicateSlot(slot)), "also when the copies differ and are apart");
}

#[test]
fn golden_roots() {
    let out = format!(
        "empty {}\none {}\ntwo {}\n",
        hex(&slices_root::<Vec<u8>>(&[]).unwrap()),
        hex(&slices_root(&[a()]).unwrap()),
        hex(&slices_root(&[a(), b()]).unwrap()),
    );
    check("slices.root.txt", &out);
}
