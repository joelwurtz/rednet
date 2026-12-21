//! Mutable records (directory heads) and object release.

use std::collections::BTreeMap;

use rednet_core::record::{Record, WriteKey};
use rednet_core::redundancy::RedundancyPolicy;
use rednet_sim::Sim;

fn clock(entries: &[(u8, u64)]) -> BTreeMap<[u8; 32], u64> {
    entries.iter().map(|(d, n)| ([*d; 32], *n)).collect()
}

fn registry(seed: u64, nodes: usize) -> (Sim, Vec<rednet_core::placement::NodeId>) {
    let mut sim = Sim::new(seed, RedundancyPolicy::default());
    let ids = sim.add_nodes(nodes);
    sim.warm_up();
    (sim, ids)
}

#[test]
fn record_is_readable_from_another_node() {
    let (mut sim, nodes) = registry(20, 8);
    let key = WriteKey::from_bytes([1; 32]);
    let record = Record::sign(&key, clock(&[(1, 1)]), b"root directory".to_vec());

    assert!(sim.put_record(nodes[0], record.clone()));

    assert_eq!(sim.get_records(nodes[5], key.record_id()), vec![record]);
}

#[test]
fn newer_version_replaces_the_old_one() {
    let (mut sim, nodes) = registry(21, 8);
    let key = WriteKey::from_bytes([1; 32]);
    sim.put_record(
        nodes[0],
        Record::sign(&key, clock(&[(1, 1)]), b"v1".to_vec()),
    );
    let v2 = Record::sign(&key, clock(&[(1, 2)]), b"v2".to_vec());

    sim.put_record(nodes[0], v2.clone());

    assert_eq!(sim.get_records(nodes[3], key.record_id()), vec![v2]);
}

#[test]
fn concurrent_versions_are_both_kept_for_the_reader_to_merge() {
    let (mut sim, nodes) = registry(22, 8);
    let key = WriteKey::from_bytes([1; 32]);
    let laptop = Record::sign(&key, clock(&[(1, 1), (2, 1)]), b"laptop".to_vec());
    let desktop = Record::sign(&key, clock(&[(1, 2)]), b"desktop".to_vec());

    sim.put_record(nodes[0], laptop.clone());
    sim.put_record(nodes[1], desktop.clone());

    let got = sim.get_records(nodes[2], key.record_id());
    assert_eq!(got.len(), 2);
    assert!(got.contains(&laptop) && got.contains(&desktop));
}

#[test]
fn record_survives_holder_crashes() {
    let (mut sim, nodes) = registry(23, 10);
    let key = WriteKey::from_bytes([1; 32]);
    let record = Record::sign(&key, clock(&[(1, 1)]), b"dir".to_vec());
    sim.put_record(nodes[0], record.clone());

    // Two of its five holders disappear.
    let mut crashed = 0;
    for node in &nodes[1..] {
        if crashed < 2 && sim.holds_record(*node, key.record_id()) {
            sim.crash(*node);
            crashed += 1;
        }
    }

    assert_eq!(sim.get_records(nodes[0], key.record_id()), vec![record]);
}

#[test]
fn released_object_is_deleted_only_after_the_minimum_retention() {
    let (mut sim, nodes) = registry(24, 6);
    let object = sim.put(nodes[0], &[7; 5000]);

    sim.release(nodes[0], object);
    sim.run_for(5_000);
    assert!(sim.readable(object), "deleted before the retention elapsed");

    sim.remember_again(nodes[0], object);
    sim.run_for(60_000);
    sim.release(nodes[0], object);
    sim.run_for(5_000);
    assert!(!sim.readable(object), "still stored after release");
}

#[test]
fn only_the_owner_can_release_an_object() {
    let (mut sim, nodes) = registry(25, 6);
    let object = sim.put(nodes[0], &[7; 5000]);
    sim.run_for(70_000);

    sim.forge_release(nodes[1], object);
    sim.run_for(5_000);

    assert!(sim.readable(object));
}

#[test]
fn the_master_key_allows_deleting_before_the_retention() {
    let (mut sim, nodes) = registry(26, 6);
    let master = [0x33; 32];
    let owner = rednet_core::purge::public_of(&master);
    sim.set_owner(nodes[0], owner);
    let object = sim.put(nodes[0], &[9; 5000]);

    // A proof signed by another key is ignored.
    sim.release_early(
        nodes[0],
        object,
        rednet_core::purge::sign(&[0x44; 32], rednet_sim::REGISTRY, object),
    );
    sim.run_for(5_000);
    assert!(sim.readable(object));

    sim.remember_again(nodes[0], object);
    sim.release_early(
        nodes[0],
        object,
        rednet_core::purge::sign(&master, rednet_sim::REGISTRY, object),
    );
    sim.run_for(5_000);
    assert!(!sim.readable(object), "early purge refused");
}
