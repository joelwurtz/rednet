//! Durability scenarios: the central invariant of `docs/design.md` §13.

use rednet_core::redundancy::{RedundancyPolicy, Scheme};
use rednet_node::Event;
use rednet_sim::{PutError, Sim};

fn photo(n: u8) -> Vec<u8> {
    (0..20_000u32)
        .map(|i| i.to_le_bytes()[0].wrapping_mul(31).wrapping_add(n))
        .collect()
}

fn registry(seed: u64, nodes: usize) -> (Sim, Vec<rednet_core::placement::NodeId>) {
    let mut sim = Sim::new(seed, RedundancyPolicy::default());
    let ids = sim.add_nodes(nodes);
    sim.warm_up();
    (sim, ids)
}

#[test]
fn uploaded_object_is_durable_and_readable_back() {
    let (mut sim, nodes) = registry(1, 10);

    let object = sim.put(nodes[0], &photo(1));

    assert!(sim.fully_healthy(object));
    assert_eq!(
        sim.scheme(object),
        Some(Scheme::ErasureCoding { data: 7, total: 10 })
    );
    assert_eq!(sim.get(nodes[0], object), Some(photo(1)));
}

#[test]
fn object_survives_as_many_simultaneous_crashes_as_tolerated() {
    let (mut sim, nodes) = registry(2, 10);
    let object = sim.put(nodes[0], &photo(2));

    for node in sim
        .holders(object)
        .into_iter()
        .filter(|n| *n != nodes[0])
        .take(3)
    {
        sim.crash(node);
    }

    assert!(sim.readable(object), "seed {}", sim.seed());
    assert_eq!(sim.get(nodes[0], object), Some(photo(2)));
}

#[test]
fn dead_nodes_are_replaced_so_later_failures_are_survived_too() {
    let (mut sim, nodes) = registry(3, 10);
    let client = nodes[0];
    let objects: Vec<_> = (0..5).map(|i| sim.put(client, &photo(i))).collect();

    // Three nodes die for good, then repair has time to run.
    for node in &nodes[1..4] {
        sim.crash(*node);
    }
    sim.run_for(120_000);
    for object in &objects {
        assert!(
            sim.fully_healthy(*object),
            "seed {}: not repaired",
            sim.seed()
        );
    }

    // Two more die: with 7 nodes left the policy tolerates 3 losses.
    for node in &nodes[4..6] {
        sim.crash(*node);
    }
    for object in &objects {
        assert!(sim.readable(*object), "seed {}: data lost", sim.seed());
        assert!(sim.get(client, *object).is_some());
    }
}

#[test]
fn short_outage_does_not_trigger_repair() {
    let (mut sim, nodes) = registry(4, 10);
    let object = sim.put(nodes[0], &photo(4));
    let holder = sim.holders(object)[1];

    sim.crash(holder);
    sim.run_for(20_000); // absent, not dead
    sim.restart(holder);
    sim.run_for(20_000);

    assert!(
        !sim.events()
            .iter()
            .any(|(_, e)| matches!(e, Event::Repaired { .. } | Event::Reencoded { .. })),
        "an absent node must not be repaired"
    );
    assert!(sim.fully_healthy(object));
}

#[test]
fn wiped_disk_is_detected_by_audits_and_repaired() {
    let (mut sim, nodes) = registry(5, 8);
    let object = sim.put(nodes[0], &photo(5));
    let victim = sim.holders(object)[2];

    sim.wipe(victim);
    sim.run_for(60_000);

    assert!(sim.fully_healthy(object), "seed {}", sim.seed());
}

#[test]
fn corrupted_fragments_are_detected_and_repaired() {
    let (mut sim, nodes) = registry(6, 8);
    let object = sim.put(nodes[0], &photo(6));
    let holders = sim.holders(object);

    sim.corrupt(holders[1], object);
    sim.corrupt(holders[3], object);
    sim.run_for(60_000);

    assert!(
        sim.events()
            .iter()
            .any(|(_, e)| matches!(e, Event::AuditFailed { .. })),
        "audits should catch corruption"
    );
    assert!(sim.fully_healthy(object), "seed {}", sim.seed());
}

#[test]
fn cheating_node_is_caught_and_its_fragments_rebuilt_elsewhere() {
    let (mut sim, nodes) = registry(7, 8);
    let cheater = nodes[5];
    sim.make_cheater(cheater);

    let object = sim.put(nodes[0], &photo(7));
    sim.run_for(60_000);

    assert!(sim.fully_healthy(object), "seed {}", sim.seed());
    assert!(
        !sim.holders(object).contains(&cheater),
        "cheater still trusted"
    );
}

#[test]
fn losing_a_whole_house_does_not_lose_data() {
    let mut sim = Sim::new(8, RedundancyPolicy::default());
    let dupont: Vec<_> = (0..3).map(|_| sim.add_node("dupont", true)).collect();
    let others = sim.add_nodes(7);
    sim.warm_up();
    let objects: Vec<_> = (0..10).map(|i| sim.put(others[0], &photo(i))).collect();

    for node in &dupont {
        sim.crash(*node);
    }

    for object in objects {
        assert!(sim.readable(object), "seed {}", sim.seed());
    }
}

#[test]
fn small_registry_replicates_and_reencodes_when_it_grows() {
    let (mut sim, nodes) = registry(9, 3);
    let object = sim.put(nodes[0], &photo(9));
    assert_eq!(sim.scheme(object), Some(Scheme::Replication { copies: 3 }));

    sim.add_nodes(5);
    sim.run_for(60_000);

    assert_eq!(
        sim.scheme(object),
        Some(Scheme::ErasureCoding { data: 5, total: 8 })
    );
    assert!(sim.fully_healthy(object), "seed {}", sim.seed());
    assert_eq!(sim.get(nodes[0], object), Some(photo(9)));
}

#[test]
fn owner_offline_during_repair_still_finds_its_object() {
    let (mut sim, nodes) = registry(10, 10);
    let client = sim.add_node("laptop", false);
    sim.warm_up();
    let object = sim.put(client, &photo(10));

    sim.crash(client);
    for node in sim.holders(object).into_iter().take(2) {
        sim.crash(node);
    }
    sim.run_for(120_000);
    sim.restart(client);
    sim.run_for(2_000);

    assert_eq!(sim.get(client, object), Some(photo(10)));
    let _ = nodes;
}

#[test]
fn intermittent_clients_never_hold_fragments() {
    let (mut sim, _) = registry(11, 6);
    let laptop = sim.add_node("laptop", false);
    sim.warm_up();

    let object = sim.put(laptop, &photo(11));

    assert!(!sim.holders(object).contains(&laptop));
    assert_eq!(sim.used_bytes(laptop), 0);
}

/// Randomised failure schedules that stay within the policy: at most the
/// tolerated number of nodes are down at once, and repair gets time between
/// waves. No object may ever become unreadable.
#[test]
fn random_failures_within_the_threshold_never_lose_data() {
    for seed in 100..106 {
        let (mut sim, nodes) = registry(seed, 12);
        let client = nodes[0];
        let objects: Vec<_> = (0..4).map(|i| sim.put(client, &photo(i))).collect();
        let mut down = Vec::new();

        for _wave in 0..4 {
            // Bring back some nodes, crash others (never the client).
            if !down.is_empty() && sim.below(2) == 0 {
                let back = down.remove(0);
                sim.restart(back);
            }
            let crashes = 1 + sim.below(2);
            for _ in 0..crashes {
                let candidate = nodes[1 + usize::try_from(sim.below(11)).expect("small")];
                if !down.contains(&candidate) && down.len() < 3 {
                    sim.crash(candidate);
                    down.push(candidate);
                }
            }
            for object in &objects {
                assert!(
                    sim.readable(*object),
                    "seed {seed}: object lost after a wave"
                );
            }
            sim.run_for(150_000);
            // Nodes down for good are now dead and replaced.
            for object in &objects {
                assert!(
                    sim.fully_healthy(*object),
                    "seed {seed}: not repaired after a wave"
                );
            }
            // Dead nodes stay dead; start counting the next wave afresh.
            down.clear();
        }
        for object in &objects {
            assert!(
                sim.get(client, *object).is_some(),
                "seed {seed}: unreadable at the end"
            );
        }
    }
}

#[test]
fn upload_beyond_the_quota_is_refused() {
    let (mut sim, nodes) = registry(12, 8);
    let client = nodes[0];
    // Each photo costs about 20 kB × 8/5 = 32 kB of fragments.
    sim.set_quotas(&[(client, 70_000)]);

    // Usage reports travel with heartbeats: let them circulate between uploads.
    assert!(sim.try_put(client, &photo(1)).is_ok());
    sim.run_for(3_000);
    assert!(sim.try_put(client, &photo(2)).is_ok());
    sim.run_for(3_000);
    let third = sim.try_put(client, &photo(3));

    assert!(matches!(third, Err(PutError::QuotaExceeded)), "{third:?}");
}

#[test]
fn member_without_quota_cannot_store_anything() {
    let (mut sim, nodes) = registry(13, 6);
    sim.set_quotas(&[(nodes[0], 1 << 30)]);

    let result = sim.try_put(nodes[1], &photo(1));
    assert!(matches!(result, Err(PutError::QuotaExceeded)), "{result:?}");
}

#[test]
fn rarely_online_node_is_demoted_and_its_fragments_moved() {
    let (mut sim, nodes) = registry(14, 8);
    let object = sim.put(nodes[0], &photo(14));
    let flaky = sim
        .holders(object)
        .into_iter()
        .find(|n| *n != nodes[0])
        .expect("holder");

    // Online one third of the time: never dead, but far below 90 % uptime.
    for _ in 0..40 {
        sim.crash(flaky);
        sim.run_for(6_000);
        sim.restart(flaky);
        sim.run_for(3_000);
    }

    assert!(sim.uptime(nodes[0], flaky).is_some_and(|u| u < 90));
    assert!(
        !sim.holders(object).contains(&flaky),
        "flaky node still holds fragments"
    );
    assert!(sim.fully_healthy(object), "seed {}", sim.seed());
}

#[test]
fn a_leaving_member_s_fragments_move_before_they_go() {
    let (mut sim, nodes) = registry(15, 8);
    let objects: Vec<_> = (0..4).map(|i| sim.put(nodes[0], &photo(i))).collect();
    let leaving = nodes[3];

    sim.set_reliable(leaving, false);
    sim.run_for(60_000);

    for object in &objects {
        assert!(
            !sim.holders(*object).contains(&leaving),
            "seed {}: still holds fragments",
            sim.seed()
        );
        assert!(sim.fully_healthy(*object));
    }
    assert_eq!(sim.used_bytes(leaving), 0);
}

#[test]
fn reducing_a_node_s_capacity_moves_its_excess_elsewhere() {
    let (mut sim, nodes) = registry(16, 8);
    let objects: Vec<_> = (0..6).map(|i| sim.put(nodes[0], &photo(i))).collect();
    let shrinking = nodes[4];
    let before = sim.used_bytes(shrinking);
    assert!(before > 0);

    sim.set_capacity(shrinking, before / 3);
    sim.run_for(90_000);

    assert!(
        sim.used_bytes(shrinking) <= before / 3,
        "{} > {}",
        sim.used_bytes(shrinking),
        before / 3
    );
    for object in objects {
        assert!(sim.fully_healthy(object), "seed {}", sim.seed());
    }
}

#[test]
fn announced_absence_does_not_trigger_repair() {
    let (mut sim, nodes) = registry(30, 10);
    let object = sim.put(nodes[0], &photo(30));
    let away = sim.holders(object)[1];

    // Away five times longer than the delay after which a node is dead.
    let until = sim.now() + 300_000;
    sim.set_away(away, until);
    sim.crash(away);
    sim.run_for(250_000);
    sim.restart(away);
    sim.run_for(30_000);

    assert!(
        !sim.events()
            .iter()
            .any(|(_, e)| matches!(e, Event::Repaired { .. } | Event::Reencoded { .. })),
        "seed {}: an announced absence must not be repaired",
        sim.seed()
    );
    assert!(sim.fully_healthy(object), "seed {}", sim.seed());
}

#[test]
fn failures_during_an_absence_are_still_survived_and_repaired() {
    let (mut sim, nodes) = registry(31, 10);
    let client = nodes[0];
    let objects: Vec<_> = (0..4).map(|i| sim.put(client, &photo(i))).collect();
    let holders: Vec<_> = sim
        .holders(objects[0])
        .into_iter()
        .filter(|n| *n != client)
        .collect();

    // One holder is away; two others die for good meanwhile.
    sim.set_away(holders[0], sim.now() + 10_000_000);
    sim.crash(holders[0]);
    sim.crash(holders[1]);
    sim.crash(holders[2]);
    sim.run_for(200_000);
    for object in &objects {
        assert!(sim.readable(*object), "seed {}: data lost", sim.seed());
        assert_eq!(sim.get(client, *object).map(|_| ()), Some(()));
    }

    // The dead were replaced: one more permanent failure is survived.
    let more = sim
        .holders(objects[0])
        .into_iter()
        .find(|n| *n != client && !holders[..3].contains(n))
        .expect("holder");
    sim.crash(more);
    for object in &objects {
        assert!(sim.readable(*object), "seed {}: data lost", sim.seed());
    }
}

#[test]
fn a_node_that_does_not_come_back_is_replaced_after_its_absence() {
    let (mut sim, nodes) = registry(32, 10);
    let object = sim.put(nodes[0], &photo(32));
    let away = sim.holders(object)[1];

    let until = sim.now() + 100_000;
    sim.set_away(away, until);
    sim.crash(away);
    sim.run_for(130_000); // back for 30 s, not yet dead
    assert!(sim.holders(object).contains(&away));
    sim.run_for(120_000); // now dead: replaced

    assert!(!sim.holders(object).contains(&away), "seed {}", sim.seed());
    assert!(sim.fully_healthy(object), "seed {}", sim.seed());
}

#[test]
fn an_absence_does_not_lower_measured_uptime() {
    let (mut sim, nodes) = registry(33, 8);
    let away = nodes[3];
    sim.run_for(300_000);

    sim.set_away(away, sim.now() + 250_000);
    sim.crash(away);
    sim.run_for(250_000);
    sim.restart(away);
    sim.run_for(30_000);

    assert!(
        sim.uptime(nodes[0], away).is_some_and(|u| u >= 90),
        "seed {}: uptime {:?}",
        sim.seed(),
        sim.uptime(nodes[0], away)
    );
}

#[test]
fn a_slow_link_delays_an_upload_but_does_not_fail_it() {
    // Two nodes: there is no other place for the fragments. The link to the
    // second one crawls (a rate-limited relay): transfers take more than
    // twice the request timeout, but the node still answers probes.
    let (mut sim, nodes) = registry(40, 2);
    sim.set_slow(nodes[1], 8_000);

    let object = sim
        .try_put_within(nodes[0], &photo(40), 300_000)
        .unwrap_or_else(|e| panic!("seed {}: upload failed on a slow link: {e:?}", sim.seed()));

    assert!(sim.fully_healthy(object), "seed {}", sim.seed());
}
