//! Quota scenarios (`docs/design.md` §6.6): quotas and usage are raw bytes
//! (every fragment counts), users see them in useful bytes (× k/n).

use rednet_core::redundancy::RedundancyPolicy;
use rednet_registry::actions::genesis;
use rednet_registry::identity::{DeviceKey, MasterSecret};
use rednet_registry::log::OpLog;
use rednet_registry::op::{Body, Params};
use rednet_sim::{PutError, Sim};

const PHOTO: usize = 20_000;

fn photo(n: u8) -> Vec<u8> {
    (0..PHOTO)
        .map(|i| u8::try_from(i % 251).expect("small").wrapping_mul(31) ^ n)
        .collect()
}

/// Quota the registry gives a member whose only storage node offers
/// `capacity_bytes`.
fn registry_quota(capacity_bytes: u64) -> u64 {
    const T0: u64 = 1_800_000_000_000;
    let master = MasterSecret::from_bytes([1; 32]);
    let device = DeviceKey::from_bytes([2; 32]);
    let mut log = OpLog::create(
        genesis(
            "famille",
            &master,
            "Alice",
            &device,
            "NAS",
            Params::default(),
            T0,
        ),
        T0,
    );
    log.append(
        &device,
        T0 + 1,
        Body::RegisterNode {
            device: device.id(),
            domain: "maison".into(),
            capacity_bytes,
        },
    );
    log.state(T0 + 2)
        .expect("state")
        .quota(master.user_id(), |_| true)
}

/// Uploads distinct photos from `client` until one is refused; returns how
/// many were accepted and why the last one failed.
fn fill(sim: &mut Sim, client: rednet_core::placement::NodeId) -> (usize, PutError) {
    for n in 0..=u8::MAX {
        match sim.try_put(client, &photo(n)) {
            Ok(_) => sim.run_for(3_000), // usage reports travel with heartbeats
            Err(e) => return (usize::from(n), e),
        }
    }
    panic!("seed {}: never refused", sim.seed());
}

#[test]
fn quota_of_raw_space_lets_the_user_store_its_useful_share() {
    let mut sim = Sim::new(40, RedundancyPolicy::default());
    let nodes = sim.add_nodes(6);
    sim.warm_up();
    let client = nodes[0];
    // The member gives one node of 200 kB: their quota is that raw space;
    // six nodes tolerating two losses keep 4/6 of it useful.
    let quota = registry_quota(200_000);
    assert_eq!(quota, 200_000);
    sim.set_quotas(&[(client, quota)]);
    let plan = sim.plan(client).expect("plan");
    let useful_quota = plan.usable_bytes(quota);
    assert_eq!(useful_quota, 133_333);

    let (stored, refusal) = fill(&mut sim, client);

    assert!(
        matches!(refusal, PutError::QuotaExceeded),
        "seed {}: {refusal:?}",
        sim.seed()
    );
    // Refused at the raw threshold: the useful bytes stored reach the
    // useful quota, to within one object (applying k/n to the quota as
    // well as counting every fragment would stop at 4/6 of that: 4 photos).
    let useful = (stored * PHOTO) as u64;
    assert!(
        useful <= useful_quota && useful + PHOTO as u64 + 1_000 > useful_quota,
        "seed {}: {stored} photos stored for a useful quota of {useful_quota}",
        sim.seed()
    );
    // What the user sees as used is the data they stored, not every copy.
    let raw = sim.usage(nodes[3], client);
    assert!(raw <= quota, "seed {}: {raw} > {quota}", sim.seed());
    let shown = plan.usable_bytes(raw);
    assert!(
        shown >= useful && shown < useful + stored as u64 * 64,
        "seed {}: shows {shown} used for {useful} bytes stored",
        sim.seed()
    );
}
