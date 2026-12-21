//! Registry scenarios: membership, governance, revocation and sync.

use rednet_core::object::RegistryId;
use rednet_registry::actions::{InviteSecret, genesis, revoke_device, verification_code};
use rednet_registry::identity::{DeviceKey, MasterSecret, UserId};
use rednet_registry::log::{OpLog, SyncMessage};
use rednet_registry::op::{Body, Params, Role};
use rednet_registry::state::{Destructive, Status};

const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;
const T0: u64 = 1_800_000_000_000;

struct Person {
    master: MasterSecret,
    device: DeviceKey,
}

impl Person {
    fn new(seed: u8) -> Self {
        Self {
            master: MasterSecret::from_bytes([seed; 32]),
            device: DeviceKey::from_bytes([seed.wrapping_add(100); 32]),
        }
    }

    fn id(&self) -> UserId {
        self.master.user_id()
    }
}

fn founded() -> (OpLog, Person) {
    let alice = Person::new(1);
    let log = OpLog::create(
        genesis(
            "famille",
            &alice.master,
            "Alice",
            &alice.device,
            "NAS",
            Params::default(),
            T0,
        ),
        T0,
    );
    (log, alice)
}

fn registry_id(log: &OpLog) -> RegistryId {
    RegistryId::from_bytes(log.registry().expect("genesis"))
}

/// `admin` invites `person`, who joins.
fn invite(log: &mut OpLog, admin: &Person, person: &Person, role: Role, confirm: bool, at: u64) {
    let secret = InviteSecret::generate();
    log.append(&admin.device, at, secret.invite(role, at + DAY, confirm));
    let body = secret.join(
        registry_id(log),
        &person.master,
        "member",
        &person.device,
        "PC",
    );
    log.append(&person.device, at + 1, body);
}

#[test]
fn founder_is_the_first_admin() {
    let (log, alice) = founded();

    let state = log.state(T0).expect("state");

    assert_eq!(state.name, "famille");
    assert!(state.is_admin(alice.id()));
    assert!(state.has_single_admin());
}

#[test]
fn invited_member_joins_with_the_invited_role() {
    let (mut log, alice) = founded();
    let bob = Person::new(2);

    invite(&mut log, &alice, &bob, Role::User, false, T0 + 10);

    let state = log.state(T0 + 20).expect("state");
    assert_eq!(state.members[&bob.id()].status, Status::Active);
    assert_eq!(state.members[&bob.id()].role, Role::User);
}

#[test]
fn invitation_is_single_use() {
    let (mut log, alice) = founded();
    let (bob, carol) = (Person::new(2), Person::new(3));
    let secret = InviteSecret::generate();
    log.append(
        &alice.device,
        T0 + 10,
        secret.invite(Role::User, T0 + DAY, false),
    );
    let id = registry_id(&log);

    log.append(
        &bob.device,
        T0 + 11,
        secret.join(id, &bob.master, "Bob", &bob.device, "PC"),
    );
    log.append(
        &carol.device,
        T0 + 12,
        secret.join(id, &carol.master, "Carol", &carol.device, "PC"),
    );

    let state = log.state(T0 + 20).expect("state");
    assert!(state.members.contains_key(&bob.id()));
    assert!(!state.members.contains_key(&carol.id()));
}

#[test]
fn expired_invitation_is_refused() {
    let (mut log, alice) = founded();
    let bob = Person::new(2);
    let secret = InviteSecret::generate();
    log.append(
        &alice.device,
        T0,
        secret.invite(Role::User, T0 + HOUR, false),
    );

    let body = secret.join(registry_id(&log), &bob.master, "Bob", &bob.device, "PC");
    log.append(&bob.device, T0 + 2 * HOUR, body);

    assert!(
        !log.state(T0 + 3 * HOUR)
            .expect("state")
            .members
            .contains_key(&bob.id())
    );
}

#[test]
fn joining_without_the_invitation_secret_fails() {
    let (mut log, alice) = founded();
    let mallory = Person::new(9);
    let real = InviteSecret::generate();
    log.append(&alice.device, T0, real.invite(Role::Admin, T0 + DAY, false));

    // Mallory saw the public invitation in the log but not the secret.
    let forged = InviteSecret::generate();
    let mut body = forged.join(
        registry_id(&log),
        &mallory.master,
        "M",
        &mallory.device,
        "PC",
    );
    if let Body::Join { invite, .. } = &mut body {
        *invite = real.public();
    }
    log.append(&mallory.device, T0 + 1, body);

    assert!(
        !log.state(T0 + 10)
            .expect("state")
            .members
            .contains_key(&mallory.id())
    );
}

#[test]
fn confirmation_is_required_when_asked_and_codes_match_on_both_sides() {
    let (mut log, alice) = founded();
    let bob = Person::new(2);
    let secret = InviteSecret::generate();
    log.append(&alice.device, T0, secret.invite(Role::User, T0 + DAY, true));
    let body = secret.join(registry_id(&log), &bob.master, "Bob", &bob.device, "PC");
    log.append(&bob.device, T0 + 1, body);
    assert_eq!(
        log.state(T0 + 2).expect("state").members[&bob.id()].status,
        Status::Pending
    );

    // Both screens show the same code, derived from public data.
    let on_bobs_screen = verification_code(secret.public(), bob.id());
    let on_alices_screen = verification_code(secret.public(), bob.id());
    assert_eq!(on_bobs_screen, on_alices_screen);
    assert!(on_bobs_screen < 1_000_000);
    log.append(&alice.device, T0 + 3, Body::Confirm { user: bob.id() });

    assert_eq!(
        log.state(T0 + 4).expect("state").members[&bob.id()].status,
        Status::Active
    );
}

#[test]
fn regular_users_cannot_invite() {
    let (mut log, alice) = founded();
    let (bob, carol) = (Person::new(2), Person::new(3));
    invite(&mut log, &alice, &bob, Role::User, false, T0);

    invite(&mut log, &bob, &carol, Role::User, false, T0 + 10);

    assert!(
        !log.state(T0 + 20)
            .expect("state")
            .members
            .contains_key(&carol.id())
    );
}

#[test]
fn exclusion_waits_for_the_opposition_delay() {
    let (mut log, alice) = founded();
    let bob = Person::new(2);
    invite(&mut log, &alice, &bob, Role::User, false, T0);

    log.append(&alice.device, T0 + 10, Body::Exclude { user: bob.id() });

    let soon = log.state(T0 + 71 * HOUR).expect("state");
    assert_eq!(soon.members[&bob.id()].status, Status::Active);
    assert!(
        soon.pending
            .values()
            .any(|p| p.action == Destructive::Exclude(bob.id()))
    );
    let later = log.state(T0 + 73 * HOUR).expect("state");
    assert!(matches!(
        later.members[&bob.id()].status,
        Status::Excluded { .. }
    ));
}

#[test]
fn another_admin_can_cancel_a_destructive_action() {
    let (mut log, alice) = founded();
    let (bob, carol) = (Person::new(2), Person::new(3));
    invite(&mut log, &alice, &bob, Role::Admin, false, T0);
    invite(&mut log, &alice, &carol, Role::User, false, T0 + 5);

    let exclusion = log.append(&alice.device, T0 + 10, Body::Exclude { user: carol.id() });
    log.append(
        &bob.device,
        T0 + HOUR,
        Body::Cancel {
            op: exclusion.hash(),
        },
    );

    let state = log.state(T0 + 100 * HOUR).expect("state");
    assert_eq!(state.members[&carol.id()].status, Status::Active);
}

#[test]
fn an_admin_cannot_cancel_their_own_action_to_hide_it() {
    let (mut log, alice) = founded();
    let bob = Person::new(2);
    invite(&mut log, &alice, &bob, Role::User, false, T0);
    let exclusion = log.append(&alice.device, T0 + 10, Body::Exclude { user: bob.id() });

    log.append(
        &alice.device,
        T0 + 20,
        Body::Cancel {
            op: exclusion.hash(),
        },
    );

    assert!(!log.state(T0 + 30).expect("state").pending.is_empty());
}

#[test]
fn backdated_destructive_action_still_waits_from_when_it_was_seen() {
    let (mut log, alice) = founded();
    let bob = Person::new(2);
    invite(&mut log, &alice, &bob, Role::User, false, T0);
    let seen_at = T0 + 100 * DAY;

    // Signed with a time far in the past, but received only now.
    let op = rednet_registry::op::Op {
        registry: log.registry(),
        parents: log.heads(),
        author: alice.device.id(),
        time: T0 + 1,
        body: Body::Exclude { user: bob.id() },
    }
    .sign(&alice.device);
    log.insert(op, seen_at);

    assert_eq!(
        log.state(seen_at + HOUR).expect("state").members[&bob.id()].status,
        Status::Active
    );
    assert!(matches!(
        log.state(seen_at + 73 * HOUR).expect("state").members[&bob.id()].status,
        Status::Excluded { .. }
    ));
}

#[test]
fn granting_admin_is_immediate_but_demoting_is_delayed() {
    let (mut log, alice) = founded();
    let bob = Person::new(2);
    invite(&mut log, &alice, &bob, Role::User, false, T0);

    log.append(
        &alice.device,
        T0 + 10,
        Body::SetRole {
            user: bob.id(),
            role: Role::Admin,
        },
    );
    assert!(log.state(T0 + 11).expect("state").is_admin(bob.id()));

    log.append(
        &alice.device,
        T0 + 20,
        Body::SetRole {
            user: bob.id(),
            role: Role::User,
        },
    );
    assert!(log.state(T0 + 30).expect("state").is_admin(bob.id()));
    assert!(!log.state(T0 + 80 * HOUR).expect("state").is_admin(bob.id()));
}

#[test]
fn weakening_settings_is_delayed_but_strengthening_is_immediate() {
    let (mut log, alice) = founded();

    let stronger = Params {
        retention_default_days: 60,
        ..Params::default()
    };
    log.append(&alice.device, T0 + 1, Body::SetParams(stronger.clone()));
    assert_eq!(log.state(T0 + 2).expect("state").params, stronger);

    let weaker = Params {
        retention_min_days: 1,
        ..stronger.clone()
    };
    log.append(&alice.device, T0 + 3, Body::SetParams(weaker.clone()));
    assert_eq!(log.state(T0 + 4).expect("state").params, stronger);
    assert_eq!(log.state(T0 + 73 * HOUR).expect("state").params, weaker);
}

#[test]
fn concurrent_operations_of_a_revoked_device_are_ignored() {
    let (mut log, alice) = founded();
    let bob = Person::new(2);
    invite(&mut log, &alice, &bob, Role::Admin, false, T0);
    let stolen = DeviceKey::from_bytes([77; 32]);
    let cert = bob.master.certify(stolen.id(), "laptop");
    log.append(&bob.device, T0 + 10, Body::CertifyDevice(cert));
    let id = registry_id(&log);

    // Two replicas diverge: the thief invites a friend while Bob revokes the laptop.
    let mut thief_side = log.clone();
    let accomplice = Person::new(66);
    invite(
        &mut thief_side,
        &Person {
            master: MasterSecret::from_bytes([2; 32]),
            device: stolen.clone(),
        },
        &accomplice,
        Role::Admin,
        false,
        T0 + 20,
    );
    log.append(
        &bob.device,
        T0 + 21,
        revoke_device(id, &bob.master, stolen.id()),
    );

    // Merge both sides.
    for op in thief_side.iter().cloned().collect::<Vec<_>>() {
        log.insert(op, T0 + 30);
    }

    let state = log.state(T0 + 40).expect("state");
    assert!(!state.members[&bob.id()].devices.contains_key(&stolen.id()));
    assert!(
        !state.members.contains_key(&accomplice.id()),
        "revocation must win"
    );
}

#[test]
fn operations_before_a_revocation_stay_valid() {
    let (mut log, alice) = founded();
    let bob = Person::new(2);
    let old_phone = DeviceKey::from_bytes([55; 32]);
    log.append(
        &alice.device,
        T0 + 1,
        Body::CertifyDevice(alice.master.certify(old_phone.id(), "phone")),
    );
    invite(
        &mut log,
        &Person {
            master: MasterSecret::from_bytes([1; 32]),
            device: old_phone.clone(),
        },
        &bob,
        Role::User,
        false,
        T0 + 2,
    );
    let id = registry_id(&log);

    log.append(
        &alice.device,
        T0 + 10,
        revoke_device(id, &alice.master, old_phone.id()),
    );

    assert!(
        log.state(T0 + 20)
            .expect("state")
            .members
            .contains_key(&bob.id())
    );
}

#[test]
fn revocation_requires_the_master_key() {
    let (mut log, alice) = founded();
    let bob = Person::new(2);
    invite(&mut log, &alice, &bob, Role::Admin, false, T0);
    let id = registry_id(&log);

    // Bob (an admin) tries to revoke Alice's device with his own master key.
    let mut body = revoke_device(id, &bob.master, alice.device.id());
    if let Body::RevokeDevice { user, .. } = &mut body {
        *user = alice.id();
    }
    log.append(&bob.device, T0 + 10, body);

    let state = log.state(T0 + 20).expect("state");
    assert!(
        state.members[&alice.id()]
            .devices
            .contains_key(&alice.device.id())
    );
}

#[test]
fn quota_counts_reliable_nodes_and_delegations() {
    let (mut log, alice) = founded();
    let mum = Person::new(2);
    invite(&mut log, &alice, &mum, Role::User, false, T0);
    log.append(
        &alice.device,
        T0 + 10,
        Body::RegisterNode {
            device: alice.device.id(),
            domain: "maison-alice".into(),
            capacity_bytes: 2_000_000_000_000,
        },
    );
    let gift = log.append(
        &alice.device,
        T0 + 11,
        Body::Delegate {
            to: mum.id(),
            bytes: 200_000_000_000,
        },
    );

    let state = log.state(T0 + 20).expect("state");
    let reliable = |_| true;
    assert_eq!(
        state.quota(alice.id(), reliable),
        2_000_000_000_000 - 200_000_000_000,
        "raw space: every copy counts against it, so no k/n factor here"
    );
    assert_eq!(state.quota(mum.id(), reliable), 200_000_000_000);
    assert_eq!(
        state.quota(alice.id(), |_| false),
        0,
        "unreliable nodes earn nothing"
    );

    log.append(
        &alice.device,
        T0 + 30,
        Body::RevokeDelegation {
            delegation: gift.hash(),
        },
    );
    assert_eq!(
        log.state(T0 + 40).expect("state").quota(mum.id(), reliable),
        0
    );
}

#[test]
fn nodes_must_belong_to_their_registrant() {
    let (mut log, alice) = founded();
    let bob = Person::new(2);
    invite(&mut log, &alice, &bob, Role::User, false, T0);

    log.append(
        &bob.device,
        T0 + 10,
        Body::RegisterNode {
            device: alice.device.id(),
            domain: "x".into(),
            capacity_bytes: 1,
        },
    );

    assert!(log.state(T0 + 20).expect("state").nodes.is_empty());
}

#[test]
fn departed_member_data_is_kept_before_it_can_be_purged() {
    let (mut log, alice) = founded();
    let bob = Person::new(2);
    invite(&mut log, &alice, &bob, Role::User, false, T0);
    log.append(&bob.device, T0 + 10, Body::Leave);

    let notice_over = T0 + 31 * DAY;
    assert!(matches!(
        log.state(notice_over).expect("state").members[&bob.id()].status,
        Status::Left { .. }
    ));

    log.append(&alice.device, notice_over, Body::Purge { user: bob.id() });
    assert!(
        log.state(notice_over + 100 * DAY).expect("state").members[&bob.id()]
            .status
            .keeps_data()
    );

    let allowed = T0 + 30 * DAY + 91 * DAY;
    log.append(&alice.device, allowed, Body::Purge { user: bob.id() });
    assert_eq!(
        log.state(allowed + 73 * HOUR).expect("state").members[&bob.id()].status,
        Status::Purged
    );
}

#[test]
fn every_change_is_in_the_audit_log() {
    let (mut log, alice) = founded();
    let bob = Person::new(2);
    invite(&mut log, &alice, &bob, Role::User, false, T0);

    let audit = log.state(T0 + 10).expect("state").audit;

    let lines: Vec<&str> = audit.iter().map(|a| a.what.as_str()).collect();
    assert_eq!(
        lines,
        [
            "registry \"famille\" created",
            "invitation created",
            "\"member\" joined"
        ]
    );
}

#[test]
fn two_replicas_converge_through_sync() {
    let (mut a, alice) = founded();
    let bob = Person::new(2);
    let mut b = OpLog::new();
    // Bootstrap b with the genesis only.
    let genesis_op = a.iter().next().cloned().expect("genesis");
    b.insert(genesis_op, T0);
    invite(&mut a, &alice, &bob, Role::Admin, false, T0);
    b.append(
        &alice.device,
        T0 + 5,
        Body::SetParams(Params {
            retention_default_days: 45,
            ..Params::default()
        }),
    );

    // Exchange messages until quiet.
    let mut to_b = vec![a.advertise()];
    let mut to_a = vec![b.advertise()];
    for _ in 0..10 {
        let replies_from_b: Vec<SyncMessage> =
            to_b.drain(..).flat_map(|m| b.sync(m, T0 + 100)).collect();
        let replies_from_a: Vec<SyncMessage> =
            to_a.drain(..).flat_map(|m| a.sync(m, T0 + 100)).collect();
        to_a = replies_from_b;
        to_b = replies_from_a;
    }

    assert_eq!(a.len(), b.len());
    assert_eq!(a.state(T0 + 200), b.state(T0 + 200));
}

#[test]
fn operations_survive_serialisation() {
    let (log, _) = founded();
    let op = log.iter().next().cloned().expect("genesis");

    let parsed = rednet_registry::op::SignedOp::from_bytes(&op.to_bytes()).expect("parse");

    assert_eq!(parsed, op);
    assert!(rednet_registry::op::SignedOp::from_bytes(&[9, 1, 2]).is_err());
}

#[test]
fn tampered_operation_is_not_inserted() {
    let (mut log, alice) = founded();
    let mut op = rednet_registry::op::Op {
        registry: log.registry(),
        parents: log.heads(),
        author: alice.device.id(),
        time: T0 + 1,
        body: Body::Leave,
    }
    .sign(&alice.device);
    op.op.time += 1;

    assert!(!log.insert(op, T0 + 2));
}

#[test]
fn a_new_device_certifies_itself_with_the_master_key() {
    let (mut log, alice) = founded();
    let laptop = DeviceKey::from_bytes([42; 32]);

    log.append(
        &laptop,
        T0 + 1,
        Body::CertifyDevice(alice.master.certify(laptop.id(), "laptop")),
    );

    assert!(
        log.state(T0 + 2).expect("state").members[&alice.id()]
            .devices
            .contains_key(&laptop.id())
    );
}

#[test]
fn a_device_cannot_attach_itself_to_someone_else() {
    let (mut log, alice) = founded();
    let mallory = MasterSecret::from_bytes([66; 32]);
    let device = DeviceKey::from_bytes([43; 32]);
    let mut cert = mallory.certify(device.id(), "evil");
    cert.user = alice.id();

    log.append(&device, T0 + 1, Body::CertifyDevice(cert));

    assert!(
        !log.state(T0 + 2).expect("state").members[&alice.id()]
            .devices
            .contains_key(&device.id())
    );
}

/// Alice plus `others` members, each with one storage node in their own home.
fn with_nodes(others: u8) -> (OpLog, Person, Vec<Person>) {
    let (mut log, alice) = founded();
    let people: Vec<Person> = (0..others).map(|i| Person::new(10 + i)).collect();
    for (i, p) in people.iter().enumerate() {
        invite(&mut log, &alice, p, Role::User, false, T0 + i as u64 * 10);
    }
    for (i, p) in std::iter::once(&alice).chain(&people).enumerate() {
        log.append(
            &p.device,
            T0 + 1_000 + i as u64,
            Body::RegisterNode {
                device: p.device.id(),
                domain: format!("home-{i}"),
                capacity_bytes: 1 << 40,
            },
        );
    }
    (log, alice, people)
}

fn away(log: &mut OpLog, who: &Person, from: u64, until: u64) -> rednet_registry::op::OpHash {
    log.append(
        &who.device,
        T0 + 2_000,
        Body::AnnounceAbsence {
            device: who.device.id(),
            from,
            until,
        },
    )
    .hash()
}

#[test]
fn a_short_absence_applies_without_approval() {
    let (mut log, alice, _) = with_nodes(4);
    let (from, until) = (T0 + DAY, T0 + 8 * DAY);

    away(&mut log, &alice, from, until);

    let device = alice.device.id();
    assert_eq!(
        log.state(T0 + HOUR)
            .expect("state")
            .away_until(device, T0 + HOUR),
        None
    );
    let state = log.state(T0 + 2 * DAY).expect("state");
    assert_eq!(state.away_until(device, T0 + 2 * DAY), Some(until));
    assert_eq!(state.away_until(device, T0 + 9 * DAY), None);
}

#[test]
fn a_long_absence_waits_for_another_admin() {
    let (mut log, alice, people) = with_nodes(4);
    let bob = &people[0];
    log.append(
        &alice.device,
        T0 + 1_500,
        Body::SetRole {
            user: bob.id(),
            role: Role::Admin,
        },
    );
    let (from, until) = (T0 + DAY, T0 + 30 * DAY);
    let absence = away(&mut log, &alice, from, until);
    let device = alice.device.id();

    // Alice cannot approve her own absence while another admin exists.
    log.append(&alice.device, T0 + 3_000, Body::ApproveAbsence { absence });
    let state = log.state(T0 + 2 * DAY).expect("state");
    assert_eq!(state.away_until(device, T0 + 2 * DAY), None);
    assert!(state.absences[&absence].needs_approval());

    log.append(&bob.device, T0 + 4_000, Body::ApproveAbsence { absence });
    let state = log.state(T0 + 2 * DAY).expect("state");
    assert_eq!(state.away_until(device, T0 + 2 * DAY), Some(until));
}

#[test]
fn an_absence_longer_than_the_maximum_is_refused() {
    let (mut log, alice, _) = with_nodes(4);

    let absence = away(&mut log, &alice, T0 + DAY, T0 + 100 * DAY);

    let state = log.state(T0 + 2 * DAY).expect("state");
    assert!(!state.absences.contains_key(&absence));
    assert!(state.rejected.iter().any(|(h, _)| *h == absence));
}

#[test]
fn too_many_simultaneous_absences_are_refused() {
    // Five storage nodes tolerate two losses: one may be away, keeping a
    // spare for a real failure.
    let (mut log, alice, people) = with_nodes(4);
    let first = away(&mut log, &alice, T0 + DAY, T0 + 8 * DAY);
    let overlapping = away(&mut log, &people[0], T0 + 5 * DAY, T0 + 12 * DAY);
    let later = away(&mut log, &people[1], T0 + 9 * DAY, T0 + 12 * DAY);

    let state = log.state(T0 + 2 * DAY).expect("state");
    assert!(state.absences.contains_key(&first));
    assert!(
        state.absences.contains_key(&later),
        "no overlap with the first"
    );
    assert!(!state.absences.contains_key(&overlapping));
    assert!(state.rejected.iter().any(|(h, _)| *h == overlapping));
}

#[test]
fn an_absence_can_end_early_and_only_the_owner_announces_it() {
    let (mut log, alice, people) = with_nodes(4);
    let device = alice.device.id();

    // Bob cannot send Alice's node on holidays.
    log.append(
        &people[0].device,
        T0 + 1_900,
        Body::AnnounceAbsence {
            device,
            from: T0 + DAY,
            until: T0 + 5 * DAY,
        },
    );
    assert_eq!(
        log.state(T0 + 2 * DAY)
            .expect("state")
            .away_until(device, T0 + 2 * DAY),
        None
    );

    let absence = away(&mut log, &alice, T0 + DAY, T0 + 5 * DAY);
    log.append(&alice.device, T0 + 3 * DAY, Body::EndAbsence { absence });
    let state = log.state(T0 + 4 * DAY).expect("state");
    assert_eq!(state.away_until(device, T0 + 4 * DAY), None);
}
