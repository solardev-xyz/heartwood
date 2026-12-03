mod e2e;

use std::collections::BTreeSet;
use std::default::*;
use std::env;
use std::io;
use std::sync::Arc;
use std::sync::LazyLock;
use std::time;

use radicle::storage::ReadRepository;
use test_log::test;

use localtime::LocalDuration;
use localtime::LocalTime;
use protocol::bounded::BoundedVec;
use protocol::service;
use protocol::service::ServiceState as _;
use protocol::service::filter::Filter;
use protocol::service::io::Io;
use protocol::service::message::*;
use protocol::service::*;
use protocol::wire::Decode;
use protocol::wire::Encode;
use protocol::worker::fetch::FetchResult;
use radicle::assert_matches;
use radicle::cob;
use radicle::collections::{RandomMap, RandomSet};
use radicle::crypto::SigningKey;
use radicle::identity::RepoId;
use radicle::identity::Visibility;
use radicle::node;
use radicle::node::Event;
use radicle::node::Link;
use radicle::node::Timestamp;
use radicle::node::address::Store as _;
use radicle::node::config::*;
use radicle::node::policy;
use radicle::node::refs::Store as _;
use radicle::node::routing::Store as _;
use radicle::node::{ConnectOptions, DEFAULT_TIMEOUT};
use radicle::storage::ReadStorage;
use radicle::storage::RefUpdate;
use radicle::storage::git::Storage;
use radicle::storage::git::transport::{local, remote};
use radicle::storage::refs::RefsAt;
use radicle::storage::refs::SIGREFS_BRANCH;
use radicle::test::arbitrary;
use radicle::test::arbitrary::r#gen;
use radicle::test::fixtures;
use radicle::test::storage::MockRepository;
use radicle::test::storage::MockStorage;
use radicle::{git, identity, rad};
#[allow(unused)]
use radicle_log::test as logger;

use crate::test::peer::Peer;
use crate::test::peer::{AMY, BOB, CID};
use crate::test::simulator;
use crate::test::simulator::Simulation;
use crate::{runtime, test};

/// Default number of tests to run when testing things with high variance.
pub const DEFAULT_TEST_CASES: usize = 10;
/// Test cases to run when testing things with high variance.
pub static TEST_CASES: LazyLock<usize> = LazyLock::new(|| {
    env::var("RAD_TEST_CASES")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(DEFAULT_TEST_CASES)
});

// NOTE
//
// If you wish to see the logs for a running test, simply add the following line to your test:
//
//      logger::init(log::Level::Debug);
//
// You may then run the test with eg. `cargo test -- --nocapture` to always show output.

#[test]
fn inventory_decode() {
    let inventory: Vec<RepoId> = arbitrary::r#gen(300);
    let timestamp: Timestamp = LocalTime::now().into();

    let mut buf = Vec::new();
    inventory.as_slice().encode(&mut buf);
    timestamp.encode(&mut buf);

    let m = InventoryAnnouncement::decode(&mut buf.as_slice()).expect("message decodes");
    assert_eq!(inventory.as_slice(), m.inventory.as_slice());
    assert_eq!(timestamp, m.timestamp);
}

#[test]
fn ping_response() {
    let mut amy = Peer::amy();
    let bob = Peer::bob();
    let cid = Peer::cid();

    amy.connect_to(&bob);
    amy.receive(
        *bob.nid(),
        Message::Ping(Ping {
            ponglen: Ping::MAX_PONG_ZEROES,
            zeroes: ZeroBytes::new(42),
        }),
    );
    assert_matches!(
        amy.messages(*bob.nid()).next(),
        Some(Message::Pong { zeroes }) if zeroes.len() == Ping::MAX_PONG_ZEROES as usize,
        "respond with correctly formatted pong",
    );

    amy.connect_to(&cid);
    amy.receive(
        *cid.nid(),
        Message::Ping(Ping {
            ponglen: Ping::MAX_PONG_ZEROES + 1,
            zeroes: ZeroBytes::new(42),
        }),
    );
    assert_matches!(
        amy.messages(*cid.nid()).next(),
        None,
        "ignore unsupported ping message",
    );
}

#[test]
fn disconnecting_unresponsive_peer() {
    let mut amy = Peer::amy();
    let bob = Peer::bob();

    amy.connect_to(&bob);
    assert_eq!(1, amy.sessions().connected().count(), "bob connects");
    amy.elapse(STALE_CONNECTION_TIMEOUT + LocalDuration::from_secs(1));
    amy.outbox()
        .find(|m| matches!(m, &Io::Disconnect(addr, _) if addr == *bob.nid()))
        .expect("disconnect an unresponsive bob");
}

#[test]
fn redundant_connect() {
    let mut amy = Peer::amy();
    let bob = Peer::bob();
    let opts = ConnectOptions::default();

    amy.command(Command::Connect(*bob.nid(), bob.address(), opts.clone()));
    amy.command(Command::Connect(*bob.nid(), bob.address(), opts.clone()));
    amy.command(Command::Connect(*bob.nid(), bob.address(), opts));

    // Only one connection attempt is made.
    assert_matches!(
        amy.outbox().filter(|o| matches!(o, Io::Connect { .. })).collect::<Vec<_>>().as_slice(),
        [Io::Connect(id, addr)]
        if *id == *bob.nid() && *addr == bob.address()
    );
}

#[test]
fn connection_kept_alive() {
    let mut amy = Peer::amy();
    let mut bob = Peer::bob();

    let mut sim = Simulation::new(LocalTime::now(), simulator::Options::default());

    amy.command(service::Command::Connect(
        *bob.nid(),
        bob.address(),
        ConnectOptions::default(),
    ));
    sim.run_while([&mut amy, &mut bob], |s| !s.is_settled());
    assert_eq!(1, amy.sessions().connected().count(), "bob connects");

    let mut elapsed: LocalDuration = LocalDuration::from_secs(0);
    let step: LocalDuration = STALE_CONNECTION_TIMEOUT / 10;
    while elapsed < STALE_CONNECTION_TIMEOUT + step {
        amy.elapse(step);
        bob.elapse(step);
        sim.run_while([&mut amy, &mut bob], |s| !s.is_settled());

        elapsed = elapsed + step;
    }

    assert_eq!(1, amy.sessions().len(), "Amy remains connected to Bob");
    assert_eq!(1, bob.sessions().len(), "Bob remains connected to Amy");
}

#[test]
fn outbound_connection() {
    let mut amy = Peer::amy();
    let bob = Peer::bob();
    let cid = Peer::cid();

    amy.connect_to(&bob);
    amy.connect_to(&cid);

    let peers = amy
        .sessions()
        .connected()
        .map(|(id, _)| *id)
        .collect::<Vec<_>>();

    assert!(peers.contains(cid.nid()));
    assert!(peers.contains(bob.nid()));
}

#[test]
fn inbound_connection() {
    let mut amy = Peer::amy();
    let bob = Peer::bob();
    let cid = Peer::cid();

    amy.connect_from(&bob);
    amy.connect_from(&cid);

    let peers = amy
        .sessions()
        .connected()
        .map(|(id, _)| *id)
        .collect::<Vec<_>>();

    assert!(peers.contains(cid.nid()));
    assert!(peers.contains(bob.nid()));
}

#[test]
fn persistent_peer_connect() {
    use indexmap::IndexSet;

    let bob = Peer::bob();
    let cid = Peer::cid();
    let connect = IndexSet::<ConnectAddress>::from_iter([
        (*bob.nid(), bob.address()).into(),
        (*cid.nid(), cid.address()).into(),
    ]);

    let mut amy = Peer::amy_with(move |config| {
        config.config.connect = connect;
    });

    let outbox = amy.outbox().collect::<Vec<_>>();
    outbox
        .iter()
        .find(|o| matches!(o, Io::Connect(a, _) if *a == *bob.nid()))
        .unwrap();
    outbox
        .iter()
        .find(|o| matches!(o, Io::Connect(a, _) if *a == *cid.nid()))
        .unwrap();
}

#[test]
fn inventory_sync() {
    let tmp = tempfile::tempdir().unwrap();
    let mut amy = Peer::with_storage(
        "amy",
        AMY,
        Storage::open(tmp.path().join("amy"), fixtures::user()).unwrap(),
    );
    let bob_secret = BOB;
    let bob_signer = SigningKey::mock(bob_secret as usize);
    let bob_storage = fixtures::storage(tmp.path().join("bob"), &bob_signer).unwrap();
    let bob = Peer::with_storage("bob", bob_secret, bob_storage);
    let now = LocalTime::now().into();
    let repos = bob.inventory().into_iter().collect::<Vec<_>>();

    amy.connect_to(&bob);
    amy.receive(
        *bob.nid(),
        Message::inventory(
            InventoryAnnouncement {
                inventory: repos.clone().try_into().unwrap(),
                timestamp: now,
            },
            bob.secret_key(),
        ),
    );

    for proj in &repos {
        let seeds = amy.database().routing().get(proj).unwrap();
        assert!(seeds.contains(bob.nid()));
    }
}

#[test]
fn inventory_pruning() {
    const ONE_WEEK: LocalDuration = LocalDuration::from_mins(7 * 24 * 60);
    const PROJECTS_PER_ITERATION: usize = 10;
    const ITERATIONS: usize = 5;
    const PROJECTS_TOTAL: usize = PROJECTS_PER_ITERATION * ITERATIONS;

    fn one_second_more(duration: LocalDuration) -> LocalDuration {
        duration + LocalDuration::from_secs(1)
    }

    assert!(
        one_second_more(PRUNE_INTERVAL) < ONE_WEEK,
        "entries must not expire before pruning is triggered"
    );

    struct Test {
        limits: Limits,
        expected_routing_table_size: usize,
    }
    let tests = [
        // All zero
        Test {
            limits: Limits {
                routing_max_size: 0.into(),
                routing_max_age: LocalDuration::from_secs(0).into(),
                ..Limits::default()
            },
            expected_routing_table_size: 0,
        },
        // All entries are too young to expire, but the size limit removes them.
        Test {
            limits: Limits {
                routing_max_size: 0.into(),
                routing_max_age: ONE_WEEK.into(),
                ..Limits::default()
            },
            expected_routing_table_size: 0,
        },
        // Some entries are pruned because the table is constrained.
        Test {
            limits: Limits {
                routing_max_size: 5.into(),
                routing_max_age: ONE_WEEK.into(),
                ..Limits::default()
            },
            expected_routing_table_size: 5,
        },
        // Half the entries remain because the table is constrained.
        Test {
            limits: Limits {
                routing_max_size: 25.into(),
                routing_max_age: ONE_WEEK.into(),
                ..Limits::default()
            },
            expected_routing_table_size: 25,
        },
    ];

    for test in tests {
        let mut amy = Peer::amy_with(move |config| {
            config.config.limits = test.limits;
        });

        let amy_local_time = amy.local_time();
        let bob = Peer::bob_with(move |config| {
            config.local_time = amy_local_time;
        });

        assert_eq!(bob.local_time(), amy.local_time());

        let projects: [RepoId; PROJECTS_TOTAL] =
            arbitrary::set::<RepoId>(PROJECTS_TOTAL..=PROJECTS_TOTAL)
                .into_iter()
                .collect::<Vec<_>>()
                .try_into()
                .unwrap();

        // Tell Amy about the amazing projects available
        amy.connect_to(&bob);
        for i in 0..ITERATIONS {
            let peer = Peer::new_empty_storage("peer", (100 + i) as u8);

            amy.receive(*bob.nid(), peer.node_announcement());
            amy.receive(
                *bob.nid(),
                Message::inventory(
                    InventoryAnnouncement {
                        inventory: projects
                            [(i * PROJECTS_PER_ITERATION)..((i + 1) * PROJECTS_PER_ITERATION)]
                            .to_owned()
                            .try_into()
                            .unwrap(),
                        timestamp: bob.local_time().into(),
                    },
                    peer.secret_key(),
                ),
            );
        }

        // Trigger pruning while entries with a one-week age limit are still young.
        amy.elapse(one_second_more(PRUNE_INTERVAL));

        assert_eq!(
            test.expected_routing_table_size,
            amy.database().routing().len().unwrap()
        );
    }
}

#[test]
fn seeding() {
    let mut amy = Peer::amy();
    let proj_id: identity::RepoId = arbitrary::r#gen(1);

    let (cmd, receiver) = Command::seed(proj_id, policy::Scope::default());
    amy.command(cmd);
    let policy_change = receiver
        .recv()
        .map_err(runtime::handle::Error::from)
        .unwrap()
        .unwrap();
    assert!(policy_change);
    assert!(amy.policies().is_seeding(&proj_id).unwrap());

    let (cmd, receiver) = Command::unseed(proj_id);
    amy.command(cmd);
    let policy_change = receiver
        .recv()
        .map_err(runtime::handle::Error::from)
        .unwrap()
        .unwrap();
    assert!(policy_change);
    assert!(!amy.policies().is_seeding(&proj_id).unwrap());
}

#[test]
fn inventory_relay_bad_timestamp() {
    let mut amy = Peer::amy();
    let bob = Peer::bob();
    let two_hours = 3600 * 1000 * 2;
    let timestamp = Timestamp::from(*amy.clock()) + two_hours;

    amy.connect_to(&bob);
    amy.receive(
        *bob.nid(),
        Message::inventory(
            InventoryAnnouncement {
                inventory: BoundedVec::new(),
                timestamp,
            },
            bob.secret_key(),
        ),
    );
    assert_matches!(
        amy.outbox().next(),
        Some(Io::Disconnect(addr, DisconnectReason::Session(session::Error::InvalidTimestamp(session::InvalidTimestamp::Future { theirs, .. }))))
        if addr == *bob.nid() && theirs == timestamp
    );
}

#[test]
fn announcement_rebroadcast() {
    let mut amy = Peer::amy();
    let bob = Peer::bob();
    let cid = Peer::cid();

    amy.connect_to(&bob);
    amy.connect_from(&cid);
    amy.outbox().for_each(drop);

    log::debug!(target: "test", "Receiving gossips..");

    let received = test::gossip::messages(6, amy.local_time(), MAX_TIME_DELTA);
    for msg in received.iter().cloned() {
        amy.receive(*bob.nid(), msg);
    }

    amy.receive(
        *cid.nid(),
        Message::Subscribe(Subscribe {
            filter: Filter::default(),
            since: Timestamp::MIN,
            until: Timestamp::MAX,
        }),
    );

    let relayed = amy.messages(*cid.nid()).collect::<BTreeSet<_>>();
    let received = received
        .into_iter()
        .chain(Some(bob.node_announcement()))
        .collect::<BTreeSet<_>>();

    assert_eq!(relayed.len(), received.len());
    assert_eq!(relayed, received);
}

#[test]
fn announcement_rebroadcast_deduplicates() {
    let mut cid = Peer::cid();
    let mut amy = Peer::amy();
    let bob = Peer::bob();
    let dan = Peer::dan();
    let rids = arbitrary::set::<RepoId>(3..=3);

    for rid in &rids {
        let mut repo = r#gen::<MockRepository>(1);
        repo.doc.doc = repo
            .doc
            .doc
            .with_edits(|doc| doc.visibility = Visibility::Public)
            .unwrap();
        amy.storage_mut().repos.insert(*rid, repo);
    }

    amy.connect_to(&bob);
    amy.receive(*bob.nid(), cid.node_announcement());

    // These are not expected to be relayed.
    let stale = {
        let mut anns = BTreeSet::new();

        for _ in 0..5 {
            cid.elapse(LocalDuration::from_mins(1));

            anns.insert(cid.inventory_announcement());
            anns.insert(cid.node_announcement());
        }
        anns
    };

    // These are expected to be relayed.
    let expected = {
        let mut anns = BTreeSet::new();

        cid.elapse(LocalDuration::from_mins(1));
        anns.insert(cid.inventory_announcement());
        anns.insert(cid.node_announcement());
        anns.insert(bob.node_announcement());

        for rid in rids {
            amy.seed(&rid, policy::Scope::All).unwrap();
            anns.insert(cid.refs_announcement(rid));
            anns.insert(bob.refs_announcement(rid));
        }
        anns
    };

    let mut all = stale.iter().chain(expected.iter()).collect::<Vec<_>>();
    fastrand::shuffle(&mut all);

    // Amy receives all messages out of order.
    for ann in all {
        amy.receive(*bob.nid(), ann.clone());
    }

    // Amy relays just the expected ones back to Dan.
    amy.connect_from(&dan);
    amy.receive(
        *dan.nid(),
        Message::Subscribe(Subscribe {
            filter: Filter::default(),
            since: Timestamp::MIN,
            until: Timestamp::MAX,
        }),
    );

    let relayed = amy.messages(*dan.nid()).collect::<BTreeSet<_>>();

    assert_eq!(relayed.len(), 9);
    assert_eq!(relayed, expected);
}

#[test]
fn announcement_rebroadcast_timestamp_filtered() {
    let mut amy = Peer::amy();
    let bob = Peer::bob();
    let cid = Peer::cid();

    amy.connect_to(&bob);

    let delta = LocalDuration::from_mins(10);
    let first = test::gossip::messages(3, amy.local_time() - delta, LocalDuration::from_secs(0));
    let second = test::gossip::messages(3, amy.local_time(), LocalDuration::from_secs(0));
    let third = test::gossip::messages(3, amy.local_time() + delta, LocalDuration::from_secs(0));

    // Amy receives three batches of messages.
    for msg in first
        .iter()
        .chain(second.iter())
        .chain(third.iter())
        .cloned()
    {
        amy.receive(*bob.nid(), msg);
    }

    // Cid subscribes to messages within the period of the second batch only.
    amy.connect_from(&cid);
    amy.receive(
        *cid.nid(),
        Message::Subscribe(Subscribe {
            filter: Filter::default(),
            since: amy.local_time().into(),
            until: (amy.local_time() + delta).into(),
        }),
    );

    let relayed = amy.relayed(*cid.nid()).collect::<BTreeSet<_>>();
    let second = second
        .into_iter()
        .chain(Some(bob.node_announcement()))
        .collect::<BTreeSet<_>>();

    assert_eq!(relayed.len(), second.len());
    assert_eq!(relayed, second);
}

#[test]
fn announcement_rebroadcast_inverted_range() {
    let mut amy = Peer::amy();
    let bob = Peer::bob();
    let cid = Peer::cid();

    amy.connect_to(&bob);
    amy.connect_from(&cid);
    amy.outbox().for_each(drop);

    amy.receive(
        *cid.nid(),
        Message::Subscribe(Subscribe {
            filter: Filter::default(),
            since: Timestamp::MAX,
            until: Timestamp::MIN,
        }),
    );
    assert_eq!(amy.relayed(*cid.nid()).count(), 0);
}

#[test]
fn announcement_relay() {
    let mut amy = Peer::amy();
    let mut bob = Peer::bob();
    let mut cid = Peer::cid();

    amy.connect_to(&bob);
    amy.connect_to(&cid);
    amy.receive(*bob.nid(), bob.inventory_announcement())
        .elapse(service::GOSSIP_INTERVAL);
    assert_matches!(
        amy.messages(*cid.nid()).next(),
        Some(Message::Announcement(_))
    );

    amy.receive(*bob.nid(), bob.inventory_announcement());
    assert!(
        amy.messages(*cid.nid()).next().is_none(),
        "Another inventory with the same timestamp is ignored"
    );

    bob.elapse(LocalDuration::from_mins(1));
    amy.receive(*bob.nid(), bob.inventory_announcement())
        .elapse(service::GOSSIP_INTERVAL);
    assert_matches!(
        amy.messages(*cid.nid()).next(),
        Some(Message::Announcement(_)),
        "Another inventory with a fresher timestamp is relayed"
    );

    amy.receive(*bob.nid(), bob.node_announcement())
        .elapse(service::GOSSIP_INTERVAL);
    assert_matches!(
        amy.messages(*cid.nid()).next(),
        Some(Message::Announcement(_)),
        "A node announcement with the same timestamp as the inventory is relayed"
    );

    amy.receive(*bob.nid(), bob.node_announcement())
        .elapse(service::GOSSIP_INTERVAL);
    assert!(amy.messages(*cid.nid()).next().is_none(), "Only once");

    amy.receive(*cid.nid(), cid.node_announcement())
        .elapse(service::GOSSIP_INTERVAL);
    assert_matches!(
        amy.messages(*bob.nid()).next(),
        Some(Message::Announcement(_)),
        "A node announcement from Cid is relayed to Bob"
    );
    assert!(
        amy.messages(*cid.nid()).next().is_none(),
        "But not back to Cid"
    );

    cid.elapse(LocalDuration::from_mins(1));
    amy.receive(*bob.nid(), cid.node_announcement())
        .elapse(service::GOSSIP_INTERVAL);
    assert!(
        amy.messages(*bob.nid()).next().is_none(),
        "Bob already know about this message, since he sent it"
    );
    assert!(
        amy.messages(*cid.nid()).next().is_none(),
        "Cid already know about this message, since she signed it"
    );
}

#[test]
fn refs_announcement_relay_public() {
    let tmp = tempfile::tempdir().unwrap();
    let mut amy = Peer::amy();
    let cid = Peer::with_storage(
        "cid",
        CID,
        Storage::open(tmp.path().join("cid"), fixtures::user()).unwrap(),
    );

    let bob = {
        const ID: u8 = BOB;
        let secret_key = SigningKey::mock(ID as usize);
        let storage = fixtures::storage(tmp.path().join("bob"), &secret_key).unwrap();
        Peer::with_storage("bob", ID, storage)
    };
    let bob_inv = bob.inventory().into_iter().collect::<Vec<_>>();

    amy.seed(&bob_inv[0], policy::Scope::All).unwrap();
    amy.seed(&bob_inv[1], policy::Scope::All).unwrap();
    amy.seed(&bob_inv[2], policy::Scope::All).unwrap();
    amy.connect_to(&bob);
    amy.connect_to(&cid);
    amy.receive(*cid.nid(), Message::Subscribe(Subscribe::all()));
    amy.receive(*bob.nid(), bob.refs_announcement(bob_inv[0]))
        .elapse(service::GOSSIP_INTERVAL);

    // Pretend Amy cloned Bob's repos.
    let repos = r#gen::<[MockRepository; 3]>(1);
    for (i, mut repo) in repos.into_iter().enumerate() {
        repo.doc.doc = repo
            .doc
            .doc
            .with_edits(|doc| {
                doc.visibility = Visibility::Public; // Public repos are always gossiped.
            })
            .unwrap();
        amy.storage_mut().repos.insert(bob_inv[i], repo);
    }
    assert_matches!(
        amy.messages(*cid.nid()).next(),
        Some(Message::Announcement(_)),
        "A refs announcement from Bob is relayed to Cid"
    );

    amy.receive(*bob.nid(), bob.refs_announcement(bob_inv[0]))
        .elapse(service::GOSSIP_INTERVAL);
    assert!(
        amy.messages(*cid.nid()).next().is_none(),
        "The same ref announcement is not relayed"
    );

    amy.receive(*bob.nid(), bob.refs_announcement(bob_inv[1]))
        .elapse(service::GOSSIP_INTERVAL);
    assert_matches!(
        amy.messages(*cid.nid()).next(),
        Some(Message::Announcement(_)),
        "But a different one is"
    );

    amy.receive(*bob.nid(), bob.refs_announcement(bob_inv[2]))
        .elapse(service::GOSSIP_INTERVAL);
    assert_matches!(
        amy.messages(*cid.nid()).next(),
        Some(Message::Announcement(_)),
        "And a third one is as well"
    );
}

#[test]
fn refs_announcement_relay_private() {
    let tmp = tempfile::tempdir().unwrap();
    let mut amy = Peer::amy();
    let cid = Peer::with_storage(
        "cid",
        CID,
        Storage::open(tmp.path().join("cid"), fixtures::user()).unwrap(),
    );

    let bob = {
        let signer = SigningKey::mock(BOB as usize);

        let storage = fixtures::storage(tmp.path().join("bob"), &signer).unwrap();

        Peer::with_storage("bob", BOB, storage)
    };
    let bob_inv = bob.inventory().into_iter().collect::<Vec<_>>();

    amy.seed(&bob_inv[0], policy::Scope::All).unwrap();
    amy.seed(&bob_inv[1], policy::Scope::All).unwrap();
    amy.connect_to(&bob);
    amy.connect_to(&cid);
    amy.receive(*cid.nid(), Message::Subscribe(Subscribe::all()));

    // The first repo is not visible to Cid.
    let repo1 = {
        let mut repo = r#gen::<MockRepository>(1);
        repo.doc.doc = repo
            .doc
            .doc
            .with_edits(|doc| {
                doc.visibility = Visibility::Private { allow: [].into() };
            })
            .unwrap();
        repo
    };
    amy.storage_mut().repos.insert(bob_inv[0], repo1);

    // The second repo is visible to Cid.
    let repo2 = {
        let mut repo = r#gen::<MockRepository>(1);
        repo.doc.doc = repo
            .doc
            .doc
            .with_edits(|doc| {
                doc.visibility = Visibility::Private {
                    allow: [(*cid.nid()).into()].into(),
                };
            })
            .unwrap();
        repo
    };
    amy.storage_mut().repos.insert(bob_inv[1], repo2);
    amy.elapse(service::GOSSIP_INTERVAL);
    amy.messages(*cid.nid()).for_each(drop);
    amy.receive(*bob.nid(), bob.refs_announcement(bob_inv[0]))
        .elapse(service::GOSSIP_INTERVAL);
    assert_matches!(
        amy.messages(*cid.nid()).next(),
        None,
        "The first ref announcement is not relayed to Cid"
    );

    amy.receive(*bob.nid(), bob.refs_announcement(bob_inv[1]))
        .elapse(service::GOSSIP_INTERVAL);
    assert_matches!(
        amy.messages(*cid.nid()).next(),
        Some(Message::Announcement(Announcement {
            message: AnnouncementMessage::Refs(_),
            ..
        })),
        "The second ref announcement is relayed to Cid"
    );
}

#[test]
fn refs_announcement_subscribe_private() {
    let tmp = tempfile::tempdir().unwrap();
    let mut amy = Peer::amy();
    let cid = Peer::with_storage(
        "cid",
        CID,
        Storage::open(tmp.path().join("cid"), fixtures::user()).unwrap(),
    );

    let bob = {
        let signer = SigningKey::mock(BOB as usize);
        let storage = fixtures::storage(tmp.path().join("bob"), &signer).unwrap();

        Peer::with_storage("bob", BOB, storage)
    };

    // Amy holds the repo, and it isn't visible to Cid.
    let repo = {
        let mut repo = r#gen::<MockRepository>(1);
        repo.doc.doc = repo
            .doc
            .doc
            .with_edits(|doc| {
                doc.visibility = Visibility::Private {
                    allow: [(*amy.nid()).into(), (*bob.nid()).into()].into(),
                };
            })
            .unwrap();
        repo
    };
    let private = repo.id;

    amy.seed(&repo.id, policy::Scope::All).unwrap();
    amy.storage_mut().repos.insert(private, repo);

    amy.connect_to(&bob);
    amy.connect_to(&cid);

    // Amy stores Bob's announcement *before* Cid subscribes.
    amy.receive(*bob.nid(), bob.refs_announcement(private));
    amy.messages(*cid.nid()).for_each(drop);

    // Cid subscribes with the default filter, which matches every repo.
    amy.receive(*cid.nid(), Message::Subscribe(Subscribe::all()));

    let private_refs_announcement = amy.messages(*cid.nid()).find(|m| {
        matches!(
            m,
            Message::Announcement(Announcement {
                message: AnnouncementMessage::Refs(RefsAnnouncement { rid, .. }),
                ..
            }) if *rid == private
        )
    });
    assert_matches!(
        private_refs_announcement,
        None,
        "The refs announcement for private repo {private} is not sent to Cid"
    );
}

/// Even if Amy is not tracking Bob, Amy will fetch Bob's refs for a repo she doesn't have.
#[test]
fn refs_announcement_fetch_trusted_no_inventory() {
    let tmp = tempfile::tempdir().unwrap();
    let mut amy = Peer::with_storage(
        "amy",
        AMY,
        Storage::open(tmp.path().join("amy"), fixtures::user()).unwrap(),
    );
    let bob = {
        let mut rng = fastrand::Rng::new();
        let id = rng.u8(100..200);
        let secret_key = SigningKey::mock(id as usize);
        let storage = fixtures::storage(tmp.path().join("bob"), &secret_key).unwrap();

        Peer::with_storage("bob", id, storage)
    };
    let bob_inv = bob.inventory();
    let rid = bob_inv.iter().next().unwrap();

    amy.seed(rid, policy::Scope::Followed).unwrap();
    amy.connect_to(&bob);

    // Amy receives Bob's refs.
    amy.receive(*bob.nid(), bob.refs_announcement(*rid));

    // Amy fetches Bob's refs as this is a new repo.
    assert_matches!(amy.outbox().next(), Some(Io::Fetch { .. }));
}

/// Amy and Bob both have the same repo.
///
/// First, Amy will not fetch from Bob's `RefsAnnouncement` as Amy does not
/// track Bob as `Followed`.
///
/// Later Amy follows Bob, and will be able to fetch Bob's refs.
#[test]
fn refs_announcement_followed() {
    // Create MockStorage for Amy and Bob. Both will have repo with `rid`.
    let storage_amy = arbitrary::nonempty_storage(1);
    let rid = *storage_amy.repos.keys().next().unwrap();
    let storage_bob = storage_amy.clone();
    let mut amy = Peer::with_storage("amy", AMY, storage_amy);
    let mut bob = Peer::with_storage("bob", BOB, storage_bob);

    let node_id = *amy.nid();
    let repo = amy.storage_mut().repo_mut(&rid);
    let root = repo.identity_root().unwrap();
    let sigrefs_at = bob.signed_refs_at(root);

    repo.remotes.insert(node_id, sigrefs_at);

    // Generate some refs for Bob under their own node_id.
    let sigrefs_at = bob.signed_refs_at(root);
    let node_id = *bob.nid();
    bob.storage_mut()
        .repo_mut(&rid)
        .remotes
        .insert(node_id, sigrefs_at);

    // Amy uses Scope::Followed, and did not track Bob yet.
    amy.connect_to(&bob);
    amy.seed(&rid, policy::Scope::Followed).unwrap();

    // Amy receives Bob's refs
    amy.receive(*bob.nid(), bob.refs_announcement(rid));

    // Amy does not fetch as Amy is not tracking Bob.
    assert!(
        amy.messages(*bob.nid()).next().is_none(),
        "Amy is not tracking bob yet."
    );

    // Amy starts to track Bob.
    let (cmd, receiver) = Command::follow(*bob.nid(), Some(node::Alias::new("bob")));
    amy.command(cmd);
    let policy_change = receiver
        .recv()
        .map_err(runtime::handle::Error::from)
        .unwrap()
        .unwrap();
    assert!(policy_change);

    // Bob announces refs again.
    bob.elapse(LocalDuration::from_mins(1)); // Make sure our announcement is fresh.
    amy.receive(*bob.nid(), bob.refs_announcement(rid));
    assert_matches!(amy.outbox().next(), Some(Io::Fetch { .. }));
}

#[test]
fn refs_announcement_no_subscribe() {
    let storage = arbitrary::nonempty_storage(1);
    let rid = *storage.repos.keys().next().unwrap();
    let mut amy = Peer::with_storage("amy", AMY, storage);
    let bob = Peer::bob();
    let cid = Peer::cid();
    let id = arbitrary::r#gen(1);

    amy.seed(&id, policy::Scope::All).unwrap();
    amy.connect_to(&bob);
    amy.connect_to(&cid);
    amy.receive(*bob.nid(), bob.refs_announcement(rid));

    assert!(amy.messages(*cid.nid()).next().is_none());
}

#[test]
fn refs_announcement_offline() {
    let tmp = tempfile::tempdir().unwrap();
    let mut amy = {
        let id = AMY;
        let secret_key = SigningKey::mock(id as usize);
        let storage = fixtures::storage(tmp.path().join("amy"), &secret_key).unwrap();
        Peer::with_storage("amy", id, storage)
    };
    let mut bob = Peer::bob();

    amy.connect_to(&bob);
    amy.receive(*bob.nid(), Message::Subscribe(Subscribe::all()));

    let mut inv = amy.inventory();
    let rid = *inv.iter().next().unwrap();

    bob.seed(&rid, policy::Scope::All).unwrap();

    // Amy announces the refs of all projects since she hasn't announced refs for these projects
    // yet.
    for msg in amy.messages(*bob.nid()) {
        assert_matches!(
            msg,
            Message::Announcement(Announcement {
                node,
                message: AnnouncementMessage::Refs(RefsAnnouncement {
                    rid,
                    ..
                }),
                ..
            })
            if node == *amy.nid() && inv.remove(&rid)
        );
    }

    // Create an issue without telling the node.
    let repo = amy.storage().repository(rid).unwrap();
    let old_refs = RefsAt::new(&repo, *amy.nid()).unwrap();
    let mut issues = radicle::issue::Cache::no_cache(&repo, amy.secret_key()).unwrap();
    issues
        .create(
            cob::Title::new("Issue while offline!").unwrap(),
            "",
            &[],
            &[],
            [],
        )
        .unwrap();
    let new_refs = RefsAt::new(&repo, *amy.nid()).unwrap();
    assert_ne!(old_refs, new_refs);

    // Now we restart Amy's node. It should pick up that something's changed in storage.
    amy.elapse(LocalDuration::from_secs(60));
    amy.database_mut()
        .addresses_mut()
        .remove(bob.nid())
        .unwrap(); // Make sure we don't reconnect automatically.
    amy.disconnected(
        *bob.nid(),
        Link::Outbound,
        &DisconnectReason::Session(session::Error::Timeout),
    );
    amy.outbox().for_each(drop);
    amy.restart();
    amy.connect_to(&bob);
    amy.receive(
        *bob.nid(),
        Message::Subscribe(Subscribe {
            filter: Filter::default(),
            since: Timestamp::from(*amy.clock()),
            until: Timestamp::MAX,
        }),
    );

    let anns = amy
        .messages(*bob.nid())
        .filter_map(|m| match m {
            Message::Announcement(Announcement {
                message: AnnouncementMessage::Refs(ann),
                ..
            }) if ann.rid == rid => Some(ann),
            _ => None,
        })
        .collect::<Vec<_>>();

    assert_eq!(anns.len(), 1);
    assert_eq!(anns.first().unwrap().rid, rid);
    assert_ne!(anns.first().unwrap().refs.first().unwrap().at, old_refs.at);
    assert_eq!(anns.first().unwrap().refs.first().unwrap().at, new_refs.at);
}

#[test]
fn inventory_relay() {
    // Topology is cid <-> amy <-> bob
    let mut amy = Peer::amy();
    let bob = Peer::bob();
    let cid = Peer::cid();
    let inv = BoundedVec::try_from(arbitrary::vec(1)).unwrap();
    let now = LocalTime::now().into();

    // Inventory from Bob relayed to Cid.
    amy.wake(); // Run all periodic tasks now so they don't trigger later.
    amy.connect_to(&bob);
    amy.connect_from(&cid);
    amy.receive(
        *bob.nid(),
        Message::inventory(
            InventoryAnnouncement {
                inventory: inv.clone(),
                timestamp: now,
            },
            bob.secret_key(),
        ),
    )
    .elapse(service::GOSSIP_INTERVAL);

    assert_matches!(
        amy.inventory_announcements(*cid.nid()).next(),
        Some(Message::Announcement(Announcement {
            node,
            message: AnnouncementMessage::Inventory(InventoryAnnouncement { timestamp, .. }),
            ..
        }))
        if node == *bob.nid() && timestamp == now
    );
    assert_matches!(
        amy.inventory_announcements(*bob.nid()).next(),
        None,
        "The inventory is not sent back to Bob"
    );

    amy.receive(
        *bob.nid(),
        Message::inventory(
            InventoryAnnouncement {
                inventory: inv.clone(),
                timestamp: now,
            },
            bob.secret_key(),
        ),
    )
    .elapse(service::GOSSIP_INTERVAL);

    assert_matches!(
        amy.inventory_announcements(*cid.nid()).next(),
        None,
        "Sending the same inventory again doesn't trigger a relay"
    );

    amy.receive(
        *bob.nid(),
        Message::inventory(
            InventoryAnnouncement {
                inventory: inv.clone(),
                timestamp: now + 1,
            },
            bob.secret_key(),
        ),
    )
    .elapse(service::GOSSIP_INTERVAL);

    assert_matches!(
        amy.inventory_announcements(*cid.nid()).next(),
        Some(Message::Announcement(Announcement {
            node,
            message: AnnouncementMessage::Inventory(InventoryAnnouncement { timestamp, .. }),
            ..
        }))
        if node == *bob.nid() && timestamp == now + 1,
        "Sending a new inventory does trigger the relay"
    );

    // Inventory from Cid relayed to Bob.
    amy.receive(
        *cid.nid(),
        Message::inventory(
            InventoryAnnouncement {
                inventory: inv,
                timestamp: now,
            },
            cid.secret_key(),
        ),
    )
    .elapse(service::GOSSIP_INTERVAL);

    assert_matches!(
        amy.inventory_announcements(*bob.nid()).next(),
        Some(Message::Announcement(Announcement {
            node,
            message: AnnouncementMessage::Inventory(InventoryAnnouncement { timestamp, .. }),
            ..
        }))
        if node == *cid.nid() && timestamp == now
    );
}

#[test]
fn inventory_relay_after_link_drop() {
    let time = LocalTime::from_secs(1_700_000_000);
    let tmp = tempfile::tempdir().unwrap();
    let peer = |name: &'static str, id| {
        let storage = Storage::open(tmp.path().join(name), fixtures::user()).unwrap();
        // Only connect to peers we are told to connect to.
        Peer::new_with(name, id, storage, |c| {
            c.local_time = time;
            c.config.peers = PeerConfig::Static;
        })
    };
    let mut amy = peer("amy", AMY);
    let mut bob = peer("bob", BOB);
    let mut cid = peer("cid", CID);
    let mut sim = Simulation::with_seed(time, 1, simulator::Options::default());

    // Cid learns about Amy's inventory through Bob: amy <-> bob <-> cid.
    let acme = amy.project("acme", "");
    amy.command(Command::add_inventory(acme).0);
    amy.command(Command::Connect(
        *bob.nid(),
        bob.address(),
        ConnectOptions::default(),
    ));
    bob.command(Command::Connect(
        *cid.nid(),
        cid.address(),
        ConnectOptions::default(),
    ));
    sim.run_while([&mut amy, &mut bob, &mut cid], |s| {
        s.elapsed() < LocalDuration::from_mins(1)
    });
    assert!(cid.lookup(acme).unwrap().remote.contains(amy.nid()));

    // Amy connects to Cid and drops Bob: amy <-> cid <-> bob.
    amy.command(Command::Connect(
        *cid.nid(),
        cid.address(),
        ConnectOptions::default(),
    ));
    amy.command(Command::Disconnect(*bob.nid()));
    sim.run_while([&mut amy, &mut bob, &mut cid], |s| {
        s.elapsed() < LocalDuration::from_secs(10)
    });

    // Bob can only learn about Amy's new inventory through Cid.
    let zeta = amy.project("zeta", "");
    amy.command(Command::add_inventory(zeta).0);
    sim.run_while([&mut amy, &mut bob, &mut cid], |s| {
        s.elapsed() < LocalDuration::from_mins(1)
    });
    assert!(amy.sessions().connected().all(|(nid, _)| nid != bob.nid()));
    assert!(cid.lookup(zeta).unwrap().remote.contains(amy.nid()));

    // Cid relays Amy's new inventory to Bob.
    assert!(bob.lookup(zeta).unwrap().remote.contains(amy.nid()));
}

#[test]
fn persistent_peer_reconnect_attempt() {
    use indexmap::IndexSet;

    let mut bob = Peer::bob();
    let mut cid = Peer::cid();

    let bob_connect = (*bob.nid(), bob.address()).into();
    let cid_connect = (*cid.nid(), cid.address()).into();

    let mut amy = Peer::amy_with(move |config| {
        config.config.connect = IndexSet::from_iter([bob_connect, cid_connect])
    });

    let mut sim = Simulation::new(LocalTime::now(), simulator::Options::default());

    sim.run_while([&mut amy, &mut bob, &mut cid], |s| !s.is_settled());

    let ips = amy
        .sessions()
        .connected()
        .map(|(id, _)| *id)
        .collect::<Vec<_>>();
    assert!(ips.contains(bob.nid()));
    assert!(ips.contains(cid.nid()));

    // … Negotiated …
    //
    // Now let's disconnect a peer.

    // A non-transient disconnect, such as one due to peer misbehavior will still trigger a
    // a reconnection, since this is a persistent peer.
    let reason = DisconnectReason::Session(session::Error::Misbehavior);

    for _ in 0..3 {
        amy.disconnected(*bob.nid(), Link::Outbound, &reason);
        amy.elapse(service::MAX_RECONNECTION_DELTA);
        amy.outbox()
            .find(|io| matches!(io, Io::Connect(a, _) if a == bob.nid()))
            .unwrap();

        amy.attempted(*bob.nid(), bob.address());
    }
}

#[test]
fn persistent_peer_reconnect_success() {
    use indexmap::IndexSet;

    let bob = Peer::bob();

    let bob_connect = (*bob.nid(), bob.address()).into();

    let mut amy =
        Peer::amy_with(move |config| config.config.connect = IndexSet::from_iter([bob_connect]));
    amy.connect_to(&bob);

    // A transient error such as this will cause Amy to attempt a reconnection.
    let error = Arc::new(io::Error::from(io::ErrorKind::ConnectionReset));
    amy.disconnected(
        *bob.nid(),
        Link::Outbound,
        &DisconnectReason::Connection(error),
    );
    amy.elapse(service::MIN_RECONNECTION_DELTA);
    amy.elapse(service::MIN_RECONNECTION_DELTA); // Trigger a second wakeup to test idempotence.

    amy.outbox()
        .find_map(|o| match o {
            Io::Connect(id, _) => Some(id),
            _ => None,
        })
        .expect("Amy attempts a re-connection");

    amy.attempted(*bob.nid(), bob.address());
    amy.connected(*bob.nid(), bob.address(), Link::Outbound);
}

#[test]
fn persistent_peer_connect_command_redials_a_disconnected_session() {
    use indexmap::IndexSet;

    let bob = Peer::bob();
    let bob_connect = (*bob.nid(), bob.address()).into();
    let mut amy =
        Peer::amy_with(move |config| config.config.connect = IndexSet::from_iter([bob_connect]));
    let reason =
        DisconnectReason::Connection(Arc::new(io::Error::from(io::ErrorKind::ConnectionReset)));

    // Bob's connection drops, as every connection does when the node's transport (a SOCKS
    // proxy, say) restarts, and a redial fails: Amy keeps a disconnected session for him, and
    // waits out a reconnection delay before she dials him again.
    amy.connect_to(&bob);
    amy.disconnected(*bob.nid(), Link::Outbound, &reason);
    amy.elapse(MAX_RECONNECTION_DELTA);
    amy.outbox()
        .find(|o| matches!(o, Io::Connect(id, _) if id == bob.nid()))
        .expect("Amy redials Bob once the delay is over");
    amy.attempted(*bob.nid(), bob.address());
    amy.disconnected(*bob.nid(), Link::Outbound, &reason);
    assert!(!amy.outbox().any(|o| matches!(o, Io::Connect(_, _))));
    assert!(
        amy.sessions()
            .get(bob.nid())
            .is_some_and(|session| session.is_disconnected())
    );

    // Asked to connect, she dials him now, before the delay is over, and doesn't answer that
    // he is connected before he is.
    let events = amy.events();
    amy.command(Command::Connect(
        *bob.nid(),
        bob.address(),
        ConnectOptions {
            persistent: true,
            ..ConnectOptions::default()
        },
    ));
    assert_matches!(
        amy.outbox().filter(|o| matches!(o, Io::Connect { .. })).collect::<Vec<_>>().as_slice(),
        [Io::Connect(id, addr)]
        if *id == *bob.nid() && *addr == bob.address()
    );
    assert!(
        !events
            .try_iter()
            .any(|e| matches!(e, Event::PeerConnected { .. }))
    );

    // The dial goes on as any other: Bob is connected once it succeeds.
    amy.attempted(*bob.nid(), bob.address());
    amy.connected(*bob.nid(), bob.address(), Link::Outbound);
    assert!(
        amy.sessions()
            .get(bob.nid())
            .is_some_and(|session| session.is_connected())
    );
    assert!(
        events
            .try_iter()
            .any(|e| matches!(e, Event::PeerConnected { nid } if nid == *bob.nid()))
    );
}

#[test]
fn persistent_peer_connect_command_redials_a_session_last_connected_inbound() {
    use indexmap::IndexSet;

    let bob = Peer::bob();
    let bob_connect = (*bob.nid(), bob.address()).into();
    let mut amy =
        Peer::amy_with(move |config| config.config.connect = IndexSet::from_iter([bob_connect]));
    let reset =
        DisconnectReason::Connection(Arc::new(io::Error::from(io::ErrorKind::ConnectionReset)));
    let refused =
        DisconnectReason::Dial(Arc::new(io::Error::from(io::ErrorKind::ConnectionRefused)));
    let opts = ConnectOptions {
        persistent: true,
        ..ConnectOptions::default()
    };
    let session = |amy: &Peer<_>| amy.sessions().get(bob.nid()).cloned().unwrap();

    // Bob, a persistent peer of Amy's, connects to her, and his connection drops: Amy keeps a
    // disconnected session for him whose link is inbound.
    amy.connected(*bob.nid(), bob.address(), Link::Inbound);
    amy.disconnected(*bob.nid(), Link::Inbound, &reset);
    assert!(session(&amy).is_disconnected());
    assert_eq!(session(&amy).link, Link::Inbound);
    amy.outbox().for_each(drop);

    // Asked to connect, she dials him: the session's link is the dial's.
    let events = amy.events();
    amy.command(Command::Connect(*bob.nid(), bob.address(), opts.clone()));
    amy.outbox()
        .find(|o| matches!(o, Io::Connect(id, _) if id == bob.nid()))
        .expect("Amy dials Bob");
    assert_eq!(session(&amy).link, Link::Outbound);
    assert_eq!(session(&amy).addr, bob.address());

    // The dial fails. The failure reaches the caller, and the session waits out a delay, rather
    // than staying `Attempted`.
    amy.attempted(*bob.nid(), bob.address());
    amy.disconnected(*bob.nid(), Link::Outbound, &refused);
    assert!(session(&amy).is_disconnected());
    assert!(
        events
            .try_iter()
            .any(|e| matches!(e, Event::PeerDisconnected { nid, .. } if nid == *bob.nid()))
    );
    assert!(!amy.outbox().any(|o| matches!(o, Io::Connect(_, _))));

    // Once the delay is over, Amy redials him, and that dial succeeds.
    amy.elapse(MAX_RECONNECTION_DELTA);
    amy.outbox()
        .find(|o| matches!(o, Io::Connect(id, _) if id == bob.nid()))
        .expect("Amy redials Bob once the delay is over");
    amy.attempted(*bob.nid(), bob.address());
    amy.connected(*bob.nid(), bob.address(), Link::Outbound);
    assert!(session(&amy).is_connected());
    assert_eq!(session(&amy).link, Link::Outbound);

    // The next end of that outbound connection isn't ignored either: the session is disconnected,
    // and a request to connect dials Bob again.
    amy.disconnected(*bob.nid(), Link::Outbound, &reset);
    assert!(session(&amy).is_disconnected());
    amy.outbox().for_each(drop);
    amy.command(Command::Connect(*bob.nid(), bob.address(), opts));
    amy.outbox()
        .find(|o| matches!(o, Io::Connect(id, _) if id == bob.nid()))
        .expect("Amy dials Bob again");
}

#[test]
fn maintain_connections() {
    // Peers Amy starts out connected to.
    let connected = [
        Peer::new_empty_storage("connected", 0x11),
        Peer::new_empty_storage("connected", 0x12),
        Peer::new_empty_storage("connected", 0x13),
    ];
    // Peers Amy will connect to once the others disconnect.
    let mut unconnected = vec![
        Peer::new_empty_storage("unconnected", 0x21),
        Peer::new_empty_storage("unconnected", 0x22),
        Peer::new_empty_storage("unconnected", 0x23),
    ];

    let mut amy = Peer::amy();

    for peer in connected.iter() {
        amy.connect_to(peer);
    }
    assert_eq!(
        connected.len(),
        amy.sessions().len(),
        "amy should be connected to the first set of peers"
    );
    // We now import the other addresses.
    amy.import_addresses(&unconnected);

    // A non-transient error such as this will cause Amy to attempt a different peer.
    let error = session::Error::Misbehavior;
    for peer in connected.iter() {
        amy.disconnected(
            *peer.nid(),
            Link::Outbound,
            &DisconnectReason::Session(error),
        );

        let id = amy
            .outbox()
            .find_map(|o| match o {
                Io::Connect(id, _) => Some(id),
                _ => None,
            })
            .expect("Amy connects to a new peer");
        assert_ne!(id, *peer.nid());
        unconnected.retain(|p| *p.nid() != id);
    }
    assert!(
        unconnected.is_empty(),
        "Amy should connect to all unconnected peers"
    );
}

#[test]
fn maintain_connections_transient() {
    // Peers Amy starts out connected to.
    let connected = [
        Peer::new_empty_storage("connected", 0x11),
        Peer::new_empty_storage("connected", 0x12),
        Peer::new_empty_storage("connected", 0x13),
    ];
    let mut amy = Peer::amy();

    for peer in connected.iter() {
        amy.connect_to(peer);
    }
    // A transient error such as this will cause Amy to attempt a reconnection.
    let error = Arc::new(io::Error::from(io::ErrorKind::ConnectionReset));
    for peer in connected.iter() {
        amy.disconnected(
            *peer.nid(),
            Link::Outbound,
            &DisconnectReason::Connection(error.clone()),
        );
        amy.outbox()
            .find(|o| matches!(o, Io::Connect(id, _) if id == peer.nid()))
            .unwrap();
    }
}

#[test]
fn maintain_connections_failed_attempt() {
    let cid = Peer::cid();
    let mut amy = Peer::amy();
    let reason =
        DisconnectReason::Connection(Arc::new(io::Error::from(io::ErrorKind::ConnectionReset)));

    // Make sure Amy knows about Cid.
    amy.connect_to(&cid);
    amy.disconnected(*cid.nid(), Link::Outbound, &reason);
    amy.outbox()
        .find(|o| matches!(o, Io::Connect(id, _) if id == cid.nid()))
        .expect("Amy attempts Cid");
    amy.attempted(*cid.nid(), cid.address());

    // Disconnect Cid and make sure Amy doesn't try to re-connect immediately.
    amy.disconnected(*cid.nid(), Link::Outbound, &reason);
    assert_matches!(amy.outbox().find(|o| matches!(o, Io::Connect(_, _))), None);

    // Now pass some time and try again.
    amy.elapse(MAX_RECONNECTION_DELTA);
    amy.outbox()
        .find(|o| matches!(o, Io::Connect(id, _) if id == cid.nid()))
        .expect("Amy attempts Cid again");

    // Disconnect Cid and make sure Amy doesn't try to re-connect immediately.
    amy.disconnected(*cid.nid(), Link::Outbound, &reason);
    assert!(!amy.outbox().any(|o| matches!(o, Io::Connect(_, _))));
    // Or even after some short time..
    amy.elapse(MIN_RECONNECTION_DELTA);
    assert!(!amy.outbox().any(|o| matches!(o, Io::Connect(_, _))));
}

#[test]
fn maintain_connections_same_second_loop() {
    use std::io;
    use std::sync::Arc;

    let bob = Peer::bob();
    let mut amy = Peer::amy();
    let reason = DisconnectReason::Dial(Arc::new(io::Error::from(io::ErrorKind::HostUnreachable)));

    amy.connect_to(&bob);

    // Advance clock to make the connection stable.
    // This triggers `idle_connections` which sets `last_success` in the DB to the current time (T).
    amy.elapse(session::CONNECTION_STABLE_THRESHOLD);

    // Bob disconnects.
    // This triggers `maintain_connections`.
    amy.disconnected(*bob.nid(), Link::Outbound, &reason);

    let connects = amy
        .outbox()
        .filter(|o| matches!(o, Io::Connect(id, _) if id == bob.nid()))
        .count();
    assert_eq!(connects, 1, "Amy should attempt to reconnect once");

    // Simulate the dial failing instantly.
    // We DO NOT advance the clock. We just call disconnected again.
    // This triggers `maintain_connections` again.
    // Now `last_success` is T, and `last_attempt` is T.
    amy.disconnected(*bob.nid(), Link::Outbound, &reason);

    // Check if Amy tries to connect again in the exact same second.
    let immediate_retry = amy
        .outbox()
        .any(|o| matches!(o, Io::Connect(id, _) if id == *bob.nid()));

    assert!(
        !immediate_retry,
        "Amy immediately retried a connection when last_success == last_attempt"
    );
}

#[test]
fn seed_repo_subscribe() {
    let mut amy = Peer::amy();
    let bob = Peer::bob();
    let rid = arbitrary::r#gen::<RepoId>(1);

    amy.connect_to(&bob);
    let (cmd, recv) = Command::seed(rid, policy::Scope::default());
    amy.command(cmd);
    assert!(recv.recv().unwrap().unwrap());

    assert_matches!(
        amy.messages(*bob.nid()).next(),
        Some(Message::Subscribe(Subscribe {
            filter,
            since,
            ..
        })) if since == Timestamp::from(*amy.clock()) && filter.contains(&rid)
    );
}

#[test]
fn fetch_missing_inventory_on_gossip() {
    let rid = arbitrary::r#gen::<RepoId>(1);
    let mut amy = Peer::amy();
    let bob = Peer::bob();
    let now = LocalTime::now();

    amy.seed(&rid, node::policy::Scope::All).unwrap();
    amy.connect_to(&bob);
    amy.receive(
        *bob.nid(),
        Message::inventory(
            InventoryAnnouncement {
                inventory: vec![rid].try_into().unwrap(),
                timestamp: now.into(),
            },
            bob.secret_key(),
        ),
    );
    amy.outbox()
        .find(|m| matches!(m, Io::Fetch { rid: other, .. } if other == &rid))
        .unwrap();
}

#[test]
fn fetch_missing_inventory_on_schedule() {
    let rid = arbitrary::r#gen::<RepoId>(1);
    let mut amy = Peer::amy();
    let bob = Peer::bob();
    let now = LocalTime::now();

    amy.seed(&rid, node::policy::Scope::All).unwrap();
    amy.connect_to(&bob);
    amy.receive(
        *bob.nid(),
        Message::inventory(
            InventoryAnnouncement {
                inventory: vec![rid].try_into().unwrap(),
                timestamp: now.into(),
            },
            bob.secret_key(),
        ),
    );
    amy.fetched(
        rid,
        *bob.nid(),
        Err(protocol::worker::FetchError::Io(
            io::ErrorKind::ConnectionReset.into(),
        )),
    );
    amy.outbox().for_each(drop);
    amy.elapse(service::SYNC_INTERVAL);
    amy.outbox()
        .find(|m| matches!(m, Io::Fetch { rid: other, .. } if other == &rid))
        .unwrap();
}

#[test]
fn queued_fetch_max_capacity() {
    let storage = arbitrary::nonempty_storage(3);
    let mut repo_keys = storage.repos.keys();
    let rid1 = *repo_keys.next().unwrap();
    let rid2 = *repo_keys.next().unwrap();
    let rid3 = *repo_keys.next().unwrap();
    let doc = storage.repos.get(&rid1).unwrap().doc.clone();
    let mut amy = Peer::with_storage("amy", AMY, storage);
    let bob = Peer::bob();

    amy.connect_to(&bob);

    // Send the first fetch.
    let (cmd, _recv1) = Command::fetch(rid1, *bob.nid(), DEFAULT_TIMEOUT, None);
    amy.command(cmd);

    // Send the 2nd fetch that will be queued.
    let (cmd, _recv2) = Command::fetch(rid2, *bob.nid(), DEFAULT_TIMEOUT, None);
    amy.command(cmd);

    // Send the 3rd fetch that will be queued.
    let (cmd, _recv3) = Command::fetch(rid3, *bob.nid(), DEFAULT_TIMEOUT, None);
    amy.command(cmd);

    // The first fetch is initiated.
    assert_matches!(amy.fetches().next(), Some((rid, _)) if rid == rid1);
    // We shouldn't send out the 2nd, 3rd fetch while we're doing the 1st fetch.
    assert_matches!(amy.outbox().next(), None);

    // Have enough time pass that Amy sends a "ping" to Bob.
    amy.elapse(KEEP_ALIVE_DELTA);

    // Finish the 1st fetch.
    amy.fetched(rid1, *bob.nid(), Ok(FetchResult::new(doc.clone())));

    // Now the 1st fetch is done, the 2nd fetch is dequeued.
    assert_eq!(amy.fetches().next(), Some((rid2, *bob.nid())));
    // … but not the third.
    assert_matches!(amy.fetches().next(), None);

    // Finish the 2nd fetch.
    amy.fetched(rid2, *bob.nid(), Ok(FetchResult::new(doc)));
    // Now the 2nd fetch is done, the 3rd fetch is dequeued.
    assert_eq!(amy.fetches().next(), Some((rid3, *bob.nid())));
}

// Reproduces the orphaned-fetch failure mode: a fetch is started, but on
// disconnect its result is never delivered and the disconnect skips `cancel`,
// so the `active[rid]` entry is never cleared. The repo can then no longer be
// fetched from any node even though the node keeps running. See
// `wire::Wire::worker_result` (discards the result when the peer isn't
// `Connected`) and `Service::disconnected` (skips `cancel` on a link mismatch).
#[test]
fn orphaned_fetch_blocks_repo_from_all_nodes() {
    let storage = arbitrary::nonempty_storage(1);
    let rid = *storage.repos.keys().next().unwrap();
    let doc = storage.repos.get(&rid).unwrap().doc.clone();
    let mut amy = Peer::with_storage("amy", AMY, storage);
    let bob = Peer::bob();
    let cid = Peer::cid();

    // Amy dials Bob (outbound) and starts fetching the repo, occupying
    // `active[rid]`.
    amy.connect_to(&bob);
    let (cmd, _recv) = Command::fetch(rid, *bob.nid(), DEFAULT_TIMEOUT, None);
    amy.command(cmd);
    assert_matches!(amy.fetches().next(), Some((r, n)) if r == rid && n == *bob.nid());

    // Bob dials Amy (inbound) while the outbound session is still up: a
    // connection conflict. The service overwrites the session's link to inbound.
    amy.connect_from(&bob);

    // The outbound transport, the one the fetch is running over, drops. Because
    // the session's link is now inbound, `Service::disconnected` early-returns
    // without cancelling the fetch, so `active[rid]` survives.
    amy.disconnected(
        *bob.nid(),
        Link::Outbound,
        &DisconnectReason::Session(session::Error::Timeout),
    );

    // Meanwhile the fetch result is never delivered (the `worker_result` discard).
    // The entry is now orphaned: nothing will ever clear it.
    assert!(
        amy.fetcher().active_fetches().contains_key(&rid),
        "active fetch should be orphaned"
    );

    // A different seed offers the same repo. It must not be fetched: the
    // orphaned entry blocks the repo from every node.
    amy.connect_to(&cid);
    let (cmd, _recv) = Command::fetch(rid, *cid.nid(), DEFAULT_TIMEOUT, None);
    amy.command(cmd);
    assert_matches!(amy.fetches().next(), None);

    // Delivering the missing result (what the fix guarantees) clears the entry
    // and the queued fetch from the other node proceeds.
    amy.fetched(rid, *bob.nid(), Ok(FetchResult::new(doc)));
    assert_eq!(amy.fetches().next(), Some((rid, *cid.nid())));
}

#[test]
fn queued_fetch_from_ann_same_rid() {
    let storage = arbitrary::nonempty_storage(1); // We're testing both public and private repos.
    let mut repo_keys = storage.repos.keys();
    let rid = *repo_keys.next().unwrap();

    let mut amy = Peer::with_storage("amy", AMY, storage);
    let bob = Peer::bob();
    let cid = Peer::cid();
    let dan = Peer::dan();

    let oid = arbitrary::oid();
    let ann = RefsAnnouncement {
        rid,
        refs: vec![RefsAt {
            remote: *cid.nid(),
            at: oid,
        }]
        .try_into()
        .unwrap(),
        timestamp: Timestamp::from(*bob.clock()),
    };

    amy.seed(&rid, policy::Scope::All).unwrap();
    amy.connect_to(&bob);
    amy.connect_to(&dan);
    amy.connect_to(&cid);

    // Send the first announcement.
    amy.receive(*bob.nid(), bob.announcement(ann.clone()));
    // Send the 2nd announcement that will be queued.
    amy.receive(*dan.nid(), dan.announcement(ann.clone()));
    // Send the 3rd announcement that will be queued.
    amy.receive(*cid.nid(), cid.announcement(ann));

    // The first fetch is initiated.
    assert_matches!(amy.fetches().next(), Some((rid_, nid_)) if rid_ == rid && nid_ == *bob.nid());
    // We shouldn't send out the 2nd, 3rd fetch while we're doing the 1st fetch.
    assert_matches!(amy.fetches().next(), None);

    // Have enough time pass that Amy sends a "ping" to Bob.
    amy.elapse(KEEP_ALIVE_DELTA);

    let refname = cid
        .nid()
        .to_namespace()
        .join(git::fmt::refname!("refs/sigrefs"));

    // Finish the 1st fetch.
    // Ensure the ref is in the storage and cache.
    let repo = amy.storage_mut().repo_mut(&rid);
    let sigrefs_at = cid.signed_refs_at(repo.identity_root().unwrap());
    repo.remotes.insert(*cid.nid(), sigrefs_at);
    amy.database_mut()
        .refs_mut()
        .set(&rid, cid.nid(), &SIGREFS_BRANCH, oid, LocalTime::now())
        .unwrap();
    amy.fetched(
        rid,
        *bob.nid(),
        Ok(FetchResult {
            updated: vec![RefUpdate::Created {
                name: refname.clone(),
                oid,
            }],
            canonical: protocol::worker::fetch::UpdatedCanonicalRefs::default(),
            namespaces: [*cid.nid()].into_iter().collect(),
            clone: false,
            doc: arbitrary::r#gen(1),
        }),
    );
    // Now the 1st fetch is done, but the 2nd and 3rd fetches are redundant.
    assert_matches!(amy.fetches().next(), None);
}

#[test]
fn queued_fetch_from_command_same_rid() {
    let storage = arbitrary::nonempty_storage(3);
    let mut repo_keys = storage.repos.keys();
    let rid1 = *repo_keys.next().unwrap();

    let mut amy = Peer::with_storage("amy", AMY, storage);
    let bob = Peer::bob();
    let cid = Peer::cid();
    let dan = Peer::dan();

    amy.connect_to(&bob);
    amy.connect_to(&dan);
    amy.connect_to(&cid);

    // Send the first fetch.
    let (cmd, _recv1) = Command::fetch(rid1, *bob.nid(), DEFAULT_TIMEOUT, None);
    amy.command(cmd);

    // Send the 2nd fetch that will be queued.
    let (cmd, _recv2) = Command::fetch(rid1, *dan.nid(), DEFAULT_TIMEOUT, None);
    amy.command(cmd);

    // Send the 3rd fetch that will be queued.
    let (cmd, _recv3) = Command::fetch(rid1, *cid.nid(), DEFAULT_TIMEOUT, None);
    amy.command(cmd);

    // Peers Amy will fetch from.
    let mut peers = [*bob.nid(), *dan.nid(), *cid.nid()]
        .into_iter()
        .collect::<BTreeSet<_>>();

    // The first fetch is initiated.
    let (rid, nid) = amy.fetches().next().unwrap();
    assert_eq!(rid, rid1);
    assert!(peers.remove(&nid));

    // We shouldn't send out the 2nd, 3rd fetch while we're doing the 1st fetch.
    assert_matches!(amy.outbox().next(), None);

    // Have enough time pass that Amy sends a "ping" to Bob.
    amy.elapse(KEEP_ALIVE_DELTA);

    // Finish the 1st fetch.
    amy.fetched(rid1, nid, Ok(arbitrary::r#gen::<FetchResult>(1)));
    // Now the 1st fetch is done, the 2nd fetch is dequeued.
    let (rid, nid) = amy.fetches().next().unwrap();
    assert_eq!(rid, rid1);
    assert!(peers.remove(&nid));

    // … but not the third.
    assert_matches!(amy.fetches().next(), None);

    // Finish the 2nd fetch.
    amy.fetched(rid1, nid, Ok(arbitrary::r#gen::<FetchResult>(1)));
    // Now the 2nd fetch is done, the 3rd fetch is dequeued.
    assert_matches!(amy.fetches().next(), Some((rid, nid)) if rid == rid1 && peers.remove(&nid));
    // All fetches were initiated.
    assert!(peers.is_empty());
}

#[test]
fn refs_synced_event() {
    let temp = tempfile::tempdir().unwrap();
    let storage = Storage::open(temp.path(), fixtures::user()).unwrap();

    let mut amy = Peer::with_storage("amy", AMY, storage.clone());
    let bob = Peer::bob();
    let cid = Peer::with_storage("cid", CID, storage);

    let acme = amy.project("acme", "");
    let events = amy.events();
    let ann = AnnouncementMessage::from(RefsAnnouncement {
        rid: acme,
        refs: vec![RefsAt::new(&amy.storage().repository(acme).unwrap(), *amy.nid()).unwrap()]
            .try_into()
            .unwrap(),
        timestamp: Timestamp::from(*bob.clock()),
    });
    let msg = ann.signed(bob.secret_key());

    amy.seed(&acme, policy::Scope::All).unwrap();
    amy.connect_to(&bob);
    amy.receive(*bob.nid(), Message::Announcement(msg));

    events
        .wait(
            |e| {
                matches!(
                    e,
                    Event::RefsSynced { remote, rid, .. }
                    if rid == &acme && remote == bob.nid()
                )
                .then_some(())
            },
            time::Duration::from_secs(3),
        )
        .unwrap();

    // Now a relayed announcement.
    amy.receive(*bob.nid(), cid.node_announcement());
    amy.receive(*bob.nid(), cid.refs_announcement(acme));

    events
        .wait(
            |e| matches!(e, Event::RefsSynced { remote, .. } if remote == cid.nid()).then_some(()),
            time::Duration::from_secs(3),
        )
        .unwrap();
}

#[test]
fn init_and_seed() {
    let tempdir = tempfile::tempdir().unwrap();

    let storage_amy =
        Storage::open(tempdir.path().join("amy").join("storage"), fixtures::user()).unwrap();
    let (repo, _) = fixtures::repository(tempdir.path().join("working"));
    let mut amy = Peer::with_storage("amy", AMY, storage_amy);

    let storage_bob =
        Storage::open(tempdir.path().join("bob").join("storage"), fixtures::user()).unwrap();
    let mut bob = Peer::with_storage("bob", BOB, storage_bob);

    let storage_cid =
        Storage::open(tempdir.path().join("cid").join("storage"), fixtures::user()).unwrap();
    let mut cid = Peer::with_storage("cid", CID, storage_cid);

    remote::mock::register(amy.nid(), amy.storage().path());
    remote::mock::register(cid.nid(), cid.storage().path());
    remote::mock::register(bob.nid(), bob.storage().path());
    local::register(amy.storage().clone());

    // Amy and Bob connect to Cid.
    amy.command(service::Command::Connect(
        *cid.nid(),
        cid.address(),
        ConnectOptions::default(),
    ));
    bob.command(service::Command::Connect(
        *cid.nid(),
        cid.address(),
        ConnectOptions::default(),
    ));

    // Amy creates a new project.
    let (proj_id, _, _) = rad::init(
        &repo,
        "amy".try_into().unwrap(),
        "amy's repo",
        git::fmt::refname!("master"),
        Visibility::default(),
        amy.secret_key(),
        amy.storage(),
    )
    .unwrap();

    let mut sim = Simulation::new(LocalTime::now(), simulator::Options::default());

    let bob_events = bob.events();

    // Neither Eve nor Bob have Amy's project for now.
    assert!(cid.get(proj_id).unwrap().is_none());
    assert!(bob.get(proj_id).unwrap().is_none());

    // Bob seeds Amy's project.
    let (cmd, receiver) = service::Command::seed(proj_id, policy::Scope::default());
    bob.command(cmd);
    assert!(receiver.recv().unwrap().unwrap());

    // Cid seeds Amy's project.
    let (cmd, receiver) = service::Command::seed(proj_id, policy::Scope::default());
    cid.command(cmd);
    assert!(receiver.recv().unwrap().unwrap());

    // We now expect Cid to fetch Amy's project from Amy.
    // Then we expect Bob to fetch Amy's project from Cid.
    amy.elapse(LocalDuration::from_secs(1)); // Make sure our announcement is fresh.
    let (cmd, _) = service::Command::add_inventory(proj_id);
    amy.command(cmd);

    sim.run_while([&mut amy, &mut bob, &mut cid], |s| !s.is_settled());

    log::debug!(target: "test", "Simulation is over");

    // TODO: Refs should be compared between the two peers.

    log::debug!(target: "test", "Waiting for {} to fetch {} from {}..", *bob.nid(), proj_id,*cid.nid());
    bob_events
        .iter()
        .find(|e| {
            matches!(
                e,
                radicle::node::events::Event::RefsFetched { remote, .. }
                if *remote == *cid.nid()
            )
        })
        .expect("Bob fetched from Cid");

    assert!(cid.storage().get(proj_id).unwrap().is_some());
    assert!(bob.storage().get(proj_id).unwrap().is_some());
}

#[test]
fn prop_inventory_exchange_dense() {
    fn property(amy_inv: MockStorage, bob_inv: MockStorage, cid_inv: MockStorage) {
        let rng = fastrand::Rng::new();
        let amy = Peer::with_storage(
            "amy",
            AMY,
            amy_inv
                .clone()
                .map(|doc| doc.visibility = Visibility::Public),
        );
        let mut bob = Peer::with_storage(
            "bob",
            BOB,
            bob_inv
                .clone()
                .map(|doc| doc.visibility = Visibility::Public),
        );
        let mut cid = Peer::with_storage(
            "cid",
            CID,
            cid_inv
                .clone()
                .map(|doc| doc.visibility = Visibility::Public),
        );
        let mut routing = RandomMap::with_hasher(rng.clone().into());

        for (inv, peer) in &[
            (amy_inv.repos, *amy.nid()),
            (bob_inv.repos, *bob.nid()),
            (cid_inv.repos, *cid.nid()),
        ] {
            for id in inv.keys() {
                routing
                    .entry(*id)
                    .or_insert_with(|| RandomSet::with_hasher(rng.clone().into()))
                    .insert(*peer);
            }
        }

        // Fully-connected.
        bob.command(Command::Connect(
            *amy.nid(),
            amy.address(),
            ConnectOptions::default(),
        ));
        bob.command(Command::Connect(
            *cid.nid(),
            cid.address(),
            ConnectOptions::default(),
        ));
        cid.command(Command::Connect(
            *amy.nid(),
            amy.address(),
            ConnectOptions::default(),
        ));

        let mut peers: RandomMap<_, _> = [(*amy.nid(), amy), (*bob.nid(), bob), (*cid.nid(), cid)]
            .into_iter()
            .collect();
        let mut simulator = Simulation::new(LocalTime::now(), simulator::Options::default());

        simulator.run_while(peers.values_mut(), |s| !s.is_settled());

        for (proj_id, remotes) in &routing {
            for peer in peers.values() {
                let lookup = peer.lookup(*proj_id).unwrap();

                if lookup.local.is_some() {
                    peer.get(*proj_id)
                        .expect("There are no errors querying storage")
                        .expect("The project is available locally");
                } else {
                    for remote in &lookup.remote {
                        peers[remote]
                            .get(*proj_id)
                            .expect("There are no errors querying storage")
                            .expect("The project is available remotely");
                    }
                    assert!(
                        !lookup.remote.is_empty(),
                        "There are remote locations for the project"
                    );
                    assert_eq!(
                        &lookup.remote.into_iter().collect::<RandomSet<_>>(),
                        remotes,
                        "The remotes match the global routing table"
                    );
                }
            }
        }
    }
    qcheck::QuickCheck::new()
        .r#gen(qcheck::Gen::new(5))
        .tests(20)
        .quickcheck(property as fn(MockStorage, MockStorage, MockStorage));
}

#[test]
fn announcement_message_amplification() {
    let mut results = Vec::new();
    let mut rng = fastrand::Rng::new();

    while results.len() < *TEST_CASES {
        let mut amy = Peer::amy();
        let mut bob = Peer::bob();
        let mut cid = Peer::cid();
        let mut dan = Peer::dan();
        let mut eve = Peer::eve();
        let mut sim = Simulation::new(
            LocalTime::now(),
            simulator::Options {
                latency: 0..1, // 0 - 1s
                failure_rate: 0.,
            },
        );
        let rid = r#gen::<RepoId>(1);

        // Make sure the node gossip intervals are not accidentally synchronized.
        amy.elapse(LocalDuration::from_millis(
            rng.u128(0..=service::GOSSIP_INTERVAL.as_millis()),
        ));
        bob.elapse(LocalDuration::from_millis(
            rng.u128(0..=service::GOSSIP_INTERVAL.as_millis()),
        ));
        cid.elapse(LocalDuration::from_millis(
            rng.u128(0..=service::GOSSIP_INTERVAL.as_millis()),
        ));
        dan.elapse(LocalDuration::from_millis(
            rng.u128(0..=service::GOSSIP_INTERVAL.as_millis()),
        ));
        eve.elapse(LocalDuration::from_millis(
            rng.u128(0..=service::GOSSIP_INTERVAL.as_millis()),
        ));

        // Fully-connected network.
        amy.command(Command::Connect(
            *bob.nid(),
            bob.address(),
            ConnectOptions::default(),
        ));
        amy.command(Command::Connect(
            *cid.nid(),
            cid.address(),
            ConnectOptions::default(),
        ));
        amy.command(Command::Connect(
            *dan.nid(),
            dan.address(),
            ConnectOptions::default(),
        ));
        amy.command(Command::Connect(
            *eve.nid(),
            eve.address(),
            ConnectOptions::default(),
        ));
        bob.command(Command::Connect(
            *cid.nid(),
            cid.address(),
            ConnectOptions::default(),
        ));
        bob.command(Command::Connect(
            *dan.nid(),
            dan.address(),
            ConnectOptions::default(),
        ));
        bob.command(Command::Connect(
            *eve.nid(),
            eve.address(),
            ConnectOptions::default(),
        ));
        cid.command(Command::Connect(
            *dan.nid(),
            dan.address(),
            ConnectOptions::default(),
        ));
        cid.command(Command::Connect(
            *eve.nid(),
            eve.address(),
            ConnectOptions::default(),
        ));
        dan.command(Command::Connect(
            *eve.nid(),
            eve.address(),
            ConnectOptions::default(),
        ));

        // Let the nodes connect to each other.
        sim.run_while([&mut amy, &mut bob, &mut cid, &mut dan, &mut eve], |s| {
            s.elapsed() < LocalDuration::from_mins(3)
        });

        // Ensure nodes are all connected; otherwise, skip this test run.
        if amy.sessions().connected().count() != 4 {
            continue;
        }
        if bob.sessions().connected().count() != 4 {
            continue;
        }
        if cid.sessions().connected().count() != 4 {
            continue;
        }
        if dan.sessions().connected().count() != 4 {
            continue;
        }
        if eve.sessions().connected().count() != 4 {
            continue;
        }

        let timestamp = (*amy.clock()).into();
        amy.storage_mut()
            .repos
            .insert(rid, r#gen::<MockRepository>(1));
        let (cmd, _) = Command::add_inventory(rid);
        amy.command(cmd);

        sim.run_while([&mut amy, &mut bob, &mut cid, &mut dan, &mut eve], |s| {
            s.elapsed() < LocalDuration::from_mins(3)
        });

        // Make sure they have the routing table entry.
        for node in [&bob, &cid, &dan, &eve] {
            assert!(
                node.database()
                    .routing()
                    .get(&rid)
                    .unwrap()
                    .contains(amy.nid())
            );
        }

        // Count how many copies of Amy's inventory message have been received by peers.
        let received = sim.messages().iter().filter(|m| {
            matches!(
                m,
                (_, _, Message::Announcement(Announcement {
                    node,
                    message: AnnouncementMessage::Inventory(i),
                    ..
                }))
                if node == amy.nid() && i.inventory.to_vec() == vec![rid] && i.timestamp == timestamp
            )
        });
        results.push(received.count());
    }
    // Calculate the average amplification factor based on all simulation runs.
    let avg = results.iter().sum::<usize>() as f64 / results.len() as f64;
    // Amplification is total divided by minimum, ie. it's a relative metric.
    let amp = avg / 4.;

    // The worse case scenario is (n - 1)^2 messages received for one message announced.
    // In the above case of 5 nodes, this is 4 * 4 = 16 messages. This is an amplification of 4.0.
    // The best case is an amplification of 1.0, ie. each node receives the message once only.
    //
    // By using delayed message propagation though, we can bring this down closer to the minimum.
    // Since every node relays to every peer it did not receive the message from, the best case
    // here is 4 direct messages plus 3 + 2 + 1 + 0 relayed ones, an amplification of 2.5.
    log::debug!(target: "test", "Average message amplification: {amp}");

    assert!(amp < 3.25, "Amplification factor of {amp} is too high");
    assert!(amp >= 1., "Amplification can't be lower than 1");
}

/// A gate that allows only the IP addresses it names.
#[derive(Debug)]
struct OnlyAllows(Vec<std::net::IpAddr>);

impl node::dial::Gate for OnlyAllows {
    fn allows(&self, _target: &node::Address, addr: &std::net::SocketAddr) -> bool {
        self.0.contains(&addr.ip())
    }

    fn resolve(&self, _host: &str, _port: u16) -> io::Result<Vec<std::net::SocketAddr>> {
        Ok(vec![])
    }
}

// heartwood#11 (freedom-core design 0008): an announced IP address the
// gate refuses doesn't enter the address book; a name does, to be checked
// when it is dialled.
#[test]
fn announced_addresses_the_gate_refuses_stay_out_of_the_address_book() {
    let allowed = std::net::IpAddr::from([8, 8, 8, 8]);
    let mut amy = Peer::new_with("amy", AMY, MockStorage::empty(), |config| {
        config.gate = Arc::new(OnlyAllows(vec![allowed]));
    });
    let bob = Peer::bob();
    let cid = Peer::cid();
    amy.connect_to(&bob);

    let addresses: Vec<node::Address> = vec![
        std::net::SocketAddr::from((allowed, 8776)).into(),
        std::net::SocketAddr::from(([9, 9, 9, 9], 8776)).into(),
        "seed.example:8776".parse().unwrap(),
    ];
    let ann = match Message::node(
        NodeAnnouncement {
            version: node::PROTOCOL_VERSION,
            features: node::Features::SEED,
            timestamp: Timestamp::from(*amy.clock()),
            alias: node::Alias::new("cid"),
            addresses: addresses.try_into().unwrap(),
            nonce: 0,
            agent: node::UserAgent::default(),
        }
        .solve(0)
        .unwrap(),
        cid.secret_key(),
    ) {
        Message::Announcement(ann) => ann,
        other => panic!("not an announcement: {other:?}"),
    };
    amy.handle_announcement(bob.nid(), &bob.address(), &ann)
        .unwrap();

    let known = amy
        .database()
        .addresses()
        .get(cid.nid())
        .unwrap()
        .expect("cid is in the address book")
        .addrs
        .into_iter()
        .map(|known| known.addr.to_string())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        known,
        BTreeSet::from(["8.8.8.8:8776".to_owned(), "seed.example:8776".to_owned()])
    );
}

/// Drops `peer`'s policy tables behind the service's back, as a damaged
/// policy database would lose them. The service's next statement finds out
/// and reloads the schema (the store reads that as no policy); every one
/// after it fails.
fn drop_policy_tables<S>(peer: &Peer<S>) {
    let mut db = sqlite::open(peer.policies_path()).unwrap();
    db.set_busy_timeout(10_000).unwrap();
    db.execute(r#"DROP TABLE "seeding"; DROP TABLE "following";"#)
        .unwrap();
}

/// Makes every read and write of `peer`'s policies fail, as a damaged policy
/// database would: its tables are dropped behind the service's back.
fn fail_policies<S>(peer: &Peer<S>)
where
    S: radicle::storage::WriteStorage + 'static,
{
    drop_policy_tables(peer);
    // The service's connection still has the old schema. Its next statement
    // finds out and reloads it (the store reads that as no policy); from then
    // on every statement fails to prepare, which the store reports.
    let rid: RepoId = arbitrary::r#gen(1);
    let _ = peer.policies().seed_policy(&rid);
    assert!(
        peer.policies().seed_policy(&rid).is_err(),
        "the policy store still reads"
    );
}

/// Drains `peer`'s outbox: the error it stopped with, if it stopped, and
/// how many fetches it started.
fn stop_and_fetches<S>(peer: &mut Peer<S>) -> (Option<service::Error>, usize)
where
    S: radicle::storage::WriteStorage + 'static,
{
    let fetches = peer
        .outbox()
        .filter(|io| matches!(io, Io::Fetch { .. }))
        .count();
    (peer.take_fatal(), fetches)
}

// heartwood#12 (freedom-core design 0008): a policy read that fails while a
// queued fetch is dequeued stops the node, and the fetch isn't started.
#[test]
fn a_policy_failure_dequeuing_a_fetch_stops_the_node() {
    let storage = arbitrary::nonempty_storage(2);
    let mut repo_keys = storage.repos.keys();
    let rid1 = *repo_keys.next().unwrap();
    let rid2 = *repo_keys.next().unwrap();
    let doc = storage.repos.get(&rid1).unwrap().doc.clone();
    let mut amy = Peer::with_storage("amy", AMY, storage);
    let bob = Peer::bob();
    amy.connect_to(&bob);

    let (cmd, _recv1) = Command::fetch(rid1, *bob.nid(), DEFAULT_TIMEOUT, None);
    amy.command(cmd);
    let (cmd, _recv2) = Command::fetch(rid2, *bob.nid(), DEFAULT_TIMEOUT, None);
    amy.command(cmd);
    assert_matches!(amy.fetches().next(), Some((rid, _)) if rid == rid1);

    fail_policies(&amy);
    amy.fetched(rid1, *bob.nid(), Ok(FetchResult::new(doc)));

    let (stopped, fetches) = stop_and_fetches(&mut amy);
    assert_matches!(stopped, Some(service::Error::Policy(_)));
    assert_eq!(fetches, 0, "the queued fetch was started");
}

// A policy read that fails on a connected peer's inventory stops the node:
// nothing is fetched, and the announcement isn't relayed.
#[test]
fn a_policy_failure_on_an_inventory_announcement_stops_the_node() {
    let mut amy = Peer::amy();
    let bob = Peer::with_storage("bob", BOB, arbitrary::nonempty_storage(2));
    amy.connect_to(&bob);
    let _ = stop_and_fetches(&mut amy);

    fail_policies(&amy);
    let relayed = amy
        .handle_announcement(
            bob.nid(),
            &bob.address(),
            &match bob.inventory_announcement() {
                Message::Announcement(ann) => ann,
                other => panic!("not an announcement: {other:?}"),
            },
        )
        .expect("a valid announcement");

    assert!(relayed.is_none(), "the announcement is relayed");
    let (stopped, fetches) = stop_and_fetches(&mut amy);
    assert_matches!(stopped, Some(service::Error::Policy(_)));
    assert_eq!(fetches, 0);
}

// A policy read that fails on a refs announcement stops the node: nothing is
// fetched, and the announcement isn't relayed.
#[test]
fn a_policy_failure_on_a_refs_announcement_stops_the_node() {
    let tmp = tempfile::tempdir().unwrap();
    let mut amy = Peer::amy();
    let bob = {
        let secret_key = SigningKey::mock(BOB as usize);
        let storage = fixtures::storage(tmp.path().join("bob"), &secret_key).unwrap();
        Peer::with_storage("bob", BOB, storage)
    };
    let rid = *bob.inventory().iter().next().unwrap();
    amy.seed(&rid, policy::Scope::All).unwrap();
    amy.connect_to(&bob);
    let _ = stop_and_fetches(&mut amy);

    fail_policies(&amy);
    let relayed = amy
        .handle_announcement(
            bob.nid(),
            &bob.address(),
            &match bob.refs_announcement(rid) {
                Message::Announcement(ann) => ann,
                other => panic!("not an announcement: {other:?}"),
            },
        )
        .expect("a valid announcement");

    assert!(relayed.is_none(), "the announcement is relayed");
    let (stopped, fetches) = stop_and_fetches(&mut amy);
    assert_matches!(stopped, Some(service::Error::Policy(_)));
    assert_eq!(fetches, 0);
}

// A policy write that fails answers its command with the error, applies
// nothing else, and doesn't stop the node.
#[test]
fn a_policy_failure_answers_its_command() {
    let mut amy = Peer::amy();
    let bob = Peer::bob();
    amy.connect_to(&bob);
    amy.receive(*bob.nid(), Message::Subscribe(Subscribe::all()));
    let _ = amy.messages(*bob.nid()).count();
    let _ = stop_and_fetches(&mut amy);
    fail_policies(&amy);

    let rid: RepoId = arbitrary::r#gen(1);
    let (cmd, seeded) = Command::seed(rid, policy::Scope::default());
    amy.command(cmd);
    assert!(seeded.recv().unwrap().is_err());
    let (cmd, unseeded) = Command::unseed(rid);
    amy.command(cmd);
    assert!(unseeded.recv().unwrap().is_err());

    let (follow, followed) = command::Responder::oneshot();
    amy.command(Command::Follow(*bob.nid(), None, follow));
    assert!(followed.recv().unwrap().is_err());
    let (unfollow, unfollowed) = command::Responder::oneshot();
    amy.command(Command::Unfollow(*bob.nid(), unfollow));
    assert!(unfollowed.recv().unwrap().is_err());
    let (block, blocked) = command::Responder::oneshot();
    amy.command(Command::Block(*bob.nid(), block));
    assert!(blocked.recv().unwrap().is_err());

    // No subscription went out for the failed seed, no one was disconnected
    // for the failed block, and the node runs on.
    assert_eq!(amy.messages(*bob.nid()).count(), 0);
    for io in amy.outbox() {
        assert!(!matches!(io, Io::Disconnect(..)), "unexpected {io:?}");
    }
    assert!(!amy.is_stopped());
}

// heartwood#12, review round 1: in the followed scope, a refs announcement's
// policy is read again for the namespaces to fetch, and that read failing
// stops the node too.
#[test]
fn a_policy_failure_reading_the_followed_namespaces_stops_the_node() {
    let tmp = tempfile::tempdir().unwrap();
    let mut amy = Peer::new_with("amy", AMY, MockStorage::empty(), |config| {
        config.policy = policy::SeedingPolicy::Allow {
            scope: policy::Scope::Followed,
        };
    });
    let bob = {
        let secret_key = SigningKey::mock(BOB as usize);
        let storage = fixtures::storage(tmp.path().join("bob"), &secret_key).unwrap();
        Peer::with_storage("bob", BOB, storage)
    };
    let rid = *bob.inventory().iter().next().unwrap();
    amy.connect_to(&bob);
    let _ = stop_and_fetches(&mut amy);

    // Unprimed: the first read finds no policy, so the default (followed)
    // applies; the namespaces read after it fails.
    drop_policy_tables(&amy);
    let relayed = amy
        .handle_announcement(
            bob.nid(),
            &bob.address(),
            &match bob.refs_announcement(rid) {
                Message::Announcement(ann) => ann,
                other => panic!("not an announcement: {other:?}"),
            },
        )
        .expect("a valid announcement");

    assert!(relayed.is_none(), "the announcement is relayed");
    let (stopped, fetches) = stop_and_fetches(&mut amy);
    assert_matches!(stopped, Some(service::Error::Namespaces(_)));
    assert_eq!(fetches, 0);
}

// heartwood#12, review round 1: a block policy that can't be read never lets
// a connection through, inbound or outbound, dynamic or persistent: the node
// stops instead.
#[test]
fn an_unreadable_block_policy_stops_an_inbound_connection() {
    let mut amy = Peer::amy();
    let bob = Peer::bob();
    fail_policies(&amy);
    amy.connected(*bob.nid(), bob.address(), Link::Inbound);
    assert_matches!(amy.take_fatal(), Some(service::Error::Policy(_)));
    assert!(amy.sessions().get(bob.nid()).is_none());
}

#[test]
fn an_unreadable_block_policy_stops_an_outbound_connection() {
    let mut amy = Peer::amy();
    let bob = Peer::bob();
    fail_policies(&amy);
    amy.command(Command::Connect(
        *bob.nid(),
        bob.address(),
        ConnectOptions::default(),
    ));
    assert_matches!(amy.take_fatal(), Some(service::Error::Policy(_)));
    assert!(!amy.outbox().any(|io| matches!(io, Io::Connect(..))));
}

#[test]
fn an_unreadable_block_policy_stops_a_dynamic_connection() {
    let mut amy = Peer::amy();
    let bob = Peer::bob();
    amy.import_addresses([&bob]);
    let _ = amy.outbox().count();
    fail_policies(&amy);
    amy.elapse(service::IDLE_INTERVAL);
    assert_matches!(amy.take_fatal(), Some(service::Error::Policy(_)));
    assert!(!amy.outbox().any(|io| matches!(io, Io::Connect(..))));
}

#[test]
fn an_unreadable_block_policy_stops_a_persistent_reconnection() {
    let bob = Peer::bob();
    let mut amy = Peer::amy_with(|config| {
        config.config.connect = [node::config::ConnectAddress::from((
            *bob.nid(),
            bob.address(),
        ))]
        .into_iter()
        .collect();
    });
    amy.connect_to(&bob);
    amy.disconnected(
        *bob.nid(),
        Link::Outbound,
        &DisconnectReason::Connection(Arc::new(io::Error::from(io::ErrorKind::ConnectionReset))),
    );
    let _ = amy.outbox().count();
    fail_policies(&amy);
    amy.elapse(LocalDuration::from_mins(10));
    assert_matches!(amy.take_fatal(), Some(service::Error::Policy(_)));
    assert!(!amy.outbox().any(|io| matches!(io, Io::Connect(..))));
}

// heartwood#12, review round 1: once stopped, the service does nothing more:
// a command's responder is dropped unanswered, and a message is ignored.
#[test]
fn a_stopped_service_does_nothing_more() {
    let mut amy = Peer::amy();
    let bob = Peer::with_storage("bob", BOB, arbitrary::nonempty_storage(2));
    amy.connect_to(&bob);
    let _ = amy.outbox().count();
    fail_policies(&amy);
    amy.connected(*Peer::dan().nid(), Peer::dan().address(), Link::Inbound);
    assert!(amy.is_stopped());

    let (cmd, receiver) = Command::seed(arbitrary::r#gen(1), policy::Scope::default());
    amy.command(cmd);
    assert!(
        receiver.recv().is_err(),
        "a stopped service answered a command"
    );
    // A node announcement Bob relays isn't stored.
    let cid = Peer::cid();
    amy.receive(*bob.nid(), cid.node_announcement());
    amy.elapse(service::IDLE_INTERVAL);
    assert_eq!(amy.outbox().count(), 0, "a stopped service did more");
    assert!(
        amy.database().addresses().get(cid.nid()).unwrap().is_none(),
        "a stopped service stored an announcement"
    );
}

/// A peer whose storage holds three repositories of its own, signed with
/// its own key.
fn gated_peer(tmp: &std::path::Path) -> Peer<Storage> {
    gated_peer_as(tmp, AMY)
}

/// A peer like [`gated_peer`]'s, with the key of `id`, so that its
/// repositories have IDs of their own. A test that holds work at a seam,
/// keyed by repository across the tests running at once, needs that.
fn gated_peer_as(tmp: &std::path::Path, id: u8) -> Peer<Storage> {
    let signer = SigningKey::mock(id as usize);
    let storage = fixtures::storage(tmp.join("amy"), &signer).unwrap();
    Peer::with_storage("amy", id, storage)
}

#[test]
// freedom-core design 0008 ("The escape"): a repository being repaired or
// quarantined takes no seeding policy, whatever asks, so that none is written
// while the host removes it. It takes one again once it opens.
fn gate_refuses_a_seed_until_the_repository_opens() {
    use node::gate::{Quarantine, RepoState};

    let mut amy = Peer::amy();
    let rid: RepoId = arbitrary::r#gen(1);
    let gate = amy.repositories().clone();
    for state in [
        RepoState::Repairing,
        RepoState::Quarantined(Quarantine::Cache),
        RepoState::Quarantined(Quarantine::Namespace),
    ] {
        gate.close(rid, state, time::Duration::ZERO).unwrap();
        amy.command(Command::Gate(rid, state));
        for scope in [policy::Scope::All, policy::Scope::Followed] {
            let (cmd, seeded) = Command::seed(rid, scope);
            amy.command(cmd);
            let refused = seeded.recv().unwrap();
            assert!(refused.is_err(), "{state}: {refused:?}");
            assert!(!amy.policies().is_seeding(&rid).unwrap(), "{state}");
        }
    }

    gate.open(rid);
    amy.command(Command::Gate(rid, RepoState::Open));
    let (cmd, seeded) = Command::seed(rid, policy::Scope::All);
    amy.command(cmd);
    assert!(seeded.recv().unwrap().unwrap());
    assert!(amy.policies().is_seeding(&rid).unwrap());
}

#[test]
// Review of heartwood #26, round 2: a quarantined repository's unseed leaves it
// seeding under a permissive default seeding policy. The removal's first step
// (`Config::stop_seeding`, in `remove_repo`) stops it whatever the default,
// and it stays unseeded once its gate opens. Under a blocking default, a seed
// of the user's own seeds it anew; under a permissive one, the removal's
// block stands, and a seed doesn't lift it. Round 3: an unblock through the
// node does, and the repository is seeded again.
fn gate_a_removed_repository_stays_unseeded_once_it_opens() {
    use node::gate::{Quarantine, RepoState};

    for default in [
        policy::SeedingPolicy::Block,
        policy::SeedingPolicy::Allow {
            scope: policy::Scope::All,
        },
    ] {
        let mut amy = Peer::amy_with(|config| config.policy = default);
        let rid: RepoId = arbitrary::r#gen(1);
        let (cmd, seeded) = Command::seed(rid, policy::Scope::All);
        amy.command(cmd);
        assert!(seeded.recv().unwrap().unwrap());

        let gate = amy.repositories().clone();
        let state = RepoState::Quarantined(Quarantine::Namespace);
        gate.close(rid, state, time::Duration::ZERO).unwrap();
        amy.command(Command::Gate(rid, state));
        let (cmd, unseeded) = Command::unseed(rid);
        amy.command(cmd);
        assert!(unseeded.recv().unwrap().unwrap());
        // The unseed alone leaves it seeding under a permissive default.
        assert_eq!(
            amy.policies().is_seeding(&rid).unwrap(),
            default.is_allow(),
            "{default:?}"
        );

        // The removal's first step, in the node's policy database.
        policy::config::Config::new(
            default,
            policy::store::Store::open(amy.policies_path()).unwrap(),
        )
        .stop_seeding(&rid)
        .unwrap();
        gate.open(rid);
        amy.command(Command::Gate(rid, RepoState::Open));
        assert!(!amy.policies().is_seeding(&rid).unwrap(), "{default:?}");

        let (cmd, seeded) = Command::seed(rid, policy::Scope::All);
        amy.command(cmd);
        assert!(seeded.recv().unwrap().is_ok());
        assert_eq!(
            amy.policies().is_seeding(&rid).unwrap(),
            !default.is_allow(),
            "{default:?}"
        );

        // The live unblock: through the node, with the repository open. Under
        // a blocking default the seed has replaced the removal's lack of a
        // policy, and there is no block to remove.
        let (cmd, unblocked) = Command::unblock_repo(rid);
        amy.command(cmd);
        assert_eq!(
            unblocked.recv().unwrap().unwrap(),
            default.is_allow(),
            "{default:?}"
        );
        let (cmd, seeded) = Command::seed(rid, policy::Scope::All);
        amy.command(cmd);
        assert!(seeded.recv().unwrap().is_ok());
        assert!(amy.policies().is_seeding(&rid).unwrap(), "{default:?}");
        assert_eq!(
            amy.policies().seed_policy(&rid).unwrap().policy,
            policy::SeedingPolicy::Allow {
                scope: policy::Scope::All
            },
            "{default:?}"
        );
    }
}

#[test]
// Review of heartwood #26, round 3: under a permissive default, removing a
// repository's block seeds it, so an unblock through the node is gated as a
// seed is. While the repository is being repaired or quarantined, its block,
// which the removal may have just written, stays; once it opens, it goes.
fn gate_refuses_an_unblock_until_the_repository_opens() {
    use node::gate::{Quarantine, RepoState};

    let default = policy::SeedingPolicy::Allow {
        scope: policy::Scope::All,
    };
    let mut amy = Peer::amy_with(|config| config.policy = default);
    let rid: RepoId = arbitrary::r#gen(1);
    let mut policies = policy::config::Config::new(
        default,
        policy::store::Store::open(amy.policies_path()).unwrap(),
    );
    assert!(policies.stop_seeding(&rid).unwrap());
    assert!(!amy.policies().is_seeding(&rid).unwrap());

    let gate = amy.repositories().clone();
    for state in [
        RepoState::Repairing,
        RepoState::Quarantined(Quarantine::Cache),
        RepoState::Quarantined(Quarantine::Namespace),
    ] {
        gate.close(rid, state, time::Duration::ZERO).unwrap();
        amy.command(Command::Gate(rid, state));
        let (cmd, unblocked) = Command::unblock_repo(rid);
        amy.command(cmd);
        let refused = unblocked.recv().unwrap();
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.to_string().contains(&state.to_string())),
            "{state}: {refused:?}"
        );
        assert!(!amy.policies().is_seeding(&rid).unwrap(), "{state}");
    }

    gate.open(rid);
    amy.command(Command::Gate(rid, RepoState::Open));
    let (cmd, unblocked) = Command::unblock_repo(rid);
    amy.command(cmd);
    assert!(unblocked.recv().unwrap().unwrap());
    assert!(amy.policies().is_seeding(&rid).unwrap());
}

#[test]
// Review of heartwood #26, round 3: an unblock holds its pass across its
// policy write, as a seed does. A close while one is written is busy, admits
// no new one, and returns once it is done.
fn gate_closing_waits_for_an_unblock_under_way() {
    use node::gate::{Busy, Purpose};
    use protocol::service::seams::Point;

    let default = policy::SeedingPolicy::Allow {
        scope: policy::Scope::All,
    };
    let tmp = tempfile::tempdir().unwrap();
    let signer = SigningKey::mock(AMY as usize);
    let storage = fixtures::storage(tmp.path().join("amy"), &signer).unwrap();
    let mut amy = Peer::new_with("amy", AMY, storage, |config| config.policy = default);
    let rid: RepoId = arbitrary::r#gen(1);
    policy::config::Config::new(
        default,
        policy::store::Store::open(amy.policies_path()).unwrap(),
    )
    .stop_seeding(&rid)
    .unwrap();
    let (cmd, unblocked) = Command::unblock_repo(rid);
    let (busy, admitted, closed) =
        close_while_held(&mut amy, Point::Unblock, rid, Purpose::Mutate, |amy| {
            amy.command(cmd)
        });
    assert_eq!(busy, Err(Busy { rid, passes: 1 }));
    assert!(!admitted, "a new unblock was admitted");
    assert_eq!(closed, Ok(()));
    // Admitted before the close, it was written.
    assert!(unblocked.recv().unwrap().unwrap());
    assert!(amy.policies().is_seeding(&rid).unwrap());
}

#[test]
// Review of heartwood #26, round 1: a seed holds its pass across its policy
// write. A close while one is written is busy, admits no new seed, and returns
// once the seed is done: a close that has returned has every seed admitted
// before it written.
fn gate_closing_waits_for_a_seed_under_way() {
    use node::gate::{Busy, Purpose};
    use protocol::service::seams::Point;

    let tmp = tempfile::tempdir().unwrap();
    let mut amy = gated_peer_as(tmp.path(), 204);
    let rid: RepoId = arbitrary::r#gen(1);
    let (cmd, seeded) = Command::seed(rid, policy::Scope::All);
    let (busy, admitted, closed) =
        close_while_held(&mut amy, Point::Seed, rid, Purpose::Mutate, |amy| {
            amy.command(cmd)
        });
    assert_eq!(busy, Err(Busy { rid, passes: 1 }));
    assert!(!admitted, "a new seed was admitted");
    assert_eq!(closed, Ok(()));
    // Admitted before the close, it was written.
    assert!(seeded.recv().unwrap().unwrap());
    assert!(amy.policies().is_seeding(&rid).unwrap());
}

#[test]
// A repository's seeding policy can still change while it is closed by
// unseeding: a removal unseeds it, and nothing seeds it back.
fn gate_lets_a_closed_repository_be_unseeded() {
    use node::gate::{Quarantine, RepoState};

    let mut amy = Peer::amy();
    let rid: RepoId = arbitrary::r#gen(1);
    let (cmd, seeded) = Command::seed(rid, policy::Scope::All);
    amy.command(cmd);
    assert!(seeded.recv().unwrap().unwrap());

    let gate = amy.repositories().clone();
    let state = RepoState::Quarantined(Quarantine::Namespace);
    gate.close(rid, state, time::Duration::ZERO).unwrap();
    amy.command(Command::Gate(rid, state));
    let (cmd, unseeded) = Command::unseed(rid);
    amy.command(cmd);
    assert!(unseeded.recv().unwrap().unwrap());
    assert!(!amy.policies().is_seeding(&rid).unwrap());
}

#[test]
// heartwood#14 (freedom-core design 0008): a fetch of a repository being
// repaired waits for it to open again, then runs.
fn gate_defers_a_fetch_until_the_repository_opens() {
    let storage = arbitrary::nonempty_storage(1);
    let rid = *storage.repos.keys().next().unwrap();
    let doc = storage.repos.get(&rid).unwrap().doc.clone();
    let mut amy = Peer::with_storage("amy", AMY, storage);
    let bob = Peer::bob();
    amy.connect_to(&bob);
    let gate = amy.repositories().clone();

    gate.close(rid, node::gate::RepoState::Repairing, time::Duration::ZERO)
        .unwrap();
    let (cmd, result) = Command::fetch(rid, *bob.nid(), DEFAULT_TIMEOUT, None);
    amy.command(cmd);
    assert_matches!(amy.fetches().next(), None);
    assert!(result.try_recv().is_err(), "it waits");

    gate.open(rid);
    amy.command(Command::Gate(rid, node::gate::RepoState::Open));
    assert_eq!(amy.fetches().next(), Some((rid, *bob.nid())));
    amy.fetched(rid, *bob.nid(), Ok(FetchResult::new(doc)));
    assert_matches!(result.try_recv(), Ok(Ok(node::FetchResult::Success { .. })));
}

#[test]
// heartwood#14: a fetch that reached a worker after its repository closed for
// repair waits for it to open again, then runs.
fn gate_defers_a_fetch_a_worker_found_closed() {
    let storage = arbitrary::nonempty_storage(1);
    let rid = *storage.repos.keys().next().unwrap();
    let doc = storage.repos.get(&rid).unwrap().doc.clone();
    let mut amy = Peer::with_storage("amy", AMY, storage);
    let bob = Peer::bob();
    amy.connect_to(&bob);
    let gate = amy.repositories().clone();

    let (cmd, result) = Command::fetch(rid, *bob.nid(), DEFAULT_TIMEOUT, None);
    amy.command(cmd);
    assert_eq!(amy.fetches().next(), Some((rid, *bob.nid())));
    let repairing = node::gate::RepoState::Repairing;
    gate.close(rid, repairing, time::Duration::ZERO).unwrap();
    amy.fetched(
        rid,
        *bob.nid(),
        Err(protocol::worker::FetchError::Closed {
            rid,
            state: repairing,
        }),
    );
    assert!(result.try_recv().is_err(), "it waits");
    assert_matches!(amy.fetches().next(), None);

    gate.open(rid);
    amy.command(Command::Gate(rid, node::gate::RepoState::Open));
    assert_eq!(amy.fetches().next(), Some((rid, *bob.nid())));
    amy.fetched(rid, *bob.nid(), Ok(FetchResult::new(doc)));
    assert_matches!(result.try_recv(), Ok(Ok(node::FetchResult::Success { .. })));
}

#[test]
// heartwood#14: a fetch of a quarantined repository is refused, and fetches
// waiting for its repair fail once it is quarantined.
fn gate_refuses_a_fetch_of_a_quarantined_repository() {
    use node::gate::{Quarantine, RepoState};

    let storage = arbitrary::nonempty_storage(1);
    let rid = *storage.repos.keys().next().unwrap();
    let mut amy = Peer::with_storage("amy", AMY, storage);
    let bob = Peer::bob();
    amy.connect_to(&bob);
    let gate = amy.repositories().clone();

    gate.close(rid, RepoState::Repairing, time::Duration::ZERO)
        .unwrap();
    let (cmd, waiting) = Command::fetch(rid, *bob.nid(), DEFAULT_TIMEOUT, None);
    amy.command(cmd);
    let quarantined = RepoState::Quarantined(Quarantine::Cache);
    gate.close(rid, quarantined, time::Duration::ZERO).unwrap();
    amy.command(Command::Gate(rid, quarantined));
    assert_matches!(
        waiting.try_recv(),
        Ok(Ok(node::FetchResult::Failed { reason })) if reason.contains("quarantined")
    );

    let (cmd, refused) = Command::fetch(rid, *bob.nid(), DEFAULT_TIMEOUT, None);
    amy.command(cmd);
    assert_matches!(
        refused.try_recv(),
        Ok(Ok(node::FetchResult::Failed { reason })) if reason.contains("quarantined")
    );
    assert_matches!(amy.fetches().next(), None);
}

#[test]
// heartwood#14: refs of a repository being repaired are announced once it
// opens again, not before; a repository quarantined for its cache is still
// announced, and one quarantined for a namespace isn't.
fn gate_holds_back_refs_announcements() {
    use node::gate::{Quarantine, RepoState};

    let tmp = tempfile::tempdir().unwrap();
    let mut amy = gated_peer(tmp.path());
    let bob = Peer::bob();
    let rid = *amy.inventory().iter().next().unwrap();
    amy.connect_to(&bob);
    // Bob takes every announcement.
    amy.receive(*bob.nid(), Message::Subscribe(Subscribe::all()));
    amy.messages(*bob.nid()).for_each(drop);
    let gate = amy.repositories().clone();
    let refs = |amy: &mut Peer<Storage>| {
        amy.messages(*bob.nid())
            .filter(|m| {
                matches!(
                    m,
                    Message::Announcement(Announcement {
                        message: AnnouncementMessage::Refs(RefsAnnouncement { rid: r, .. }),
                        ..
                    }) if *r == rid
                )
            })
            .count()
    };
    let announce = |amy: &mut Peer<Storage>| {
        let (cmd, result) = Command::announce_refs(rid, [*amy.nid()].into());
        amy.command(cmd);
        result.try_recv().unwrap()
    };

    gate.close(rid, RepoState::Repairing, time::Duration::ZERO)
        .unwrap();
    assert!(announce(&mut amy).is_err());
    assert_eq!(refs(&mut amy), 0);
    gate.open(rid);
    amy.command(Command::Gate(rid, RepoState::Open));
    assert_eq!(refs(&mut amy), 1, "announced once it opened");

    let cache = RepoState::Quarantined(Quarantine::Cache);
    gate.close(rid, cache, time::Duration::ZERO).unwrap();
    amy.command(Command::Gate(rid, cache));
    assert!(announce(&mut amy).is_ok());
    assert_eq!(refs(&mut amy), 1);

    let namespace = RepoState::Quarantined(Quarantine::Namespace);
    gate.close(rid, namespace, time::Duration::ZERO).unwrap();
    amy.command(Command::Gate(rid, namespace));
    assert!(announce(&mut amy).is_err());
    assert_eq!(refs(&mut amy), 0);
}

#[test]
// heartwood#14: a repository quarantined for a namespace leaves the
// inventory, and comes back once it opens.
fn gate_leaves_a_namespace_quarantine_out_of_the_inventory() {
    use node::gate::{Quarantine, RepoState};

    let tmp = tempfile::tempdir().unwrap();
    let mut amy = gated_peer(tmp.path());
    let bob = Peer::bob();
    let rid = *amy.inventory().iter().next().unwrap();
    amy.connect_to(&bob);
    let gate = amy.repositories().clone();
    let last = |amy: &mut Peer<Storage>| {
        amy.inventory_announcements(*bob.nid())
            .filter_map(|m| match m {
                Message::Announcement(Announcement {
                    message: AnnouncementMessage::Inventory(InventoryAnnouncement { inventory, .. }),
                    ..
                }) => Some(inventory.iter().copied().collect::<BTreeSet<_>>()),
                _ => None,
            })
            .last()
    };
    assert!(amy.inventory().contains(&rid));

    // Being repaired, or quarantined for its cache, it stays in.
    for state in [
        RepoState::Repairing,
        RepoState::Quarantined(Quarantine::Cache),
    ] {
        gate.close(rid, state, time::Duration::ZERO).unwrap();
        amy.command(Command::Gate(rid, state));
        assert_eq!(last(&mut amy), None, "{state}: no new inventory");
    }
    let namespace = RepoState::Quarantined(Quarantine::Namespace);
    gate.close(rid, namespace, time::Duration::ZERO).unwrap();
    amy.command(Command::Gate(rid, namespace));
    assert!(!last(&mut amy).unwrap().contains(&rid));

    gate.open(rid);
    amy.command(Command::Gate(rid, RepoState::Open));
    assert!(last(&mut amy).unwrap().contains(&rid));
}

#[test]
// Review of heartwood #7, round 1: a fetch a worker found closed goes through
// the gate again when its result comes back, whatever the state is by then.
// Reopened before the result arrives, the fetch runs at once, and its
// responder is answered once.
fn gate_a_fetch_found_closed_runs_again_once_reopened() {
    let storage = arbitrary::nonempty_storage(1);
    let rid = *storage.repos.keys().next().unwrap();
    let doc = storage.repos.get(&rid).unwrap().doc.clone();
    let mut amy = Peer::with_storage("amy", AMY, storage);
    let bob = Peer::bob();
    amy.connect_to(&bob);
    let gate = amy.repositories().clone();

    let (cmd, result) = Command::fetch(rid, *bob.nid(), DEFAULT_TIMEOUT, None);
    amy.command(cmd);
    assert_eq!(amy.fetches().next(), Some((rid, *bob.nid())));
    let repairing = node::gate::RepoState::Repairing;
    gate.close(rid, repairing, time::Duration::ZERO).unwrap();
    amy.command(Command::Gate(rid, repairing));
    // It opens again before the worker's result comes back.
    gate.open(rid);
    amy.command(Command::Gate(rid, node::gate::RepoState::Open));
    amy.fetched(
        rid,
        *bob.nid(),
        Err(protocol::worker::FetchError::Closed {
            rid,
            state: repairing,
        }),
    );
    assert!(
        result.try_recv().is_err(),
        "the fetch failed instead of running again"
    );
    assert_eq!(amy.fetches().next(), Some((rid, *bob.nid())));
    amy.fetched(rid, *bob.nid(), Ok(FetchResult::new(doc)));
    assert_matches!(result.try_recv(), Ok(Ok(node::FetchResult::Success { .. })));
    assert!(result.try_recv().is_err(), "answered twice");
}

/// The repositories of each inventory in `messages`, in order.
fn inventories(messages: impl Iterator<Item = Message>) -> Vec<BTreeSet<RepoId>> {
    messages
        .filter_map(|m| match m {
            Message::Announcement(Announcement {
                message: AnnouncementMessage::Inventory(InventoryAnnouncement { inventory, .. }),
                ..
            }) => Some(inventory.iter().copied().collect()),
            _ => None,
        })
        .collect()
}

/// How many refs announcements of `rid` by `node` are in `messages`.
fn refs_of(
    messages: impl Iterator<Item = Message>,
    rid: RepoId,
    node: radicle::node::NodeId,
) -> usize {
    messages
        .filter(|m| {
            matches!(
                m,
                Message::Announcement(Announcement {
                    node: n,
                    message: AnnouncementMessage::Refs(RefsAnnouncement { rid: r, .. }),
                    ..
                }) if *r == rid && *n == node
            )
        })
        .count()
}

#[test]
// Review of heartwood #7, round 2: our own stored announcements are replayed
// to a subscriber only as the gate lets them through when it subscribes. A
// repository quarantined for its cache is replayed as before; one quarantined
// for a namespace isn't.
fn gate_a_namespace_quarantine_s_stored_refs_arent_replayed() {
    use node::gate::{Quarantine, RepoState};

    let tmp = tempfile::tempdir().unwrap();
    let mut amy = gated_peer(tmp.path());
    let nid = *amy.nid();
    let rid = *amy.inventory().iter().next().unwrap();
    let (bob, cid, eve) = (Peer::bob(), Peer::cid(), Peer::eve());
    let gate = amy.repositories().clone();
    // Amy's refs of it are stored, while it is open.
    let (cmd, result) = Command::announce_refs(rid, [nid].into());
    amy.command(cmd);
    result.try_recv().unwrap().unwrap();
    let replayed = |amy: &mut Peer<Storage>, peer: &Peer<MockStorage>| {
        amy.connect_to(peer);
        amy.receive(*peer.nid(), Message::Subscribe(Subscribe::all()));
        refs_of(amy.messages(*peer.nid()), rid, nid)
    };
    assert_eq!(replayed(&mut amy, &bob), 1, "open: replayed");

    let cache = RepoState::Quarantined(Quarantine::Cache);
    gate.close(rid, cache, time::Duration::ZERO).unwrap();
    amy.command(Command::Gate(rid, cache));
    assert_eq!(
        replayed(&mut amy, &cid),
        1,
        "quarantined for its cache: replayed"
    );

    let namespace = RepoState::Quarantined(Quarantine::Namespace);
    gate.close(rid, namespace, time::Duration::ZERO).unwrap();
    amy.command(Command::Gate(rid, namespace));
    assert_eq!(
        replayed(&mut amy, &eve),
        0,
        "quarantined for a namespace: replayed"
    );
}

#[test]
// Review of heartwood #7, round 2: an inventory sent after a close to a
// namespace quarantine has returned leaves the repository out, even before
// the reactor hears of the close: a stored inventory replayed to a
// subscriber, a new peer's initial inventory, and the announcement to the
// peers already connected. One being repaired stays in.
fn gate_an_inventory_sent_before_the_reactor_hears_of_a_close_leaves_it_out() {
    use node::gate::{Quarantine, RepoState};

    let tmp = tempfile::tempdir().unwrap();
    let mut amy = gated_peer(tmp.path());
    let rid = *amy.inventory().iter().next().unwrap();
    let (bob, cid, eve) = (Peer::bob(), Peer::cid(), Peer::eve());
    let gate = amy.repositories().clone();
    // Being repaired, it stays in, as it is still served.
    gate.close(rid, RepoState::Repairing, time::Duration::ZERO)
        .unwrap();
    amy.connected(*cid.nid(), cid.address(), Link::Inbound);
    assert!(inventories(amy.messages(*cid.nid()))[0].contains(&rid));
    gate.open(rid);
    amy.command(Command::Gate(rid, RepoState::Open));

    amy.connect_to(&bob);
    // Amy's inventory, with it, is stored.
    amy.command(Command::AnnounceInventory);
    assert!(inventories(amy.messages(*bob.nid()))[0].contains(&rid));

    // Closed, and the reactor hasn't heard yet.
    let namespace = RepoState::Quarantined(Quarantine::Namespace);
    gate.close(rid, namespace, time::Duration::ZERO).unwrap();
    amy.receive(*bob.nid(), Message::Subscribe(Subscribe::all()));
    let replayed = inventories(amy.messages(*bob.nid()));
    assert!(
        replayed.iter().all(|inventory| !inventory.contains(&rid)),
        "a stored inventory with it was replayed: {replayed:?}"
    );
    amy.connected(*eve.nid(), eve.address(), Link::Inbound);
    let initial = inventories(amy.messages(*eve.nid()));
    assert_eq!(initial.len(), 1);
    assert!(!initial[0].contains(&rid), "the initial inventory holds it");
    let announced = inventories(amy.messages(*bob.nid()));
    assert_eq!(announced.len(), 1);
    assert!(
        !announced[0].contains(&rid),
        "the announced inventory holds it"
    );

    // Once the reactor hears, there is nothing more to announce, and the
    // inventory comes back once it opens.
    amy.command(Command::Gate(rid, namespace));
    assert!(inventories(amy.messages(*bob.nid())).is_empty());
    gate.open(rid);
    amy.command(Command::Gate(rid, RepoState::Open));
    assert!(inventories(amy.messages(*bob.nid()))[0].contains(&rid));
}

/// Lets work held at `point` go however a test ends.
struct Release(protocol::service::seams::Point, RepoId);

impl Drop for Release {
    fn drop(&mut self) {
        protocol::service::seams::release(self.0, self.1);
    }
}

/// Holds the work at `point` on `rid` that `trigger` starts: while it waits,
/// with its pass, closes `rid` for a namespace with a short timeout, and
/// tries for a pass of `purpose`; then lets it go, and closes again. What
/// each gave.
fn close_while_held(
    amy: &mut Peer<Storage>,
    point: protocol::service::seams::Point,
    rid: RepoId,
    purpose: node::gate::Purpose,
    trigger: impl FnOnce(&mut Peer<Storage>),
) -> (
    Result<(), node::gate::Busy>,
    bool,
    Result<(), node::gate::Busy>,
) {
    use node::gate::{Quarantine, RepoState};
    use protocol::service::seams;

    let gate = amy.repositories().clone();
    seams::hold(point, rid);
    let _release = Release(point, rid);
    let closing = std::thread::spawn(move || {
        let _release = Release(point, rid);
        let until = time::Instant::now() + time::Duration::from_secs(10);
        while !seams::waiting(point, rid) {
            assert!(
                time::Instant::now() < until,
                "the work never reached {point:?}"
            );
            std::thread::sleep(time::Duration::from_millis(5));
        }
        let namespace = RepoState::Quarantined(Quarantine::Namespace);
        let busy = gate.close(rid, namespace, time::Duration::from_millis(200));
        let admitted = gate.admit(rid, purpose).is_some();
        seams::release(point, rid);
        (
            busy,
            admitted,
            gate.close(rid, namespace, time::Duration::from_secs(10)),
        )
    });
    trigger(amy);
    closing.join().unwrap()
}

#[test]
// Review of heartwood #7, round 2: a refs announcement holds its pass until
// it is queued. A close to a namespace quarantine while it is under way is
// busy, and returns once it is done.
fn gate_closing_waits_for_a_refs_announcement_under_way() {
    use node::gate::{Busy, Purpose};
    use protocol::service::seams::Point;

    let tmp = tempfile::tempdir().unwrap();
    let mut amy = gated_peer_as(tmp.path(), 201);
    let nid = *amy.nid();
    let rid = *amy.inventory().iter().next().unwrap();
    let bob = Peer::bob();
    amy.connect_to(&bob);
    amy.receive(*bob.nid(), Message::Subscribe(Subscribe::all()));
    amy.messages(*bob.nid()).for_each(drop);

    let (cmd, result) = Command::announce_refs(rid, [nid].into());
    let (busy, admitted, closed) =
        close_while_held(&mut amy, Point::Announce, rid, Purpose::Announce, |amy| {
            amy.command(cmd)
        });
    assert_eq!(busy, Err(Busy { rid, passes: 1 }));
    assert!(!admitted, "a new announcement was admitted");
    assert_eq!(closed, Ok(()));
    // Admitted before the close, it was made.
    assert!(result.try_recv().unwrap().is_ok());
    assert_eq!(refs_of(amy.messages(*bob.nid()), rid, nid), 1);
}

#[test]
// Review of heartwood #7, round 2: an inventory holds its passes until it is
// queued, both a new peer's initial inventory and an announcement. A close to
// a namespace quarantine while one is under way is busy, and returns once it
// is done.
fn gate_closing_waits_for_an_inventory_under_way() {
    use node::gate::{Busy, Purpose};
    use protocol::service::seams::Point;

    let eve = Peer::eve();
    for (announce, id) in [(false, 202), (true, 203)] {
        let tmp = tempfile::tempdir().unwrap();
        let mut amy = gated_peer_as(tmp.path(), id);
        let rid = *amy.inventory().iter().next().unwrap();
        let bob = Peer::bob();
        amy.connect_to(&bob);
        amy.messages(*bob.nid()).for_each(drop);

        let (busy, admitted, closed) =
            close_while_held(&mut amy, Point::Inventory, rid, Purpose::Inventory, |amy| {
                if announce {
                    amy.command(Command::AnnounceInventory);
                } else {
                    amy.connected(*eve.nid(), eve.address(), Link::Inbound);
                }
            });
        assert_eq!(busy, Err(Busy { rid, passes: 1 }), "announce: {announce}");
        assert!(!admitted, "announce: {announce}");
        assert_eq!(closed, Ok(()), "announce: {announce}");
    }
}

/// Amy, under the inventory mode `mode`, with a storage of repositories
/// created by the key of `creator`, all of which she seeds.
fn inventory_mode_peer(tmp: &std::path::Path, mode: InventoryMode, creator: u8) -> Peer<Storage> {
    let signer = SigningKey::mock(creator as usize);
    let storage = fixtures::storage(tmp.join("amy"), &signer).unwrap();
    Peer::new_with("amy", AMY, storage, |config| config.config.inventory = mode)
}

/// The repositories of `seeded` that `messages` name to their peer: in an
/// inventory, in a subscription filter that doesn't match every repository,
/// or in a refs announcement with refs of a namespace other than `local`'s.
/// The refs of `local`'s own namespace are its own writes, which it announces
/// whatever its inventory mode.
fn seeded_named(
    messages: impl Iterator<Item = Message>,
    seeded: &BTreeSet<RepoId>,
    local: &radicle::node::NodeId,
) -> BTreeSet<RepoId> {
    let mut named = BTreeSet::new();
    for message in messages {
        match message {
            Message::Announcement(Announcement {
                message: AnnouncementMessage::Inventory(inventory),
                ..
            }) => named.extend(inventory.inventory.iter().filter(|r| seeded.contains(r))),
            Message::Announcement(Announcement {
                message: AnnouncementMessage::Refs(refs),
                ..
            }) => {
                if seeded.contains(&refs.rid) && refs.refs.iter().any(|r| r.remote != *local) {
                    named.insert(refs.rid);
                }
            }
            Message::Subscribe(subscribe) if subscribe.filter != Filter::default() => {
                named.extend(seeded.iter().filter(|r| subscribe.filter.contains(r)))
            }
            _ => {}
        }
    }
    named
}

/// How many messages of `messages` are inventories and subscriptions.
fn inventories_and_subscriptions(messages: &[Message]) -> (usize, usize) {
    let inventories = messages
        .iter()
        .filter(|m| {
            matches!(
                m,
                Message::Announcement(Announcement {
                    message: AnnouncementMessage::Inventory(_),
                    ..
                })
            )
        })
        .count();
    let subscriptions = messages
        .iter()
        .filter(|m| matches!(m, Message::Subscribe(_)))
        .count();
    (inventories, subscriptions)
}

/// What Amy, under `mode`, names to Bob of the repositories she seeds, step
/// by step: her initial messages, the replay of her stored announcements, an
/// inventory announcement, and the subscription after a new seed. With how
/// many refs announcements of her own namespace the replay held.
fn inventory_mode_steps(mode: InventoryMode) -> (Vec<(&'static str, BTreeSet<RepoId>)>, usize) {
    use protocol::service::gossip::Store as _;

    let tmp = tempfile::tempdir().unwrap();
    let mut amy = inventory_mode_peer(tmp.path(), mode, AMY);
    let bob = Peer::bob();
    let (local, remote) = (*amy.nid(), *bob.nid());
    let mut seeded = amy.inventory().into_iter().collect::<BTreeSet<_>>();
    assert!(seeded.len() > 1, "a storage of repositories to seed");
    let mut steps = Vec::new();

    // A new peer's initial messages: one inventory and one subscription.
    amy.connected(remote, bob.address(), Link::Inbound);
    let initial = amy.messages(remote).collect::<Vec<_>>();
    assert_eq!(inventories_and_subscriptions(&initial), (1, 1), "{mode:?}");
    steps.push((
        "initial",
        seeded_named(initial.into_iter(), &seeded, &local),
    ));

    // What Amy stored while she announced: her inventory, the refs she
    // announced after fetching Bob's, and the refs of her own writes. Later
    // than the refs of her own her start stored, so that they replace them.
    let mut repos = seeded.iter().copied();
    let (fetched, written) = (repos.next().unwrap(), repos.next().unwrap());
    let stored = Timestamp::from(*amy.clock() + LocalDuration::from_secs(60));
    let own = RefsAt::new(&amy.storage().repository(written).unwrap(), local).unwrap();
    for message in [
        AnnouncementMessage::from(InventoryAnnouncement {
            inventory: seeded
                .iter()
                .copied()
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
            timestamp: stored,
        }),
        AnnouncementMessage::from(RefsAnnouncement {
            rid: fetched,
            refs: vec![RefsAt { remote, at: own.at }].try_into().unwrap(),
            timestamp: stored,
        }),
        AnnouncementMessage::from(RefsAnnouncement {
            rid: written,
            refs: vec![own].try_into().unwrap(),
            timestamp: stored,
        }),
    ] {
        let ann = message.signed(amy.secret_key());
        amy.database_mut()
            .gossip_mut()
            .announced(&local, &ann)
            .unwrap()
            .unwrap();
    }
    // Bob asks for every stored announcement.
    amy.receive(remote, Message::Subscribe(Subscribe::all()));
    let replay = amy.messages(remote).collect::<Vec<_>>();
    let own_replayed = refs_of(replay.iter().cloned(), written, local);
    steps.push(("replay", seeded_named(replay.into_iter(), &seeded, &local)));

    // An inventory announcement to the peers connected.
    amy.command(Command::AnnounceInventory);
    let announced = amy.messages(remote).collect::<Vec<_>>();
    assert_eq!(
        inventories_and_subscriptions(&announced),
        (1, 0),
        "{mode:?}"
    );
    steps.push((
        "announce",
        seeded_named(announced.into_iter(), &seeded, &local),
    ));

    // A new seed, and the subscription it sends.
    let new = arbitrary::r#gen::<RepoId>(1);
    seeded.insert(new);
    let (cmd, result) = Command::seed(new, policy::Scope::All);
    amy.command(cmd);
    assert!(result.recv().unwrap().unwrap());
    let subscribed = amy.messages(remote).collect::<Vec<_>>();
    assert_eq!(
        inventories_and_subscriptions(&subscribed),
        (0, 1),
        "{mode:?}"
    );
    steps.push((
        "seed",
        seeded_named(subscribed.into_iter(), &seeded, &local),
    ));

    (steps, own_replayed)
}

#[test]
// Freedom's "Don't announce what I seed" (inventory mode `none`, decisions U1
// and U2): no repository Amy seeds reaches a peer through her inventory, her
// subscription filter, or her stored announcements from before. Her inventory
// is empty and signed, so that peers drop the routes an earlier one gave them.
// The stored refs of her own writes are still replayed.
fn inventory_none_names_no_seeded_repository() {
    let (steps, own_replayed) = inventory_mode_steps(InventoryMode::None);
    for (step, named) in steps {
        assert!(named.is_empty(), "{step}: named {named:?}");
    }
    assert_eq!(own_replayed, 1, "the refs of her own writes are replayed");
}

#[test]
// The default inventory mode, `announce`, is unchanged: Amy's inventory lists
// what she seeds, her subscription filter names it, and her stored
// announcements are replayed.
fn inventory_announce_names_seeded_repositories() {
    let (steps, own_replayed) = inventory_mode_steps(InventoryMode::default());
    for (step, named) in steps {
        assert!(!named.is_empty(), "{step}: named nothing");
    }
    assert_eq!(own_replayed, 1);
}

/// What Amy, under `mode`, sends Cid after a clone of `rid` from Bob, whose
/// repository it is, that brings back her own namespace too: the repositories
/// of hers it names, and how many refs announcements of it she sends.
fn inventory_mode_after_a_fetch(mode: InventoryMode) -> (BTreeSet<RepoId>, usize, usize) {
    use radicle::node::routing::Store as _;

    let tmp = tempfile::tempdir().unwrap();
    // Bob's repositories, in Amy's storage.
    let mut amy = inventory_mode_peer(tmp.path(), mode, BOB);
    let (bob, cid) = (Peer::bob(), Peer::cid());
    let local = *amy.nid();
    let rid = *amy.inventory().iter().next().unwrap();
    let repo = amy.storage().repository(rid).unwrap();
    let doc = repo.identity_doc().unwrap();
    let sigrefs = RefsAt::new(&repo, *bob.nid()).unwrap();
    // A clone doesn't ignore the local key, as a pull does: her issue gives
    // her a namespace for it to bring back.
    radicle::issue::Cache::no_cache(&repo, amy.secret_key())
        .unwrap()
        .create(
            cob::Title::new("Amy's issue").unwrap(),
            "[..]",
            &[],
            &[],
            [],
        )
        .unwrap();
    drop(repo);
    // Not yet in her inventory: the fetch is its clone.
    amy.database_mut()
        .routing_mut()
        .remove_inventory(&rid, &local)
        .unwrap();
    amy.connect_to(&bob);
    amy.connect_to(&cid);
    // Cid takes every announcement.
    amy.receive(*cid.nid(), Message::Subscribe(Subscribe::all()));
    amy.messages(*cid.nid()).for_each(drop);

    let (cmd, result) = Command::fetch(rid, *bob.nid(), DEFAULT_TIMEOUT, None);
    amy.command(cmd);
    assert_eq!(amy.fetches().next(), Some((rid, *bob.nid())));
    amy.fetched(
        rid,
        *bob.nid(),
        Ok(FetchResult {
            updated: vec![RefUpdate::Created {
                name: git::fmt::refname!("refs/rad/sigrefs"),
                oid: sigrefs.at,
            }],
            namespaces: [*bob.nid(), local].into(),
            clone: true,
            ..FetchResult::new(doc)
        }),
    );
    assert_matches!(result.try_recv(), Ok(Ok(node::FetchResult::Success { .. })));
    assert!(
        amy.inventory().contains(&rid),
        "the clone is in her inventory"
    );

    let sent = amy.messages(*cid.nid()).collect::<Vec<_>>();
    let (inventories, _) = inventories_and_subscriptions(&sent);
    let refs = refs_of(sent.iter().cloned(), rid, local);
    (
        seeded_named(sent.into_iter(), &[rid].into(), &local),
        inventories,
        refs,
    )
}

#[test]
// Inventory mode `none` (decision U2): after a fetch, Amy announces neither
// the refs she fetched, her own a clone brought back included, nor, after a
// clone, an inventory that lists it.
fn inventory_none_announces_nothing_of_a_fetch() {
    let (named, inventories, refs) = inventory_mode_after_a_fetch(InventoryMode::None);
    assert!(named.is_empty(), "named {named:?}");
    assert_eq!(refs, 0, "no refs announcement");
    // The clone changed her inventory: what she announces of it is empty.
    assert_eq!(inventories, 1);
}

#[test]
// The default inventory mode is unchanged: after a clone, Amy announces her
// inventory with it, and the refs she fetched.
fn inventory_announce_announces_a_fetch() {
    let (named, inventories, refs) = inventory_mode_after_a_fetch(InventoryMode::default());
    assert_eq!(named.len(), 1);
    assert_eq!((inventories, refs), (1, 1));
}

#[test]
// Inventory mode `none` (decision U2): the refs of a local COB write are still
// announced, so that a new issue reaches peers; as under the default mode.
fn inventory_none_announces_the_refs_of_a_local_cob_write() {
    for mode in [InventoryMode::None, InventoryMode::Announce] {
        let tmp = tempfile::tempdir().unwrap();
        let mut amy = inventory_mode_peer(tmp.path(), mode, AMY);
        let bob = Peer::bob();
        let local = *amy.nid();
        let rid = *amy.inventory().iter().next().unwrap();
        amy.connect_to(&bob);
        amy.receive(*bob.nid(), Message::Subscribe(Subscribe::all()));
        amy.messages(*bob.nid()).for_each(drop);

        let repo = amy.storage().repository(rid).unwrap();
        let before = RefsAt::new(&repo, local).unwrap();
        radicle::issue::Cache::no_cache(&repo, amy.secret_key())
            .unwrap()
            .create(
                cob::Title::new("Amy's issue").unwrap(),
                "[..]",
                &[],
                &[],
                [],
            )
            .unwrap();
        let after = RefsAt::new(&repo, local).unwrap();
        assert_ne!(before, after, "the write signed her refs");
        drop(repo);

        let (cmd, result) = Command::announce_refs(rid, [local].into());
        amy.command(cmd);
        assert_eq!(result.try_recv().unwrap().unwrap(), after, "{mode:?}");
        let announced = amy
            .messages(*bob.nid())
            .filter_map(|m| match m {
                Message::Announcement(Announcement {
                    node,
                    message: AnnouncementMessage::Refs(refs),
                    ..
                }) if node == local && refs.rid == rid => Some(refs.refs.to_vec()),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(announced, vec![vec![after]], "{mode:?}");
    }
}

/// The announcements of other nodes than `local` in `messages`.
fn foreign(messages: impl Iterator<Item = Message>, local: &radicle::node::NodeId) -> Vec<Message> {
    messages
        .filter(|m| matches!(m, Message::Announcement(Announcement { node, .. }) if node != local))
        .collect()
}

/// What Amy, under `mode`, a relay, forwards to Cid of Bob's announcements,
/// step by step: as they arrive (and at the next gossip interval), replayed to
/// Cid's subscription, and those marked for relay before (as a run under the
/// default mode leaves them) at the next gossip interval. With the repository
/// of Bob's she holds and seeds, which they name, and Amy's node ID.
fn inventory_mode_relays(
    mode: InventoryMode,
) -> (
    Vec<(&'static str, Vec<Message>)>,
    RepoId,
    radicle::node::NodeId,
) {
    use protocol::service::gossip::{RelayStatus, Store as _};

    let tmp = tempfile::tempdir().unwrap();
    // Bob's repositories, in Amy's storage, all of which she seeds.
    let mut amy = inventory_mode_peer(tmp.path(), mode, BOB);
    let (mut bob, cid) = (Peer::bob(), Peer::cid());
    let local = *amy.nid();
    assert!(
        amy.config().is_relay(),
        "with an external address, `auto` relays"
    );
    let rid = *amy.inventory().iter().next().unwrap();
    let refs = RefsAt::new(&amy.storage().repository(rid).unwrap(), *bob.nid()).unwrap();
    amy.connect_to(&bob);
    amy.connect_to(&cid);
    // Cid takes every announcement.
    amy.receive(*cid.nid(), Message::Subscribe(Subscribe::all()));
    amy.messages(*cid.nid()).for_each(drop);
    let mut steps = Vec::new();

    // Bob's refs of the repository, an inventory that lists it, and a newer
    // node announcement.
    bob.elapse(LocalDuration::from_mins(1));
    let timestamp = Timestamp::from(*bob.clock());
    amy.receive(
        *bob.nid(),
        bob.announcement(RefsAnnouncement {
            rid,
            refs: vec![refs].try_into().unwrap(),
            timestamp,
        }),
    )
    .receive(
        *bob.nid(),
        bob.announcement(InventoryAnnouncement {
            inventory: vec![rid].try_into().unwrap(),
            timestamp,
        }),
    )
    .receive(*bob.nid(), bob.node_announcement())
    .elapse(service::GOSSIP_INTERVAL);
    steps.push(("live", foreign(amy.messages(*cid.nid()), &local)));

    // Cid asks for every stored announcement again.
    amy.receive(*cid.nid(), Message::Subscribe(Subscribe::all()));
    steps.push(("replay", foreign(amy.messages(*cid.nid()), &local)));

    // A newer inventory of Bob's, stored and marked for relay before.
    let ann = InventoryAnnouncement {
        inventory: vec![rid].try_into().unwrap(),
        timestamp: Timestamp::from(*bob.clock() + LocalDuration::from_mins(1)),
    };
    let ann = AnnouncementMessage::from(ann).signed(bob.secret_key());
    let id = amy
        .database_mut()
        .gossip_mut()
        .announced(bob.nid(), &ann)
        .unwrap()
        .unwrap();
    amy.database_mut()
        .gossip_mut()
        .set_relay(id, RelayStatus::Relay)
        .unwrap();
    amy.elapse(service::GOSSIP_INTERVAL);
    steps.push(("periodic", foreign(amy.messages(*cid.nid()), &local)));

    (steps, rid, local)
}

#[test]
// Review of heartwood #33, round 1: under inventory mode `none`, Amy, a relay
// by her settings, forwards no announcement of another node's, which could
// name a repository she seeds: neither as it arrives, nor replayed to a
// subscriber, nor marked for relay before the mode was set.
fn inventory_none_relays_no_announcement() {
    let (steps, _, _) = inventory_mode_relays(InventoryMode::None);
    for (step, forwarded) in steps {
        assert!(forwarded.is_empty(), "{step}: forwarded {forwarded:?}");
    }
}

#[test]
// The default inventory mode is unchanged: Amy relays Bob's announcements,
// replays them, and relays those marked for it.
fn inventory_announce_relays_announcements() {
    let (steps, rid, amy) = inventory_mode_relays(InventoryMode::default());
    for (step, forwarded) in steps {
        let named = seeded_named(forwarded.into_iter(), &[rid].into(), &amy);
        assert_eq!(named, [rid].into(), "{step}");
    }
}

/// What Amy, under `mode`, announces to Cid when asked to announce refs in a
/// repository of Bob's she holds and wrote an issue in: for Bob's namespace
/// alone, and for hers and Bob's, first with the repository open, then being
/// repaired, when the announcement waits for it to open. For each, whether
/// the command succeeded, and the namespaces of each refs announcement of the
/// repository she sent. With Amy's and Bob's node IDs.
#[allow(clippy::type_complexity)]
fn inventory_mode_announce_refs(
    mode: InventoryMode,
) -> (
    Vec<(&'static str, bool, Vec<BTreeSet<radicle::node::NodeId>>)>,
    radicle::node::NodeId,
    radicle::node::NodeId,
) {
    use node::gate::RepoState;

    let tmp = tempfile::tempdir().unwrap();
    // Bob's repositories, in Amy's storage.
    let mut amy = inventory_mode_peer(tmp.path(), mode, BOB);
    let (bob, cid) = (Peer::bob(), Peer::cid());
    let local = *amy.nid();
    let rid = *amy.inventory().iter().next().unwrap();
    // Amy's issue gives her a namespace of her own in it.
    let repo = amy.storage().repository(rid).unwrap();
    radicle::issue::Cache::no_cache(&repo, amy.secret_key())
        .unwrap()
        .create(
            cob::Title::new("Amy's issue").unwrap(),
            "[..]",
            &[],
            &[],
            [],
        )
        .unwrap();
    RefsAt::new(&repo, local).unwrap();
    drop(repo);
    amy.connect_to(&cid);
    amy.receive(*cid.nid(), Message::Subscribe(Subscribe::all()));
    amy.messages(*cid.nid()).for_each(drop);
    let gate = amy.repositories().clone();

    let mut steps = Vec::new();
    for (step, namespaces, repairing) in [
        ("bob's", vec![*bob.nid()], false),
        ("amy's and bob's", vec![local, *bob.nid()], false),
        ("bob's, deferred", vec![*bob.nid()], true),
        ("amy's and bob's, deferred", vec![local, *bob.nid()], true),
    ] {
        if repairing {
            gate.close(rid, RepoState::Repairing, time::Duration::ZERO)
                .unwrap();
        }
        let (cmd, result) = Command::announce_refs(rid, namespaces.into_iter().collect());
        amy.command(cmd);
        let ok = result.try_recv().unwrap().is_ok();
        if repairing {
            gate.open(rid);
            amy.command(Command::Gate(rid, RepoState::Open));
        }
        let announced = amy
            .messages(*cid.nid())
            .filter_map(|m| match m {
                Message::Announcement(Announcement {
                    message: AnnouncementMessage::Refs(refs),
                    ..
                }) if refs.rid == rid => Some(refs.refs.iter().map(|r| r.remote).collect()),
                _ => None,
            })
            .collect::<Vec<_>>();
        steps.push((step, ok, announced));
    }
    (steps, local, *bob.nid())
}

#[test]
// Review of heartwood #33, round 1: under inventory mode `none`, Amy announces
// the refs of no namespace but her own, whatever namespaces the command names
// (the control API's `AnnounceRefsFor` takes any), nor once a repository being
// repaired opens. With none of hers, she announces nothing, and the command
// fails.
fn inventory_none_announces_the_refs_of_no_other_namespace() {
    let (steps, amy, _) = inventory_mode_announce_refs(InventoryMode::None);
    let expected: [(&str, bool, Vec<BTreeSet<_>>); 4] = [
        ("bob's", false, vec![]),
        ("amy's and bob's", true, vec![[amy].into()]),
        ("bob's, deferred", false, vec![]),
        ("amy's and bob's, deferred", false, vec![[amy].into()]),
    ];
    assert_eq!(steps, expected);
}

#[test]
// The default inventory mode is unchanged: Amy announces the refs of every
// namespace the command names, at once or once the repository opens.
fn inventory_announce_announces_the_refs_of_any_namespace() {
    let (steps, amy, bob) = inventory_mode_announce_refs(InventoryMode::default());
    let expected: [(&str, bool, Vec<BTreeSet<_>>); 4] = [
        ("bob's", true, vec![[bob].into()]),
        ("amy's and bob's", true, vec![[amy, bob].into()]),
        ("bob's, deferred", false, vec![[bob].into()]),
        ("amy's and bob's, deferred", false, vec![[amy, bob].into()]),
    ];
    assert_eq!(steps, expected);
}
