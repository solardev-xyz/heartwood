use std::{collections::HashSet, thread, time};

use radicle::cob;
use radicle::cob::Title;
use radicle::cob::store::access::{ReadOnly, WriteAs};
use radicle::crypto::{Signer as _, SigningKey};
use radicle::git::fmt::Component;
use radicle::identity::doc::GetPayload as _;
use test_log::test;

use radicle::git::raw::ErrorExt as _;
use radicle::node::Event;
use radicle::node::policy::Scope;
use radicle::node::{Alias, ConnectResult, DEFAULT_TIMEOUT, FetchResult, Handle as _};
use radicle::storage::{
    ReadRepository, ReadStorage, RefUpdate, RemoteRepository, SignRepository, ValidateRepository,
    WriteRepository, WriteStorage,
};
use radicle::test::fixtures;
use radicle::{assert_matches, rad};
use radicle::{git, issue};

use crate::test::node::{Node, NodeHandle, converge};
use protocol::service;
use radicle::node::config::Limits;
use radicle::node::{Config, ConnectOptions};
use radicle::storage::git::transport;

mod config {
    use super::*;
    use radicle::node::config::{Config, Relay};

    /// Relay node config.
    pub fn relay(alias: &'static str) -> Config {
        Config {
            relay: Relay::Always,
            ..Config::test(Alias::new(alias))
        }
    }

    /// Get the scale or "test size". This is used to scale tests with more
    /// data. Defaults to `1`.
    pub fn scale() -> usize {
        std::env::var("RAD_TEST_SCALE")
            .map(|s| {
                s.parse()
                    .expect("repository: invalid value for `RAD_TEST_SCALE`")
            })
            .unwrap_or(1)
    }
}

#[test]
//
//     alice -- bob
//
fn inventory_sync_basic() {
    let tmp = tempfile::tempdir().unwrap();

    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);

    alice.project("alice", "");
    bob.project("bob", "");

    let mut alice = alice.spawn();
    let bob = bob.spawn();

    alice.connect(&bob);

    let routes = converge([&alice, &bob]);
    assert_eq!(routes.len(), 2);
}

#[test]
//
//     alice -- bob, bob with no control socket
//
fn test_node_without_control_socket() {
    let tmp = tempfile::tempdir().unwrap();

    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);

    alice.project("alice", "");
    bob.project("bob", "");

    let socket = bob.home.socket_default();
    let mut alice = alice.spawn();
    let bob = bob.spawn_without_control_socket();

    // Nothing listens for control commands on bob's home.
    assert!(!socket.exists());

    // Its handle controls it, and it syncs as any node does.
    alice.connect(&bob);
    let routes = converge([&alice, &bob]);
    assert_eq!(routes.len(), 2);

    // And it shuts down through its handle alone: dropping the handle shuts
    // the node down and joins its thread.
    bob.shutdown();
    assert!(!socket.exists());
}

/// A node with no control socket, run by a host that keeps its signal
/// sender, as an embedding host does.
fn run_with_signals(
    path: &std::path::Path,
) -> (
    std::sync::mpsc::Sender<radicle_signals::Signal>,
    std::net::SocketAddr,
    crate::runtime::handle::Handle,
    thread::JoinHandle<Result<(), crate::runtime::Error>>,
) {
    let node = Node::init(path, config::relay("alice"), 139);
    let (signals, receiver) = std::sync::mpsc::channel();
    let runtime = crate::runtime::Runtime::init(
        node.home.clone(),
        node.config,
        None,
        vec![([127, 0, 0, 1], 0).into()],
        receiver,
        node.secret_key,
        std::sync::Arc::new(radicle::node::dial::Open),
        radicle::node::gate::RepoGate::new(),
    )
    .unwrap();
    assert!(runtime.control.is_none());
    let address = runtime.local_addrs[0];
    let handle = runtime.handle.clone();
    (
        signals,
        address,
        handle,
        thread::spawn(move || runtime.run()),
    )
}

#[test]
// Review of heartwood #1, round 1: the node's shutdown joins its signal
// watcher even while the host still holds the signal sender.
fn test_node_without_control_socket_joins_its_signal_watcher() {
    let tmp = tempfile::tempdir().unwrap();
    let (signals, address, handle, running) = run_with_signals(tmp.path());

    handle.shutdown().unwrap();
    running.join().unwrap().unwrap();

    // The watcher has ended, and dropped its receiver.
    assert!(
        signals.send(radicle_signals::Signal::Hangup).is_err(),
        "shutdown returned with its signal watcher still alive"
    );
    assert!(
        std::net::TcpStream::connect_timeout(&address, time::Duration::from_millis(200)).is_err()
    );
}

#[test]
// Review of heartwood #1, round 2: a stream of ignored signals doesn't keep
// the watcher from ending once the node has stopped.
fn test_node_without_control_socket_stops_while_signals_keep_coming() {
    let tmp = tempfile::tempdir().unwrap();
    let (signals, _, handle, running) = run_with_signals(tmp.path());
    let producing = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let producer = thread::spawn({
        let producing = producing.clone();
        move || {
            while producing.load(std::sync::atomic::Ordering::SeqCst) {
                signals.send(radicle_signals::Signal::WindowChanged).ok();
                thread::sleep(time::Duration::from_millis(1));
            }
        }
    });

    handle.shutdown().unwrap();
    let deadline = time::Instant::now() + time::Duration::from_secs(5);
    while !running.is_finished() && time::Instant::now() < deadline {
        thread::sleep(time::Duration::from_millis(20));
    }
    let finished = running.is_finished();
    producing.store(false, std::sync::atomic::Ordering::SeqCst);
    producer.join().unwrap();
    assert!(
        finished,
        "ignored signals kept the node's run from returning"
    );
    running.join().unwrap().unwrap();
}

#[test]
// While the node runs, its signals act as before: a hangup is ignored, and a
// termination stops it.
fn test_node_without_control_socket_stops_on_a_termination_signal() {
    let tmp = tempfile::tempdir().unwrap();
    let (signals, _, _handle, running) = run_with_signals(tmp.path());

    signals.send(radicle_signals::Signal::Hangup).unwrap();
    thread::sleep(time::Duration::from_millis(600));
    assert!(!running.is_finished(), "a hangup stopped the node");

    signals.send(radicle_signals::Signal::Terminate).unwrap();
    let deadline = time::Instant::now() + time::Duration::from_secs(10);
    while !running.is_finished() {
        assert!(
            time::Instant::now() < deadline,
            "the node didn't stop on its signal"
        );
        thread::sleep(time::Duration::from_millis(20));
    }
    running.join().unwrap().unwrap();
}

#[test]
//
//     alice -- bob -- eve
//
fn inventory_sync_bridge() {
    let tmp = tempfile::tempdir().unwrap();

    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let mut eve = Node::init(tmp.path(), config::relay("eve"), 42);

    alice.project("alice", "");
    bob.project("bob", "");
    eve.project("eve", "");

    let mut alice = alice.spawn();
    let mut eve = eve.spawn();
    let bob = bob.spawn();

    alice.connect(&bob);
    eve.connect(&bob);

    let routes = converge([&alice, &bob, &eve]);
    assert_eq!(routes.len(), 3);
}

#[test]
//
//     alice -- bob
//       |       |
//     carol -- eve
//
fn inventory_sync_ring() {
    let tmp = tempfile::tempdir().unwrap();

    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let mut eve = Node::init(tmp.path(), config::relay("eve"), 42);
    let mut carol = Node::init(tmp.path(), Config::test(Alias::new("carol")), 73);

    alice.project("alice", "");
    bob.project("bob", "");
    eve.project("eve", "");
    carol.project("carol", "");

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();
    let mut eve = eve.spawn();
    let mut carol = carol.spawn();

    alice.connect(&bob);
    bob.connect(&eve);
    eve.connect(&carol);
    carol.connect(&alice);

    let routes = converge([&alice, &bob, &eve, &carol]);
    assert_eq!(routes.len(), 4);
}

#[test]
//
//             dave
//              |
//     eve -- alice -- bob
//              |
//            carol
//
fn inventory_sync_star() {
    let tmp = tempfile::tempdir().unwrap();

    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let mut eve = Node::init(tmp.path(), config::relay("eve"), 42);
    let mut carol = Node::init(tmp.path(), Config::test(Alias::new("carol")), 73);
    let mut dave = Node::init(tmp.path(), Config::test(Alias::new("dave")), 91);

    alice.project("alice", "");
    bob.project("bob", "");
    eve.project("eve", "");
    carol.project("carol", "");
    dave.project("dave", "");

    let alice = alice.spawn();
    let mut bob = bob.spawn();
    let mut eve = eve.spawn();
    let mut carol = carol.spawn();
    let mut dave = dave.spawn();

    bob.connect(&alice);
    eve.connect(&alice);
    carol.connect(&alice);
    dave.connect(&alice);

    let routes = converge([&alice, &bob, &eve, &carol, &dave]);
    assert_eq!(routes.len(), 5);
}

#[test]
fn public_to_private_to_public_replay() {
    use radicle::identity::Identity;
    use radicle::identity::Visibility;

    let tmp = tempfile::tempdir().unwrap();
    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let bob = SigningKey::mock(99);

    assert!(alice.id.to_human() > bob.public_key().to_human());

    let rid = alice.project("acme", "");
    let repo = alice.storage.repository(rid).unwrap();
    let public_root = repo.identity_root().unwrap();

    assert_eq!(
        Identity::load(&repo).unwrap().doc().visibility(),
        &Visibility::Public
    );

    let mut identity = Identity::load_mut(&repo, &alice.secret_key).unwrap();
    let private_doc = repo
        .identity_doc()
        .unwrap()
        .doc
        .with_edits(|doc| {
            doc.visibility = Visibility::private([]);
        })
        .unwrap();
    let private_rev = identity
        .update(Title::new("Private").unwrap(), "", &private_doc)
        .unwrap();
    repo.set_identity_head_to(private_rev).unwrap();

    assert_eq!(
        Identity::load(&repo).unwrap().doc().visibility(),
        &Visibility::private([])
    );

    let remote = *bob.public_key();
    let id_ref = format!("refs/namespaces/{}/refs/rad/id", remote);
    let root_ref = format!("refs/namespaces/{}/refs/rad/root", remote);

    let public_commit = repo.raw().find_commit(public_root.into()).unwrap();
    let header = public_commit.raw_header().unwrap_or_default();

    let tree = public_commit.tree().unwrap();
    let mut signature = String::new();
    let mut found = false;
    for line in header.lines().skip(1) {
        if !found {
            if line.starts_with("gpgsig ") {
                found = true;
                signature.push_str(line.trim_start_matches("gpgsig "));
                signature.push('\n');
            }
            continue;
        }

        if line.starts_with(' ') {
            signature.push_str(line.trim_start_matches(' '));
            signature.push('\n');
        } else {
            break;
        }
    }
    assert!(found, "public identity root must include outer gpgsig");

    let time = git::raw::Time::new(1700000000, 0);
    let author = git::raw::Signature::new("Bob", "bob@example.invalid", &time).unwrap();
    let wrapper_buffer = repo
        .raw()
        .commit_create_buffer(
            &author.clone(),
            &author,
            "Rewrapped historical identity root",
            &tree,
            &[],
        )
        .unwrap();
    let wrapper_content = std::str::from_utf8(&wrapper_buffer).unwrap();
    let wrapper = repo
        .raw()
        .commit_signed(wrapper_content, &signature, None)
        .unwrap();
    let cob_ref = format!(
        "refs/namespaces/{}/refs/cobs/{}/{}",
        remote,
        *radicle::cob::identity::TYPENAME,
        wrapper
    );

    repo.raw().reference(&cob_ref, wrapper, true, "").unwrap();

    repo.raw().reference(&id_ref, wrapper, true, "").unwrap();

    repo.raw().reference(&root_ref, wrapper, true, "").unwrap();

    repo.sign_refs(&bob).unwrap();

    // Recompute and set the identity head, just like `rad id cache` would do.
    repo.set_identity_head().unwrap();

    assert_eq!(
        Identity::load(&repo).unwrap().doc().visibility(),
        &Visibility::private([])
    );
}

#[test]
fn replication() {
    let tmp = tempfile::tempdir().unwrap();
    let alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let acme = bob.project("acme", "");

    let mut alice = alice.spawn();
    let bob = bob.spawn();

    alice.connect(&bob);
    converge([&alice, &bob]);

    let inventory = alice.storage.repositories().unwrap();
    assert!(inventory.is_empty());

    let updated = alice.handle.seed(acme, Scope::All).unwrap();
    assert!(updated);

    let seeds = alice.handle.seeds_for(acme, None).unwrap();
    assert!(seeds.is_connected(&bob.id));

    let result = alice
        .handle
        .fetch(acme, bob.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(result.is_success());

    let updated = match result {
        FetchResult::Success { updated, .. } => updated,
        FetchResult::Failed { reason } => {
            panic!("Fetch failed from {}: {reason}", bob.id);
        }
    };
    assert!(!updated.is_empty());

    log::debug!(target: "test", "Fetch complete with {}", bob.id);

    let inventory = alice.storage.repositories().unwrap();
    let alice_repo = alice.storage.repository(acme).unwrap();
    let bob_repo = bob.storage.repository(acme).unwrap();

    let alice_refs = alice_repo
        .references()
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let bob_refs = bob_repo
        .references()
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();

    assert_eq!(inventory.first().map(|r| r.rid), Some(acme));
    assert_eq!(alice_refs, bob_refs);
    assert_matches!(
        alice.storage.repository(acme).unwrap().validate(),
        Ok(validations) if validations.is_empty()
    );

    // Ensure that .keep files are deleted upon replication
    {
        let repo = alice.storage.repository(acme).unwrap();
        let pack_dir = repo.path().join("objects").join("pack");
        for entry in std::fs::read_dir(pack_dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            assert_ne!(
                path.extension(),
                Some("keep".as_ref()),
                "found .keep file after fetch: {path:?}"
            );
        }
    }
}

/// A node built to serve fetches entirely in-process (the no-spawn / iOS
/// build) can still *publish*: it creates a repository and an issue COB, and
/// a peer fetches both — including the issue — over the network, with the
/// serving side never spawning `git upload-pack`. This is the missing half
/// of publishing from an embedded node.
#[cfg(feature = "serve-in-process")]
#[test]
fn test_in_process_serve_publishes_cob() {
    let tmp = tempfile::tempdir().unwrap();
    let alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let acme = bob.project("acme", "");

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();
    let issue_id = bob.issue(
        acme,
        Title::new("Ship it").unwrap(),
        "filed from an embedded, no-spawn node",
    );

    alice.connect(&bob);
    converge([&alice, &bob]);

    alice.handle.seed(acme, Scope::All).unwrap();
    // Bob serves this fetch in-process (serve-in-process build).
    let result = alice
        .handle
        .fetch(acme, bob.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(result.is_success(), "in-process fetch failed: {result:?}");

    let repo = alice.storage.repository(acme).unwrap();
    let issues = issue::Issues::open(&repo, WriteAs::new(&alice.signer)).unwrap();
    assert!(
        issues.get(&issue_id).unwrap().is_some(),
        "issue {issue_id} did not replicate from the in-process-serving node"
    );
}

#[test]
fn replication_ref_in_sigrefs() {
    let tmp = tempfile::tempdir().unwrap();
    let alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);

    let acme = bob.project("acme", "");
    // Delete one of the signed refs.
    bob.storage
        .repository_mut(acme)
        .unwrap()
        .reference(&bob.id, &git::fmt::qualified!("refs/heads/master"))
        .unwrap()
        .delete()
        .unwrap();

    let mut alice = alice.spawn();

    // At this point, bob will migrate sigrefs, because there only is a
    // root commit in his `refs/heads/sigrefs`.
    let bob = bob.spawn();

    alice.connect(&bob);
    converge([&alice, &bob]);

    alice.handle.seed(acme, Scope::All).unwrap();
    let result = alice
        .handle
        .fetch(acme, bob.id, DEFAULT_TIMEOUT, None)
        .unwrap();

    assert_matches!(result, FetchResult::Success { .. });

    // Before automatic migration of sigrefs was introduced,
    // alice would still see bob's master branch at this point and we
    // would assert `.is_ok()`.
    // With automatic migration, refs are signed as bob's node starts
    // up, which is after he removes his ref locally, thus we now
    // assert `.is_err()`.
    assert!(
        alice
            .storage
            .repository(acme)
            .unwrap()
            .reference(&bob.id, &git::fmt::qualified!("refs/heads/master"))
            .is_err(),
        "refs/namespaces/{}/refs/heads/master does not exist",
        bob.id
    );
}

#[test]
fn replication_invalid() {
    let tmp = tempfile::tempdir().unwrap();
    let alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let carol = SigningKey::mock(8);
    let acme = bob.project("acme", "");
    let repo = bob.storage.repository_mut(acme).unwrap();
    let (_, head) = repo.head().unwrap();
    let id = repo.identity_head().unwrap();

    // Create some unsigned refs for Carol in Bob's storage.
    repo.raw()
        .reference(
            &git::fmt::qualified!("refs/heads/carol")
                .with_namespace(Component::from(carol.public_key())),
            head.into(),
            true,
            &String::default(),
        )
        .unwrap();
    repo.raw()
        .reference(
            &git::refs::storage::id(carol.public_key()),
            id.into(),
            true,
            &String::default(),
        )
        .unwrap();

    let mut alice = alice.spawn();
    let bob = bob.spawn();

    alice.connect(&bob);
    converge([&alice, &bob]);

    alice.handle.follow(*carol.public_key(), None).unwrap();
    alice.handle.seed(acme, Scope::Followed).unwrap();
    let result = alice
        .handle
        .fetch(acme, bob.id, DEFAULT_TIMEOUT, None)
        .unwrap();

    // Fetch is successful despite not fetching Carol's refs, since she isn't a delegate.
    assert!(result.is_success());

    let repo = alice.storage.repository(acme).unwrap();
    let mut remotes = repo.remote_ids().unwrap();

    assert_eq!(remotes.next().unwrap().unwrap(), bob.id);
    assert!(remotes.next().is_none());

    assert!(repo.validate().unwrap().is_empty());
}

#[test]
fn migrated_clone() {
    let tmp = tempfile::tempdir().unwrap();
    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let acme = alice.project("acme", "");

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();

    alice.connect(&bob);
    converge([&alice, &bob]);

    let updated = bob.handle.seed(acme, Scope::All).unwrap();
    assert!(updated);

    let result = bob
        .handle
        .fetch(acme, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(result.is_success());

    log::debug!(target: "test", "Fetch complete with {}", alice.id);

    // Simulate alice deleting the project and cloning it again
    {
        let path = alice.storage.path().join(acme.canonical());
        std::fs::remove_dir_all(path).unwrap();
    }
    assert!(!alice.storage.contains(&acme).unwrap());
    let result = alice
        .handle
        .fetch(acme, bob.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(result.is_success());

    let alice_repo = alice.storage.repository(acme).unwrap();
    let bob_repo = bob.storage.repository(acme).unwrap();

    let alice_refs = alice_repo
        .references()
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let bob_refs = bob_repo
        .references()
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();

    assert_eq!(alice_refs, bob_refs);
    assert_matches!(
        alice.storage.repository(acme).unwrap().validate(),
        Ok(validations) if validations.is_empty()
    );
}

#[test]
fn dont_fetch_owned_refs() {
    let tmp = tempfile::tempdir().unwrap();
    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let acme = alice.project("acme", "");

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();

    alice.connect(&bob);
    converge([&alice, &bob]);

    assert!(bob.handle.seed(acme, Scope::Followed).unwrap());

    let result = bob
        .handle
        .fetch(acme, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(result.is_success());

    log::debug!(target: "test", "Fetch complete with {}", bob.id);

    alice.issue(acme, Title::new("Don't fetch self").unwrap(), "Use ^");
    let result = alice
        .handle
        .fetch(acme, bob.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(result.is_success())
}

#[test]
fn fetch_followed_remotes() {
    let tmp = tempfile::tempdir().unwrap();
    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let acme = alice.project("acme", "");
    let mut signers = Vec::with_capacity(5);
    {
        for i in 0..5 {
            let signer = SigningKey::mock(i);
            rad::fork_remote(acme, &alice.id, &signer, &alice.storage).unwrap();
            signers.push(signer);
        }
    }

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();

    alice.connect(&bob);
    converge([&alice, &bob]);

    let followed = signers
        .iter()
        .map(|s| *s.public_key())
        .take(2)
        .collect::<HashSet<_>>();

    assert!(
        followed.len() < signers.len(),
        "Bob is only trusting a subset of peers"
    );
    assert!(bob.handle.seed(acme, Scope::Followed).unwrap());
    for nid in &followed {
        assert!(bob.handle.follow(*nid, None).unwrap());
    }

    let result = bob
        .handle
        .fetch(acme, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(result.is_success());

    log::debug!(target: "test", "Fetch complete with {}", bob.id);

    let bob_repo = bob.storage.repository(acme).unwrap();
    let bob_remotes = bob_repo
        .remote_ids()
        .unwrap()
        .collect::<Result<HashSet<_>, _>>()
        .unwrap();

    assert_eq!(bob_remotes.len(), followed.len() + 1);
    assert!(bob_remotes.is_superset(&followed));
    assert!(bob_remotes.contains(&alice.id));
}

#[test]
fn missing_remote() {
    let tmp = tempfile::tempdir().unwrap();
    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let acme = alice.project("acme", "");

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();
    let carol = SigningKey::mock(98);

    alice.connect(&bob);
    converge([&alice, &bob]);

    assert!(bob.handle.seed(acme, Scope::Followed).unwrap());
    assert!(bob.handle.follow(*carol.public_key(), None).unwrap());
    let result = bob
        .handle
        .fetch(acme, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(result.is_success());
    log::debug!(target: "test", "Fetch complete with {}", bob.id);

    rad::fork_remote(acme, &alice.id, &carol, &bob.storage).unwrap();

    alice.issue(
        acme,
        Title::new("Missing Remote").unwrap(),
        "Fixing the missing remote issue",
    );
    let result = bob
        .handle
        .fetch(acme, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(result.is_success());
    log::debug!(target: "test", "Fetch complete with {}", bob.id);
}

#[test]
fn fetch_preserve_owned_refs() {
    let tmp = tempfile::tempdir().unwrap();
    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let acme = alice.project("acme", "");
    let mut alice = alice.spawn();
    let mut bob = bob.spawn();

    alice.connect(&bob);
    converge([&alice, &bob]);

    assert!(bob.handle.seed(acme, Scope::Followed).unwrap());
    assert!(bob.handle.follow(alice.id, None).unwrap());

    let result = bob
        .handle
        .fetch(acme, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(result.is_success());

    log::debug!(target: "test", "Fetch complete with {}", bob.id);

    alice.issue(acme, Title::new("Bug").unwrap(), "Bugs, bugs, bugs");

    let before = alice
        .storage
        .repository(acme)
        .unwrap()
        .references_of(&alice.id)
        .unwrap();

    // Fetch shouldn't prune any of our own refs.
    let result = alice
        .handle
        .fetch(acme, bob.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    let (updated, _) = result.success().unwrap();
    assert_eq!(updated, vec![]);

    let after = alice
        .storage
        .repository(acme)
        .unwrap()
        .references_of(&alice.id)
        .unwrap();

    assert_eq!(before, after);
}

#[test]
fn clone() {
    let tmp = tempfile::tempdir().unwrap();
    let alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let acme = bob.project("acme", "");

    let mut alice = alice.spawn();
    let bob = bob.spawn();

    alice.connect(&bob);
    converge([&alice, &bob]);

    transport::local::register(alice.storage.clone());

    let _ = alice.handle.seed(acme, Scope::All).unwrap();
    let seeds = alice.handle.seeds_for(acme, None).unwrap();
    assert!(seeds.is_connected(&bob.id));

    let result = alice
        .handle
        .fetch(acme, bob.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(result.is_success());

    rad::fork(acme, &alice.signer, &alice.storage).unwrap();

    let working = rad::checkout(
        acme,
        alice.signer.public_key(),
        tmp.path().join("clone"),
        &alice.storage,
        false,
    )
    .unwrap();

    // Makes test finish faster.
    drop(alice);

    let head = working.head().unwrap();
    let oid = head.target().unwrap();

    let (_, canonical) = bob
        .storage
        .repository(acme)
        .unwrap()
        .canonical_head()
        .unwrap();

    assert_eq!(canonical, oid);

    // Make sure that bob has refs/rad/id set
    assert!(
        bob.storage
            .repository(acme)
            .unwrap()
            .identity_head()
            .is_ok()
    );
}

#[test]
fn clone_without_founder_namespace() {
    use radicle::identity::Identity;

    let tmp = tempfile::tempdir().unwrap();
    let mut amy = Node::init(tmp.path(), config::relay("amy"), 13);
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let eve = Node::init(tmp.path(), config::relay("eve"), 42);
    let rid = amy.project("acme", "");

    // Amy hands over the repository to Bob, making him the sole delegate.
    let doc = {
        let repo = amy.storage.repository(rid).unwrap();
        let mut identity = Identity::load_mut(&repo, &amy.secret_key).unwrap();
        let doc = identity
            .doc()
            .clone()
            .with_edits(|doc| {
                doc.delegate(bob.id.into());
                assert!(doc.rescind(&amy.id.into()).unwrap());
            })
            .unwrap();
        assert_eq!(doc.delegates().len(), 1);
        let revision = identity
            .update(Title::new("Hand over to Bob").unwrap(), "", &doc)
            .unwrap();
        repo.set_identity_head_to(revision).unwrap();

        doc
    };

    let amy = amy.spawn();
    let mut bob = bob.spawn();
    bob.connect(&amy);
    bob.handle.seed(rid, Scope::All).unwrap();

    assert_matches!(
        bob.handle
            .fetch(rid, amy.id, DEFAULT_TIMEOUT, None)
            .unwrap(),
        FetchResult::Success { .. }
    );

    // Have Bob fork Amy's namespace, so that the default branch remains
    // well defined.
    rad::fork_remote(rid, &amy.id, &bob.signer, &bob.storage).unwrap();

    bob.disconnect(&amy);

    let founder = amy.id;
    drop(amy);

    let repo = bob.storage.repository(rid).unwrap();
    let identity = Identity::load(&repo).unwrap();

    assert!(!identity.doc().is_delegate(&founder.into()));
    assert_eq!(identity.doc().delegates().len(), 1);
    assert!(identity.doc().is_delegate(&bob.id.into()));

    // Bob still has the founder's namespace.
    assert!(
        repo.reference_oid(&founder, &git::refs::storage::IDENTITY_ROOT)
            .is_ok()
    );

    // Eve has no cached refs/rad/id. Fetching with followed scope must also
    // include the founder, Amy, even though she is no longer a delegate.
    let mut eve = eve.spawn();
    eve.connect(&bob);

    assert!(!eve.storage.contains(&rid).unwrap());
    eve.handle.seed(rid, Scope::Followed).unwrap();

    assert!(
        eve.handle
            .fetch(rid, bob.id, DEFAULT_TIMEOUT, None)
            .unwrap()
            .is_success()
    );

    let cloned = eve.storage.repository(rid).unwrap();
    assert_eq!(cloned.identity_doc().unwrap().doc, doc);
}

#[test]
fn fetch_up_to_date() {
    let tmp = tempfile::tempdir().unwrap();
    let alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let acme = bob.project("acme", "");

    let mut alice = alice.spawn();
    let bob = bob.spawn();

    alice.connect(&bob);
    converge([&alice, &bob]);

    transport::local::register(alice.storage.clone());

    let _ = alice.handle.seed(acme, Scope::All).unwrap();
    let result = alice
        .handle
        .fetch(acme, bob.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(result.is_success());

    // Fetch again! This time, everything's up to date.
    let result = alice
        .handle
        .fetch(acme, bob.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert_matches!(
        result.success(),
        Some((updates, _fetched)) if updates.iter().all(|update| matches!(update, RefUpdate::Skipped { .. }))
    );
}

#[test]
fn fetch_unseeded() {
    let tmp = tempfile::tempdir().unwrap();
    let alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let acme = bob.project("acme", "");

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();

    alice.connect(&bob);
    converge([&alice, &bob]);

    transport::local::register(alice.storage.clone());

    let _ = alice.handle.seed(acme, Scope::All).unwrap();
    let result = alice
        .handle
        .fetch(acme, bob.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(result.is_success());

    // Bob stops seeding the repository
    assert!(bob.handle.unseed(acme).unwrap());

    // Alice attempts to fetch but is unauthorized
    let result = alice
        .handle
        .fetch(acme, bob.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert_matches!(result, FetchResult::Failed { .. });
}

#[test]
fn large_fetch() {
    let tmp = tempfile::tempdir().unwrap();
    let scale = config::scale();
    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);

    let (repo, _) = fixtures::repository(tmp.path());
    fixtures::populate(&repo, scale.max(3));

    let rid = alice.project_from("acme", "", &repo);

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();
    let bob_events = bob.handle.events();

    bob.handle.seed(rid, Scope::All).unwrap();
    alice.connect(&bob);

    bob_events
        .wait(
            |e| {
                matches!(e, Event::RefsFetched { updated, .. } if !updated.is_empty()).then_some(())
            },
            time::Duration::from_secs(9 * scale as u64),
        )
        .unwrap();

    let doc = bob.storage.repository(rid).unwrap().identity_doc().unwrap();
    let proj = doc.project().unwrap().unwrap();

    assert_eq!(proj.name(), "acme");
}

#[test]
fn concurrent_fetches() {
    let tmp = tempfile::tempdir().unwrap();
    let scale = config::scale();
    let repos = scale.max(4);
    let limits = Limits {
        // By setting fetch concurrency to one less than the total number of repos,
        // we guarantee that at least one fetch will be queued while the others
        // are in progress.
        fetch_concurrency: (repos - 1).into(),
        ..Limits::default()
    };
    let mut bob_repos = HashSet::new();
    let mut alice_repos = HashSet::new();
    let mut alice = Node::init(
        tmp.path(),
        radicle::node::config::Config {
            limits: limits.clone(),
            relay: radicle::node::config::Relay::Always,
            ..config::relay("alice")
        },
        13,
    );
    let mut bob = Node::init(
        tmp.path(),
        radicle::node::config::Config {
            limits,
            relay: radicle::node::config::Relay::Always,
            ..config::relay("bob")
        },
        37,
    );

    for i in 0..repos {
        // Create a repo for Alice.
        let tmp = tempfile::tempdir().unwrap();
        let (repo, _) = fixtures::repository(tmp.path());
        fixtures::populate(&repo, scale);

        let rid = alice.project_from(&format!("alice-{i}"), "", &repo);
        alice_repos.insert(rid);

        // Create a repo for Bob.
        let tmp = tempfile::tempdir().unwrap();
        let (repo, _) = fixtures::repository(tmp.path());
        fixtures::populate(&repo, scale);

        let rid = bob.project_from(&format!("bob-{i}"), "", &repo);
        bob_repos.insert(rid);
    }

    // Clone repositories list for assertions so we don't assert over an empty set.
    let all_alice_repos = alice_repos.clone();
    let all_bob_repos = bob_repos.clone();

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();

    let alice_events = alice.handle.events();
    let bob_events = bob.handle.events();

    for rid in &bob_repos {
        alice.handle.seed(*rid, Scope::All).unwrap();
    }
    for rid in &alice_repos {
        bob.handle.seed(*rid, Scope::All).unwrap();
    }
    alice.connect(&bob);

    while !bob_repos.is_empty() {
        match alice_events.recv().unwrap() {
            // We're looking for a `RefsFetched` event, which signals a completed fetch.
            // We also ensure that `updated` is not empty, meaning data was actually received.
            Event::RefsFetched { rid, updated, .. } if !updated.is_empty() => {
                // Once a repo is fetched, remove it from our tracking set.
                bob_repos.remove(&rid);
                log::debug!(target: "test", "{} fetched {rid} ({} left)",alice.id, bob_repos.len());
            }
            _ => {}
        }
    }

    while !alice_repos.is_empty() {
        match bob_events.recv().unwrap() {
            Event::RefsFetched { rid, updated, .. } if !updated.is_empty() => {
                // Once a repo is fetched, remove it from our tracking set.
                alice_repos.remove(&rid);
                log::debug!(target: "test", "{} fetched {rid} ({} left)", bob.id, alice_repos.len());
            }
            _ => {}
        }
    }

    // Positively assert empty sets, not necessary but proves test was previously broken.
    assert!(bob_repos.is_empty());
    assert!(alice_repos.is_empty());

    for rid in &all_bob_repos {
        let doc = alice
            .storage
            .repository(*rid)
            .unwrap()
            .identity_doc()
            .unwrap();
        let proj = doc.project().unwrap().unwrap();

        assert!(proj.name().starts_with("bob"));
    }
    for rid in &all_alice_repos {
        let doc = bob
            .storage
            .repository(*rid)
            .unwrap()
            .identity_doc()
            .unwrap();
        let proj = doc.project().unwrap().unwrap();

        assert!(proj.name().starts_with("alice"));
    }
}

#[test]
fn connection_crossing() {
    let tmp = tempfile::tempdir().unwrap();
    let alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);

    let alice = alice.spawn();
    let bob = bob.spawn();
    let preferred = alice.id.max(bob.id);

    log::debug!(target: "test", "Preferred peer is {preferred}");

    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let b1 = barrier.clone();
    let b2 = barrier.clone();
    let t1 = thread::spawn({
        let mut alice = alice.handle.clone();

        move || {
            b1.wait();
            alice
                .connect(bob.id, bob.addr.into(), ConnectOptions::default())
                .unwrap()
        }
    });
    let t2 = thread::spawn({
        let mut bob = bob.handle.clone();
        move || {
            b2.wait();
            bob.connect(alice.id, alice.addr.into(), ConnectOptions::default())
                .unwrap()
        }
    });

    let r1 = t1.join().unwrap();
    let r2 = t2.join().unwrap();

    // Note that the non-preferred peer will have their outbound connection fail, and this
    // could already show up as the result of the call here (but not always).
    if preferred == alice.id {
        assert_matches!(r1, ConnectResult::Connected);
    } else {
        assert_matches!(r2, ConnectResult::Connected);
    }

    let mut iterations = 0;
    let (alice_s, bob_s, s1, s2) = loop {
        let alice_s = alice.handle.sessions().unwrap();
        let bob_s = bob.handle.sessions().unwrap();

        let s1 = alice_s.iter().find(|s| s.nid == bob.id).cloned();
        let s2 = bob_s.iter().find(|s| s.nid == alice.id).cloned();

        if let (Some(s1), Some(s2)) = (s1, s2) {
            // Wait until both sessions are fully connected
            if s1.state.is_connected() && s2.state.is_connected() {
                break (alice_s, bob_s, s1, s2);
            }
        }
        iterations += 1;
        if iterations >= 100 {
            panic!("Timeout waiting for sessions to connect");
        }
        thread::sleep(time::Duration::from_millis(50));
    };

    // We assert that they have opposite link directions.
    // In a true simultaneous crossing, the preferred peer wins the Outbound link.
    // However, due to OS thread scheduling and reactor event ordering, one peer
    // might fully establish the connection before the other even processes the dial command.
    // In all valid cases (crossing or sequential), exactly one is Outbound and one is Inbound.
    assert_ne!(
        s1.link, s2.link,
        "One must be Inbound and the other Outbound"
    );
    assert_eq!(alice_s.len(), 1);
    assert_eq!(bob_s.len(), 1);
}

#[test]
/// Alice is going to try to fetch outdated refs of Bob, from Eve. This is a non-fast-forward fetch
/// on the sigrefs branch.
fn non_fast_forward_sigrefs() {
    let tmp = tempfile::tempdir().unwrap();

    let alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let eve = Node::init(tmp.path(), config::relay("eve"), 42);

    let rid = bob.project("acme", "");

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();
    let mut eve = eve.spawn();

    alice.handle.seed(rid, Scope::All).unwrap();
    eve.handle.seed(rid, Scope::All).unwrap();

    alice.connect(&bob);
    alice.connect(&eve);
    eve.connect(&bob);

    converge([&alice, &bob, &eve]);

    // Eve fetches the initial project from Bob.
    eve.handle
        .fetch(rid, bob.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    // Alice fetches it too.
    let old_bob = alice
        .handle
        .fetch(rid, bob.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    let bob_sigrefs = bob
        .storage
        .repository(rid)
        .unwrap()
        .reference_oid(&bob.id, &radicle::storage::refs::SIGREFS_BRANCH)
        .unwrap();
    let up = old_bob
        .find_updated(
            &(*radicle::storage::refs::Special::SignedRefs.namespaced(&bob.id)).to_ref_string(),
        )
        .unwrap();
    let old_bob = match up {
        RefUpdate::Created { oid, .. } => oid,
        RefUpdate::Skipped { oid, .. } => oid,
        _ => panic!("rad/sigrefs should have been created or skipped: {up:?}"),
    };
    assert_eq!(bob_sigrefs, old_bob);

    // Log the before Oid value of bob's 'rad/sigrefs', for debugging purposes.
    {
        let before = alice
            .storage
            .repository(rid)
            .unwrap()
            .reference_oid(&bob.id, &radicle::storage::refs::SIGREFS_BRANCH)
            .unwrap();
        log::debug!(target: "test", "bob's old 'rad/sigrefs': {before}");
    }

    // Now Eve disconnects from Bob so she doesn't fetch his update.
    eve.handle
        .command(service::Command::Disconnect(bob.id))
        .unwrap();

    // Bob updates his refs.
    bob.issue(
        rid,
        Title::new("Updated Sigrefs").unwrap(),
        "Updated sigrefs are harshing my vibes",
    );
    // Alice fetches from Bob.
    let new_bob = alice
        .handle
        .fetch(rid, bob.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    let bob_sigrefs = bob
        .storage
        .repository(rid)
        .unwrap()
        .reference_oid(&bob.id, &radicle::storage::refs::SIGREFS_BRANCH)
        .unwrap();
    let up = new_bob
        .find_updated(
            &(*radicle::storage::refs::Special::SignedRefs.namespaced(&bob.id)).to_ref_string(),
        )
        .unwrap();
    let new_bob = match up {
        RefUpdate::Updated { new, .. } => new,
        // FIXME: Really it shouldn't be skipped but let's see what happens
        RefUpdate::Skipped { oid, .. } => oid,
        _ => panic!("rad/sigrefs should have been updated {up:?}"),
    };
    assert_eq!(bob_sigrefs, new_bob);

    // Log the after Oid value of bob's 'rad/sigrefs', for debugging purposes.
    {
        let after = alice
            .storage
            .repository(rid)
            .unwrap()
            .reference_oid(&bob.id, &radicle::storage::refs::SIGREFS_BRANCH)
            .unwrap();
        log::debug!(target: "test", "bob's new 'rad/sigrefs': {after}");
    }

    assert_matches!(
        alice.handle.fetch(rid, eve.id, DEFAULT_TIMEOUT, None).unwrap(),
        FetchResult::Success { updated, .. }
        if updated.iter().all(|u| u.is_skipped())
    );
}

#[test]
fn outdated_sigrefs() {
    let tmp = tempfile::tempdir().unwrap();

    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let eve = Node::init(tmp.path(), config::relay("eve"), 42);

    let rid = alice.project("acme", "");

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();
    let mut eve = eve.spawn();

    bob.handle.seed(rid, Scope::All).unwrap();
    eve.handle.seed(rid, Scope::All).unwrap();
    alice.connect(&bob);
    bob.connect(&eve);
    eve.connect(&alice);
    converge([&alice, &bob, &eve]);

    bob.handle
        .fetch(rid, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(bob.storage.contains(&rid).unwrap());
    rad::fork(rid, &bob.signer, &bob.storage).unwrap();

    eve.handle
        .fetch(rid, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(eve.storage.contains(&rid).unwrap());
    rad::fork(rid, &eve.signer, &eve.storage).unwrap();

    alice
        .handle
        .follow(eve.id, Some(Alias::new("eve")))
        .unwrap();
    alice
        .handle
        .fetch(rid, eve.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    let repo = alice.storage.repository(rid).unwrap();
    assert!(repo.remote(&eve.id).is_ok());

    log::debug!(target: "test", "Bob fetches from Eve..");
    assert_matches!(
        bob.handle
            .fetch(rid, eve.id, DEFAULT_TIMEOUT, None)
            .unwrap(),
        FetchResult::Success { .. }
    );
    let repo = bob.storage.repository(rid).unwrap();
    let eve_remote = repo.remote(&eve.id).unwrap();
    let old_refs = eve_remote.refs;

    // At this stage, Alice and Bob have Eve's fork and Eve does not
    // have Bob's fork

    let issue_id = eve.issue(
        rid,
        Title::new("Outdated Sigrefs").unwrap(),
        "Outdated sigrefs are harshing my vibes",
    );
    let repo = eve.storage.repository(rid).unwrap();
    let eves_refs = repo.remote(&eve.id).unwrap().refs;

    // Get the current state of eve's refs in alice's storage
    log::debug!(target: "test", "Alice fetches from Eve..");
    assert_matches!(
        alice
            .handle
            .fetch(rid, eve.id, DEFAULT_TIMEOUT, None)
            .unwrap(),
        FetchResult::Success { .. }
    );
    let repo = alice.storage.repository(rid).unwrap();
    let issues = issue::Issues::open(&repo, WriteAs::new(&alice.signer)).unwrap();
    assert!(
        issues.get(&issue_id).unwrap().is_some(),
        "Alice did not fetch issue {issue_id}"
    );
    let eve_remote = repo.remote(&eve.id).unwrap();
    let eves_refs_expected = eve_remote.refs;
    assert_ne!(eves_refs_expected, old_refs);
    assert_eq!(eves_refs_expected, eves_refs);

    log::debug!(target: "test", "Alice fetches from Bob..");

    alice
        .handle
        .follow(bob.id, Some(Alias::new("bob")))
        .unwrap();
    assert_matches!(
        alice
            .handle
            .fetch(rid, bob.id, DEFAULT_TIMEOUT, None)
            .unwrap(),
        FetchResult::Success { .. }
    );

    // Ensure that Eve's refs have not changed after fetching the old refs from Bob.
    let repo = alice.storage.repository(rid).unwrap();
    let eve_remote = repo.remote(&eve.id).unwrap();
    let eves_refs = eve_remote.refs;

    assert_ne!(eves_refs, old_refs);
    assert_eq!(eves_refs_expected, eves_refs);
}

#[test]
fn outdated_delegate_sigrefs() {
    let tmp = tempfile::tempdir().unwrap();

    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let eve = Node::init(tmp.path(), config::relay("eve"), 42);

    let rid = alice.project("acme", "");

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();
    let mut eve = eve.spawn();

    bob.handle.seed(rid, Scope::All).unwrap();
    eve.handle.seed(rid, Scope::All).unwrap();
    alice.connect(&bob);
    bob.connect(&eve);
    eve.connect(&alice);
    converge([&alice, &bob, &eve]);

    bob.handle
        .fetch(rid, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(bob.storage.contains(&rid).unwrap());
    rad::fork(rid, &bob.signer, &bob.storage).unwrap();

    eve.handle
        .fetch(rid, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(eve.storage.contains(&rid).unwrap());
    rad::fork(rid, &eve.signer, &eve.storage).unwrap();

    alice
        .handle
        .follow(eve.id, Some(Alias::new("eve")))
        .unwrap();
    alice
        .handle
        .fetch(rid, eve.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    let repo = alice.storage.repository(rid).unwrap();
    assert!(repo.remote(&eve.id).is_ok());

    log::debug!(target: "test", "Bob fetches from Eve..");
    assert_matches!(
        bob.handle
            .fetch(rid, eve.id, DEFAULT_TIMEOUT, None)
            .unwrap(),
        FetchResult::Success { .. }
    );
    let repo = bob.storage.repository(rid).unwrap();
    let alice_remote = repo.remote(&alice.id).unwrap();
    let old_refs = alice_remote.refs;

    // At this stage, Alice and Bob have Eve's fork and Eve does not
    // have Bob's fork

    alice.issue(
        rid,
        Title::new("Outdated Sigrefs").unwrap(),
        "Outdated sigrefs are harshing my vibes",
    );
    let repo = alice.storage.repository(rid).unwrap();
    let alice_refs = repo.remote(&alice.id).unwrap().refs;

    // Get the current state of eve's refs in alice's storage
    log::debug!(target: "test", "Alice fetches from Eve..");
    assert_matches!(
        eve.handle
            .fetch(rid, alice.id, DEFAULT_TIMEOUT, None)
            .unwrap(),
        FetchResult::Success { .. }
    );
    let repo = eve.storage.repository(rid).unwrap();
    let alice_remote = repo.remote(&alice.id).unwrap();
    let alice_refs_expected = alice_remote.refs;
    assert_ne!(alice_refs_expected, old_refs);
    assert_eq!(alice_refs_expected, alice_refs);

    log::debug!(target: "test", "Alice fetches from Bob..");

    eve.handle.follow(bob.id, Some(Alias::new("bob"))).unwrap();
    assert_matches!(
        eve.handle
            .fetch(rid, bob.id, DEFAULT_TIMEOUT, None)
            .unwrap(),
        FetchResult::Success { .. }
    );

    // Ensure that Eve's refs have not changed after fetching the old refs from Bob.
    let repo = eve.storage.repository(rid).unwrap();
    let alice_remote = repo.remote(&alice.id).unwrap();
    let alice_refs = alice_remote.refs;

    assert_ne!(alice_refs, old_refs);
    assert_eq!(alice_refs_expected, alice_refs);
}

#[test]
fn missing_default_branch() {
    let tmp = tempfile::tempdir().unwrap();

    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);

    let rid = alice.project("acme", "");

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();

    alice.handle.seed(rid, Scope::All).unwrap();
    bob.handle.seed(rid, Scope::All).unwrap();
    alice.connect(&bob);
    converge([&alice, &bob]);

    bob.handle
        .fetch(rid, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(bob.storage.contains(&rid).unwrap());

    // Fetching from still works despite not having
    // `refs/heads/master`, but has `rad/sigrefs`.
    bob.issue(
        rid,
        Title::new("Hello, Acme").unwrap(),
        "Popping in to say hello",
    );
    alice
        .handle
        .fetch(rid, bob.id, DEFAULT_TIMEOUT, None)
        .unwrap();

    {
        let repo = bob.storage.repository(rid).unwrap();
        assert!(repo.canonical_head().is_ok());
        assert!(repo.canonical_identity_doc().is_ok());
        assert!(repo.head().is_ok());
    }

    // If for some reason Alice managed to delete her master reference
    {
        let repo = alice.storage.repository_mut(rid).unwrap();
        let mut r = repo
            .backend
            .find_reference(&format!("refs/namespaces/{}/refs/heads/master", alice.id))
            .unwrap();
        r.delete().unwrap();
        repo.sign_refs(&alice.signer).unwrap();
    }

    // Fetching from her will still succeed.
    assert_matches!(
        bob.handle
            .fetch(rid, alice.id, DEFAULT_TIMEOUT, None)
            .unwrap(),
        FetchResult::Success { .. }
    );
    let repo = bob.storage.repository(rid).unwrap();
    // The canonical head cannot be computed, though.
    assert!(repo.canonical_head().is_err());
}

#[test]
fn missing_delegate_default_branch() {
    use radicle::identity::Identity;
    use radicle::storage::git::Repository;
    let tmp = tempfile::tempdir().unwrap();

    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let seed = Node::init(tmp.path(), config::relay("seed"), 7);

    let rid = alice.project("acme", "");

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();
    let mut seed = seed.spawn();

    let bob_events = bob.handle.events();

    alice.handle.seed(rid, Scope::All).unwrap();
    bob.handle.seed(rid, Scope::All).unwrap();
    seed.handle.seed(rid, Scope::All).unwrap();
    alice.connect(&seed);
    converge([&seed]);
    bob.connect(&seed);

    bob.handle
        .fetch(rid, seed.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    bob_events
        .wait(
            |e| {
                matches!(e, Event::RefsFetched { updated, .. } if !updated.is_empty()).then_some(())
            },
            DEFAULT_TIMEOUT,
        )
        .unwrap();
    assert!(bob.storage.contains(&rid).unwrap());

    let bob_key = *bob.signer.public_key();

    // Helper to assert that Bob's default branch is not in storage
    let assert_bobs_default_is_missing = |repo: &Repository| {
        let doc = repo.identity_doc().unwrap();
        let project = doc.project().unwrap().unwrap();
        let default_branch = repo.reference(
            &bob_key,
            &radicle::git::refs::branch(project.default_branch()),
        );
        assert!(matches!(
            default_branch,
            Err(e) if e.is_not_found()
        ));
    };

    // Add Bob as a delegate to the identity document
    {
        let repo = alice.storage.repository(rid).unwrap();
        let mut identity = Identity::load_mut(&repo, &alice.signer).unwrap();
        let doc = repo
            .identity_doc()
            .unwrap()
            .doc
            .with_edits(|doc| {
                doc.delegate(bob.signer.public_key().into());
            })
            .unwrap();
        let rev = identity
            .update(Title::new("Add Bob").unwrap(), "", &doc)
            .unwrap();
        repo.set_identity_head_to(rev).unwrap();

        let new = repo.identity_doc().unwrap().doc;
        assert!(
            new.is_delegate(&bob_key.into()),
            "Bob must be a delegate after the update"
        );
    }

    // We ensure that Bob does not have the default branch
    let repo = bob.storage.repository(rid).unwrap();
    assert_bobs_default_is_missing(&repo);

    // Create an issue to ensure there are new refs to fetch
    let issue = bob.issue(
        rid,
        Title::new("Delegate Issue").unwrap(),
        "Further investigation into delegates",
    );
    let assert_bobs_issue_exists = |repo: &Repository| {
        let issue_ref = radicle::git::refs::storage::cob_with_namespace(
            bob.signer.public_key(),
            &radicle::cob::issue::TYPENAME,
            &issue,
        );
        assert!(repo.backend.find_reference(issue_ref.as_str()).is_ok(),);
    };

    // The seed fetches from Bob and checks that:
    // a) Bob's default branch is still missing
    // b) Bob's issue is there
    assert_matches!(
        seed.handle
            .fetch(rid, bob.id, DEFAULT_TIMEOUT, None)
            .unwrap(),
        FetchResult::Success { .. }
    );
    {
        let repo = seed.storage.repository(rid).unwrap();
        assert_bobs_default_is_missing(&repo);
        assert_bobs_issue_exists(&repo);
    }

    // Do the same for Alice
    assert_matches!(
        alice
            .handle
            .fetch(rid, seed.id, DEFAULT_TIMEOUT, None)
            .unwrap(),
        FetchResult::Success { .. }
    );
    {
        let repo = alice.storage.repository(rid).unwrap();
        assert_bobs_default_is_missing(&repo);
        assert_bobs_issue_exists(&repo);
    }

    // Check that Bob can still fetch from the seed
    assert_matches!(
        bob.handle
            .fetch(rid, seed.id, DEFAULT_TIMEOUT, None)
            .unwrap(),
        FetchResult::Success { .. }
    );
}

#[test]
fn background_foreground_fetch() {
    let tmp = tempfile::tempdir().unwrap();

    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let eve = Node::init(tmp.path(), config::relay("eve"), 42);

    let rid = alice.project("acme", "");

    let mut alice = alice.spawn();
    let alice_events = alice.handle.events();
    let mut bob = bob.spawn();
    let mut eve = eve.spawn();

    bob.handle.seed(rid, Scope::Followed).unwrap();
    eve.handle.seed(rid, Scope::Followed).unwrap();
    alice.connect(&bob);
    alice.connect(&eve);
    converge([&alice, &bob, &eve]);

    bob.handle
        .fetch(rid, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(bob.storage.contains(&rid).unwrap());
    rad::fork(rid, &bob.signer, &bob.storage).unwrap();

    eve.handle
        .fetch(rid, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(eve.storage.contains(&rid).unwrap());
    rad::fork(rid, &eve.signer, &eve.storage).unwrap();

    // Alice fetches Eve's fork and we make note of the sigrefs
    alice
        .handle
        .follow(eve.id, Some(Alias::new("eve")))
        .unwrap();
    alice
        .handle
        .fetch(rid, eve.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    let repo = alice.storage.repository(rid).unwrap();
    assert!(repo.remote(&eve.id).is_ok());
    let repo = alice.storage.repository(rid).unwrap();
    let eve_remote = repo.remote(&eve.id).unwrap();
    let old_refs = eve_remote.refs;

    // Eve creates an issue, updating their refs, and we make note of
    // the new refs
    eve.issue(
        rid,
        Title::new("Outdated Sigrefs").unwrap(),
        "Outdated sigrefs are harshing my vibes",
    );
    let repo = eve.storage.repository(rid).unwrap();
    let eves_refs = repo.remote(&eve.id).unwrap().refs;

    // Alice follows Bob and they make a new change and announce it,
    // this initiates a background fetch for Alice from Bob
    alice
        .handle
        .follow(bob.id, Some(Alias::new("bob")))
        .unwrap();
    bob.issue(
        rid,
        Title::new("Concurrent fetches").unwrap(),
        "Concurrent fetches are harshing my vibes",
    );
    bob.handle.announce_refs_for(rid, [bob.id]).unwrap();
    alice_events
        .wait(
            |e| matches!(e, Event::RefsAnnounced { .. }).then_some(()),
            DEFAULT_TIMEOUT,
        )
        .unwrap();

    // Alice initiates a fetch from Eve and we ensure that we get the
    // updated refs from Eve, and the fetch from Bob should not
    // interfere
    log::debug!(target: "test", "Alice fetches from Eve..");
    assert_matches!(
        alice
            .handle
            .fetch(rid, eve.id, DEFAULT_TIMEOUT, None)
            .unwrap(),
        FetchResult::Success { .. }
    );
    let repo = alice.storage.repository(rid).unwrap();
    let eve_remote = repo.remote(&eve.id).unwrap();
    let eves_refs_expected = eve_remote.refs;
    assert_ne!(eves_refs_expected, old_refs);
    assert_eq!(eves_refs_expected, eves_refs);
}

#[test]
/// Alice is offline while Bob pushes some changes to the repo. When Alice reconnects,
/// she is made aware of the changes via the `subscribe` message, and fetches from the seed.
fn catchup_on_refs_announcements() {
    let tmp = tempfile::tempdir().unwrap();
    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let bob_id = bob.id;
    let seed = Node::init(tmp.path(), config::relay("seed"), 7);
    let acme = alice.project("acme", "");

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();
    let mut seed = seed.spawn();

    bob.handle.seed(acme, Scope::All).unwrap();
    seed.handle.seed(acme, Scope::All).unwrap();

    alice.connect(&seed);
    seed.has_repository(&acme);
    alice.disconnect(&seed);
    bob.connect(&seed);
    bob.has_repository(&acme);

    log::debug!(target: "test", "Bob creating his issue..");
    bob.issue(acme, Title::new("Bob's issue").unwrap(), "[..]");
    bob.handle.announce_refs_for(acme, [bob.id]).unwrap();

    log::debug!(target: "test", "Waiting for seed to fetch Bob's refs from Bob..");
    seed.has_remote_of(&acme, &bob.id); // Seed fetches Bob's refs.
    bob.disconnect(&seed);
    bob.shutdown();

    log::debug!(target: "test", "Alice re-connects to the seed..");
    alice.connect(&seed);
    alice.has_remote_of(&acme, &bob_id);
}

#[test]
fn multiple_offline_inits() {
    let tmp = tempfile::tempdir().unwrap();

    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);

    let acme = alice.project("acme", "");
    let radcliffe = alice.project("radcliffe", "");
    let cobs = alice.project("cobs", "");
    let projects = [acme, radcliffe, cobs];

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();

    for rid in &projects {
        bob.handle.seed(*rid, Scope::All).unwrap();
    }

    alice.connect(&bob).converge([&bob]);

    for repo in bob.storage.repositories().unwrap() {
        assert!(projects.contains(&repo.rid), "Bob is missing {}", repo.rid);
    }
}

#[test]
fn channel_reader_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let limits = radicle::node::config::Limits {
        fetch_pack_receive: radicle::node::config::FetchPackSizeLimit::bytes(1000),
        ..radicle::node::config::Limits::default()
    };
    let bob = Node::init(
        tmp.path(),
        Config {
            limits,
            ..config::relay("bob")
        },
        37,
    );
    let acme = alice.project("acme", "");

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();

    alice.connect(&bob);
    converge([&alice, &bob]);

    let updated = bob.handle.seed(acme, Scope::All).unwrap();
    assert!(updated);

    let result = bob
        .handle
        .fetch(acme, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(!result.is_success());

    let FetchResult::Failed { reason } = result else {
        panic!("fetch result must be failed")
    };
    // Either gitoxide will error by being unable to consume the packet, or the
    // byte limit error will be returned
    assert!(
        reason.contains("Failed to consume the pack sent by the remote")
            || reason.contains("exceeded number of allowed bytes"),
        "actual: {reason}"
    );
}

#[test]
fn fetch_emits_canonical_ref_update() {
    let tmp = tempfile::tempdir().unwrap();
    let scale = config::scale();
    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);

    let (repo, _) = fixtures::repository(tmp.path());
    fixtures::populate(&repo, scale.max(3));

    let rid = alice.project_from("acme", "", &repo);

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();
    let bob_events = bob.handle.events();

    bob.handle.seed(rid, Scope::All).unwrap();
    alice.connect(&bob);

    let result = bob
        .handle
        .fetch(rid, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(result.is_success());

    // Drain all the events including initial `CanonicalRefUpdated`
    // from fetch
    while bob_events.try_recv().is_ok() {}

    let default_branch: git::fmt::Qualified = {
        let repo = alice.storage.repository(rid).unwrap();
        let proj = repo.identity_doc().unwrap().project().unwrap().unwrap();
        git::fmt::lit::refs_heads(proj.default_branch()).into()
    };

    alice.commit_to(rid, &default_branch);

    alice.handle.announce_refs_for(rid, [alice.id]).unwrap();

    bob_events
        .wait(
            |e| {
                matches!(e, Event::CanonicalRefUpdated { refname, .. } if *refname == default_branch)
                    .then_some(())
            },
            time::Duration::from_secs(9 * scale as u64),
        )
        .unwrap();
}

#[test]
fn non_fast_forward_identity_doc() {
    use radicle::identity::Identity;

    let tmp = tempfile::tempdir().unwrap();

    let mut alice = Node::init(tmp.path(), Config::test(Alias::new("alice")), 13);
    let bob = Node::init(tmp.path(), Config::test(Alias::new("bob")), 37);
    let eve = Node::init(tmp.path(), Config::test(Alias::new("eve")), 42);
    let alice_laptop = Node::init(tmp.path(), Config::test(Alias::new("alice-laptop")), 113);

    let rid = alice.project("acme", "");

    let mut alice = alice.spawn();
    let mut alice_laptop = alice_laptop.spawn();
    let mut bob = bob.spawn();
    let bob_events = bob.handle.events();
    let mut eve = eve.spawn();

    let has_issue = |node: &NodeHandle, issue: &cob::ObjectId| -> bool {
        let repo = node.storage.repository(rid).unwrap();
        repo.contains(**issue).unwrap()
    };

    alice.connect(&alice_laptop);
    alice.connect(&bob);
    alice.connect(&eve);
    eve.connect(&bob);
    eve.connect(&alice_laptop);

    // Due to permissive relaying, we need to lock down the scope for the RID.
    //
    // See: [`radicle-protocol::service::Service::relay()`] and
    //      [`radicle-protocol::service::Service::relay_announcement()`]
    alice.handle.seed(rid, Scope::Followed).unwrap();

    // Bob and Eve have the same state for the repository
    bob.handle.seed(rid, Scope::Followed).unwrap();
    bob.handle
        .fetch(rid, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();

    alice_laptop.handle.seed(rid, Scope::All).unwrap();
    alice_laptop
        .handle
        .fetch(rid, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();

    // Alice pushes new references to her laptop
    let issue = alice_laptop.issue(
        rid,
        "Feature #1".parse().unwrap(),
        "Implementing new feature",
    );

    // Eve will fetch these references since her scope is "all"
    eve.handle.seed(rid, Scope::All).unwrap();
    eve.handle
        .fetch(rid, alice_laptop.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(has_issue(&eve, &issue));

    bob_events
        .wait(
            |e| matches!(e, Event::RefsAnnounced { nid, .. } if *nid == eve.id).then_some(()),
            DEFAULT_TIMEOUT,
        )
        .unwrap();

    // Alice updates the identity of the document to include her laptop
    let (prev, next) = {
        let repo = alice.storage.repository(rid).unwrap();
        let mut identity = Identity::load_mut(&repo, &alice.signer).unwrap();
        let prev = identity.current;
        let doc = repo
            .identity_doc()
            .unwrap()
            .doc
            .with_edits(|raw| raw.delegate(alice_laptop.id.into()))
            .unwrap();
        let rev = identity
            .update(Title::new("Add Laptop").unwrap(), "", &doc)
            .unwrap();
        repo.set_identity_head_to(rev).unwrap();
        (prev, rev)
    };

    assert!(!has_issue(&alice, &issue));

    // Bob fetches from Alice and we see the identity document was updated.
    //
    // Bob does not have the issue because Alice does not have the updates from
    // Alice's Laptop.
    let result = bob
        .handle
        .fetch(rid, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(matches!(result, FetchResult::Success { .. }));
    assert!(!has_issue(&bob, &issue));
    let repo = bob.storage.repository(rid).unwrap();
    let identity = Identity::load_mut(&repo, &bob.signer).unwrap();
    assert_eq!(identity.current, next);
    assert_eq!(identity.parent, Some(prev));

    // Bob fetches from Eve, the identity document should remain the same, but
    // since Bob now knows that Alice's Laptop is a delegate, the issue should
    // be fetched.
    bob.handle
        .fetch(rid, eve.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(matches!(result, FetchResult::Success { .. }));
    assert!(has_issue(&bob, &issue));
    let repo = bob.storage.repository(rid).unwrap();
    let identity = Identity::load_mut(&repo, &bob.signer).unwrap();
    assert_eq!(identity.current, next);
    assert_eq!(identity.parent, Some(prev));
}

#[test]
fn block_active_connection() {
    let tmp = tempfile::tempdir().unwrap();
    let alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);

    let mut alice = alice.spawn();
    let bob = bob.spawn();

    alice.connect(&bob);
    converge([&alice, &bob]);

    let events = alice.handle.events();
    assert!(alice.handle.block(bob.id).unwrap());

    events
        .wait(
            |e| matches!(e, Event::PeerDisconnected { nid, .. } if *nid == bob.id).then_some(()),
            DEFAULT_TIMEOUT,
        )
        .unwrap();

    let sessions = alice.handle.sessions().unwrap();
    assert!(sessions.iter().all(|s| s.nid != bob.id));
}

#[test]
fn block_prevents_connection() {
    let tmp = tempfile::tempdir().unwrap();
    let alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();

    assert!(alice.handle.block(bob.id).unwrap());

    let result = alice
        .handle
        .connect(bob.id, bob.addr.into(), ConnectOptions::default())
        .unwrap();

    assert_matches!(result, ConnectResult::Disconnected { .. });

    let events = alice.handle.events();
    bob.connect(&alice);

    // Alice receives Bob's inbound connection, but disconnects from him.
    events
        .wait(
            |e| matches!(e, Event::PeerDisconnected { nid, .. } if *nid == bob.id).then_some(()),
            time::Duration::from_secs(10),
        )
        .unwrap();

    let sessions = alice.handle.sessions().unwrap();
    assert!(sessions.iter().all(|s| s.nid != bob.id));
}

#[test]
fn block_prevents_fetch() {
    let tmp = tempfile::tempdir().unwrap();
    let alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let rid = bob.project("acme", "");

    let mut alice = alice.spawn();
    let bob = bob.spawn();

    assert!(alice.handle.block(bob.id).unwrap());

    let result = alice
        .handle
        .fetch(rid, bob.id, time::Duration::from_secs(5), None)
        .unwrap();

    assert_matches!(result, FetchResult::Failed { .. });
}

#[test]
fn fetch_does_not_contain_rad_sigrefs_parent() {
    use radicle::storage::refs::SIGREFS_PARENT;

    let tmp = tempfile::tempdir().unwrap();

    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);

    let rid = alice.project("acme", "");

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();

    bob.handle.seed(rid, Scope::All).unwrap();
    alice.connect(&bob);
    converge([&alice, &bob]);

    bob.handle
        .fetch(rid, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(bob.storage.contains(&rid).unwrap());
    rad::fork(rid, &bob.signer, &bob.storage).unwrap();

    let issue_id = alice.issue(
        rid,
        Title::new("No rad/sigrefs-parent").unwrap(),
        "sigrefs are harshing my vibes",
    );
    let repo = alice.storage.repository(rid).unwrap();
    let alice_signed_refs = repo.remote(&alice.id).unwrap().refs;

    log::debug!(target: "test", "Bob fetches from Alice..");
    assert_matches!(
        bob.handle
            .fetch(rid, alice.id, DEFAULT_TIMEOUT, None)
            .unwrap(),
        FetchResult::Success { .. }
    );
    let repo = bob.storage.repository(rid).unwrap();
    let issues = issue::Issues::open(&repo, ReadOnly).unwrap();
    assert!(
        issues.get(&issue_id).unwrap().is_some(),
        "Bob did not fetch issue {issue_id}"
    );

    let repo = bob.storage.repository(rid).unwrap();
    let alice_remote = repo.remote(&alice.id).unwrap();

    assert_eq!(alice_signed_refs.refs(), alice_remote.refs());
    assert!(alice_remote.refs().get(&SIGREFS_PARENT).is_none());
}

#[test]
fn fetch_emits_canonical_ref_update_partial_glob() {
    let tmp = tempfile::tempdir().unwrap();
    let scale = config::scale();
    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);

    let (repo, _) = fixtures::repository(tmp.path());
    let rid = alice.project_from("acme", "", &repo);

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();
    let bob_events = bob.handle.events();

    {
        let repo = alice.storage.repository(rid).unwrap();
        let mut identity = radicle::identity::Identity::load_mut(&repo, &alice.signer).unwrap();
        let doc = repo
            .identity_doc()
            .unwrap()
            .doc
            .with_edits(|raw| {
                let crefs = serde_json::json!({
                    "rules": {
                        "refs/heads/main*": {
                            "threshold": 1,
                            "allow": "delegates"
                        }
                    }
                });

                raw.payload.insert(
                    radicle::identity::doc::PayloadId::canonical_refs().clone(),
                    radicle::identity::doc::Payload::from(crefs),
                );
            })
            .unwrap();

        let rev = identity
            .update(Title::new("Add main* rule").unwrap(), "", &doc)
            .unwrap();
        repo.set_identity_head_to(rev).unwrap();
    }

    bob.handle.seed(rid, Scope::All).unwrap();
    alice.connect(&bob);

    let result = bob
        .handle
        .fetch(rid, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(result.is_success());

    let target_branch: git::fmt::Qualified = git::fmt::qualified!("refs/heads/main-2026q2");
    alice.commit_to(rid, &target_branch);
    alice.handle.announce_refs_for(rid, [alice.id]).unwrap();

    bob_events
        .wait(
            |e| {
                matches!(e, Event::CanonicalRefUpdated { refname, .. } if *refname == target_branch)
                    .then_some(())
            },
            time::Duration::from_secs(9 * scale as u64),
        )
        .unwrap();
}

/// A gate for the dial tests: it resolves `name` to `answers`, waiting on
/// `hold` first if there is one, and allows only `allowed`.
#[derive(Debug)]
struct TestGate {
    name: String,
    answers: Vec<std::net::SocketAddr>,
    allowed: Vec<std::net::IpAddr>,
    hold: Option<std::sync::Mutex<std::sync::mpsc::Receiver<()>>>,
    timeout: time::Duration,
}

impl radicle::node::dial::Gate for TestGate {
    fn allows(&self, _target: &radicle::node::Address, addr: &std::net::SocketAddr) -> bool {
        self.allowed.contains(&addr.ip())
    }

    fn resolve(&self, host: &str, _port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
        if let Some(hold) = &self.hold {
            hold.lock().unwrap().recv().ok();
        }
        if host == self.name {
            Ok(self.answers.clone())
        } else {
            Err(std::io::ErrorKind::NotFound.into())
        }
    }

    fn resolve_timeout(&self) -> time::Duration {
        self.timeout
    }
}

fn test_gate(bob: &NodeHandle, allowed: bool) -> TestGate {
    TestGate {
        name: "bob.test".to_owned(),
        answers: vec![bob.addr],
        allowed: if allowed { vec![bob.addr.ip()] } else { vec![] },
        hold: None,
        timeout: time::Duration::from_secs(10),
    }
}

fn by_name(bob: &NodeHandle) -> radicle::node::Address {
    format!("bob.test:{}", bob.addr.port()).parse().unwrap()
}

fn connect(
    alice: &mut NodeHandle,
    bob: &NodeHandle,
    addr: radicle::node::Address,
) -> ConnectResult {
    alice
        .handle
        .connect(
            bob.id,
            addr,
            ConnectOptions {
                persistent: false,
                timeout: time::Duration::from_secs(10),
            },
        )
        .unwrap()
}

#[test]
// heartwood#11 (freedom-core design 0008): a name is resolved through the
// node's gate, and the node connects to the address it checked.
fn test_dial_resolves_a_name_through_the_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let bob = Node::init(tmp.path(), config::relay("bob"), 37).spawn();
    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13)
        .spawn_with_gate(std::sync::Arc::new(test_gate(&bob, true)));

    let result = connect(&mut alice, &bob, by_name(&bob));
    assert!(matches!(result, ConnectResult::Connected), "{result:?}");
}

#[test]
// An address the gate refuses isn't dialled, given directly or resolved from
// a name.
fn test_dial_refused_by_the_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let bob = Node::init(tmp.path(), config::relay("bob"), 37).spawn();
    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13)
        .spawn_with_gate(std::sync::Arc::new(test_gate(&bob, false)));

    let direct = connect(&mut alice, &bob, bob.addr.into());
    assert!(
        matches!(direct, ConnectResult::Disconnected { .. }),
        "{direct:?}"
    );
    let named = connect(&mut alice, &bob, by_name(&bob));
    assert!(
        matches!(named, ConnectResult::Disconnected { .. }),
        "{named:?}"
    );
}

#[test]
// A resolver that doesn't answer fails its dial at the gate's deadline, and
// holds up nothing else: the node answers its handle meanwhile, and the late
// answer is dropped.
fn test_dial_a_resolver_that_hangs_fails_its_dial_only() {
    let tmp = tempfile::tempdir().unwrap();
    let bob = Node::init(tmp.path(), config::relay("bob"), 37).spawn();
    let (release, hold) = std::sync::mpsc::channel();
    let gate = TestGate {
        hold: Some(std::sync::Mutex::new(hold)),
        timeout: time::Duration::from_millis(300),
        ..test_gate(&bob, true)
    };
    let alice = Node::init(tmp.path(), config::relay("alice"), 13)
        .spawn_with_gate(std::sync::Arc::new(gate));

    // The resolver is let go after 2 s, well past its dial's deadline.
    let releaser = thread::spawn(move || {
        thread::sleep(time::Duration::from_secs(2));
        release.send(()).ok();
    });
    let started = time::Instant::now();
    let mut handle = alice.handle.clone();
    let (bob_id, addr) = (bob.id, by_name(&bob));
    let dialling = thread::spawn(move || {
        handle
            .connect(
                bob_id,
                addr,
                ConnectOptions {
                    persistent: false,
                    timeout: time::Duration::from_secs(10),
                },
            )
            .unwrap()
    });
    // While the resolver hangs, the node answers at once.
    thread::sleep(time::Duration::from_millis(100));
    let asked = time::Instant::now();
    assert!(alice.handle.sessions().is_ok());
    assert!(
        asked.elapsed() < time::Duration::from_millis(500),
        "the node waited on its resolver"
    );
    let result = dialling.join().unwrap();
    assert!(
        matches!(result, ConnectResult::Disconnected { .. }),
        "{result:?}"
    );
    assert!(
        started.elapsed() < time::Duration::from_secs(2),
        "the dial waited for its resolver past the deadline"
    );

    // The answer, once it comes, is too late: nothing is dialled.
    let events = alice.handle.events();
    releaser.join().unwrap();
    let connected = events.wait(
        |e| matches!(e, Event::PeerConnected { nid } if nid == &bob.id).then_some(()),
        time::Duration::from_secs(1),
    );
    assert!(connected.is_err(), "a late answer was dialled");
    let sessions = alice.handle.sessions().unwrap();
    assert!(
        !sessions
            .iter()
            .any(|s| s.nid == bob.id && s.state.is_connected()),
        "a late answer connected"
    );
}

/// A gate whose resolver waits until it is released, counting the calls in
/// it, and then answers `answers`; it allows everything.
#[derive(Debug)]
struct HeldGate {
    active: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    release: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    answers: Vec<std::net::SocketAddr>,
}

impl HeldGate {
    fn new(answers: Vec<std::net::SocketAddr>) -> Self {
        Self {
            active: Default::default(),
            release: Default::default(),
            answers,
        }
    }

    fn release(&self) {
        *self.release.0.lock().unwrap() = true;
        self.release.1.notify_all();
    }

    /// Waits until exactly `count` calls are in the resolver.
    fn wait_for(&self, count: usize) {
        let until = time::Instant::now() + time::Duration::from_secs(5);
        while self.active.load(std::sync::atomic::Ordering::SeqCst) != count {
            assert!(
                time::Instant::now() < until,
                "{} calls in the resolver, not {count}",
                self.active.load(std::sync::atomic::Ordering::SeqCst)
            );
            thread::sleep(time::Duration::from_millis(5));
        }
    }
}

impl radicle::node::dial::Gate for HeldGate {
    fn allows(&self, _: &radicle::node::Address, _: &std::net::SocketAddr) -> bool {
        true
    }

    fn resolve(&self, _: &str, _: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
        use std::sync::atomic::Ordering::SeqCst;

        self.active.fetch_add(1, SeqCst);
        let (lock, changed) = &*self.release;
        let mut released = lock.lock().unwrap();
        while !*released {
            released = changed.wait(released).unwrap();
        }
        drop(released);
        self.active.fetch_sub(1, SeqCst);
        Ok(self.answers.clone())
    }

    fn resolve_timeout(&self) -> time::Duration {
        time::Duration::from_millis(200)
    }
}

#[test]
// Review of heartwood #4, round 1: resolutions are bounded by the pool, as
// many at once as the node may dial and at most four, even when their dials
// have given up, and a shutdown doesn't wait on a resolver for long.
fn test_dial_resolutions_are_bounded_by_the_pool() {
    let tmp = tempfile::tempdir().unwrap();
    let gate = std::sync::Arc::new(HeldGate::new(vec![]));
    let mut cfg = config::relay("alice");
    cfg.limits.connection.outbound = 2.into();
    let alice = Node::init(tmp.path(), cfg, 13).spawn_with_gate(gate.clone());
    let events = alice.handle.events();
    for wave in 0..2u8 {
        for i in 0..8u8 {
            let key = SigningKey::from_seed(radicle::crypto::Seed::new([40 + wave * 8 + i; 32]));
            alice
                .handle
                .command(service::Command::Connect(
                    *key.public_key(),
                    format!("node-{wave}-{i}.test:8776").parse().unwrap(),
                    ConnectOptions {
                        persistent: false,
                        timeout: time::Duration::from_secs(2),
                    },
                ))
                .unwrap();
        }
        // Two resolvers, both held; two more queued; the other four refused
        // at once, for want of room.
        gate.wait_for(2);
        let mut refused = 0;
        while refused < 4 {
            let reason = events
                .wait(
                    |e| match e {
                        Event::PeerDisconnected { reason, .. } => Some(reason.clone()),
                        _ => None,
                    },
                    time::Duration::from_secs(2),
                )
                .expect("the dials beyond the queue are refused");
            refused += usize::from(reason.contains("too many names are being resolved"));
        }
        thread::sleep(time::Duration::from_millis(500));
        gate.wait_for(2);
    }

    // A shutdown with both resolvers still held returns all the same, soon.
    let started = time::Instant::now();
    alice.shutdown();
    assert!(
        started.elapsed() < time::Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    gate.release();
    gate.wait_for(0);
}

#[test]
// Review of heartwood #4, round 1: an answer that comes after its dial's
// deadline isn't dialled, however long the reactor was busy before it got
// to it.
fn test_dial_a_late_answer_fails_however_busy_the_reactor_was() {
    let tmp = tempfile::tempdir().unwrap();
    let bob = Node::init(tmp.path(), config::relay("bob"), 37).spawn();
    let gate = std::sync::Arc::new(HeldGate::new(vec![bob.addr]));
    let alice = Node::init(tmp.path(), config::relay("alice"), 13).spawn_with_gate(gate.clone());

    let mut handle = alice.handle.clone();
    let (nid, addr) = (bob.id, by_name(&bob));
    let connecting = thread::spawn(move || {
        handle
            .connect(
                nid,
                addr,
                ConnectOptions {
                    persistent: false,
                    timeout: time::Duration::from_secs(5),
                },
            )
            .unwrap()
    });
    gate.wait_for(1);
    // The reactor is kept busy for 700 ms; the answer comes 350 ms in, past
    // its 200 ms deadline, while it is.
    let (entered, entering) = std::sync::mpsc::sync_channel(1);
    let busy: std::sync::Arc<service::QueryState> = std::sync::Arc::new(move |_| {
        entered.send(()).ok();
        thread::sleep(time::Duration::from_millis(700));
        Ok(())
    });
    let (answered, _) = std::sync::mpsc::sync_channel(1);
    alice
        .handle
        .command(service::Command::QueryState(busy, answered))
        .unwrap();
    entering.recv_timeout(time::Duration::from_secs(2)).unwrap();
    thread::sleep(time::Duration::from_millis(350));
    gate.release();

    let result = connecting.join().unwrap();
    assert!(
        matches!(result, ConnectResult::Disconnected { .. }),
        "a late answer was dialled: {result:?}"
    );
}

#[test]
// Review of heartwood #4, round 1: a dial's deadline holds when the reactor
// is busy as it starts: a timer that fires early is set again.
fn test_dial_its_deadline_holds_after_a_busy_turn() {
    let tmp = tempfile::tempdir().unwrap();
    let bob = Node::init(tmp.path(), config::relay("bob"), 37).spawn();
    let gate = std::sync::Arc::new(HeldGate::new(vec![]));
    let alice = Node::init(tmp.path(), config::relay("alice"), 13).spawn_with_gate(gate.clone());
    let events = alice.handle.events();

    // A 350 ms command, then the dial, in the same reactor turn.
    let (entered, entering) = std::sync::mpsc::sync_channel(1);
    let busy: std::sync::Arc<service::QueryState> = std::sync::Arc::new(move |_| {
        entered.send(()).ok();
        thread::sleep(time::Duration::from_millis(350));
        Ok(())
    });
    let (answered, _) = std::sync::mpsc::sync_channel(1);
    alice
        .handle
        .command(service::Command::QueryState(busy, answered))
        .unwrap();
    entering.recv_timeout(time::Duration::from_secs(2)).unwrap();
    alice
        .handle
        .command(service::Command::Connect(
            bob.id,
            by_name(&bob),
            ConnectOptions {
                persistent: false,
                timeout: time::Duration::from_secs(2),
            },
        ))
        .unwrap();
    gate.wait_for(1);

    let timed_out = events.wait(
        |e| matches!(e, Event::PeerDisconnected { nid, .. } if *nid == bob.id).then_some(()),
        time::Duration::from_millis(650),
    );
    gate.release();
    gate.wait_for(0);
    assert!(timed_out.is_ok(), "the dial's deadline was lost");
}

#[test]
// Review of heartwood #4, round 1: a peer configured by name is resolved at
// start like any other, not refused because the resolvers weren't ready.
// Round 2: it is the first dial that connects, not a retry after it failed.
fn test_dial_a_configured_peer_by_name_at_start() {
    let tmp = tempfile::tempdir().unwrap();
    let bob = Node::init(tmp.path(), config::relay("bob"), 37).spawn();
    let mut alice = Node::init(tmp.path(), config::relay("alice"), 13);
    alice.config.connect = [radicle::node::config::ConnectAddress::from((
        bob.id,
        by_name(&bob),
    ))]
    .into_iter()
    .collect();
    let start = localtime::LocalTime::now();
    let alice = alice.spawn_with_gate(std::sync::Arc::new(test_gate(&bob, true)));

    let events = alice.handle.events();
    let since = || {
        alice
            .handle
            .sessions()
            .unwrap()
            .into_iter()
            .find_map(|s| match s.state {
                radicle::node::State::Connected { since, .. } if s.nid == bob.id => Some(since),
                _ => None,
            })
    };
    let since = since()
        .or_else(|| {
            events
                .wait(
                    |e| matches!(e, Event::PeerConnected { nid } if *nid == bob.id).then_some(()),
                    time::Duration::from_secs(10),
                )
                .ok()
                .and_then(|()| since())
        })
        .expect("alice never connected to bob by name");
    // A failed first dial is retried no sooner than the least reconnection
    // delay after it: a connection made before then is the first dial's.
    let after = since.duration_since(start);
    assert!(
        after < service::MIN_RECONNECTION_DELTA,
        "alice connected to bob {after} after starting: not on her first dial"
    );
}

/// `node`'s runtime, from its own configuration, or the error that refuses it.
fn init(node: crate::test::node::Node) -> Result<crate::runtime::Runtime, crate::runtime::Error> {
    let (_, signals) = std::sync::mpsc::sync_channel(1);
    crate::runtime::Runtime::init(
        node.home.clone(),
        node.config,
        Some(node.home.socket_default()),
        vec![([127, 0, 0, 1], 0).into()],
        signals,
        node.secret_key,
        std::sync::Arc::new(radicle::node::dial::Open),
        radicle::node::gate::RepoGate::new(),
    )
}

#[test]
// heartwood#12 (freedom-core design 0008): configuration checks at start are
// errors from `Runtime::init`, not panics.
fn test_init_refuses_a_zero_fetch_concurrency() {
    let tmp = tempfile::tempdir().unwrap();
    let mut node = Node::init(tmp.path(), config::relay("alice"), 13);
    node.config.limits.fetch_concurrency = 0.into();
    assert!(matches!(
        init(node),
        Err(crate::runtime::Error::ZeroFetchConcurrency)
    ));
}

#[test]
fn test_init_refuses_too_many_external_addresses() {
    let tmp = tempfile::tempdir().unwrap();
    let mut node = Node::init(tmp.path(), config::relay("alice"), 13);
    node.config.external_addresses = (0..=service::ADDRESS_LIMIT as u16)
        .map(|port| std::net::SocketAddr::from(([192, 0, 2, 1], 8000 + port)).into())
        .collect();
    match init(node) {
        Err(crate::runtime::Error::TooManyAddresses(e)) => {
            assert_eq!(e.0, service::ADDRESS_LIMIT + 1)
        }
        Err(e) => panic!("unexpected error: {e}"),
        Ok(_) => panic!("a node with too many external addresses started"),
    }
}

#[test]
//
//     alice -- bob
//
// heartwood#12: a policy read that fails while the node handles a message
// stops it, and its runtime returns that error.
fn test_policy_failure_stops_the_node_with_its_error() {
    let tmp = tempfile::tempdir().unwrap();
    let alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let rid = bob.project("bob", "");
    let mut alice = alice.spawn();
    let bob = bob.spawn();

    // Alice seeds bob's repository, so that his refs announcements reach her.
    alice.handle.seed(rid, Scope::All).unwrap();
    alice.connect(&bob);

    // Her policy tables are dropped behind her back. The first read after it
    // finds no policy; the ones after it fail.
    let mut db = sqlite::open(alice.home.node().join(radicle::node::POLICIES_DB_FILE)).unwrap();
    // Alice's node may hold the database for a moment: wait for it.
    db.set_busy_timeout(10_000).unwrap();
    db.execute(r#"DROP TABLE "seeding"; DROP TABLE "following";"#)
        .unwrap();

    // Bob announces his refs until alice, reading her policy for them, stops.
    let mut bob_handle = bob.handle.clone();
    let deadline = time::Instant::now() + time::Duration::from_secs(30);
    while !alice.thread.is_finished() {
        assert!(time::Instant::now() < deadline, "alice never stopped");
        bob_handle.announce_refs_for(rid, [bob.id]).ok();
        thread::sleep(time::Duration::from_millis(200));
    }
    match alice.stopped(time::Duration::from_secs(1)) {
        Err(crate::runtime::Error::Service(e)) => {
            assert!(matches!(*e, service::Error::Policy(_)), "{e}")
        }
        other => panic!("expected the policy error, got {other:?}"),
    }
}

/// A gate whose name `online.test` resolves at once, to `online`, and whose
/// other names wait on `held`. Its dials give up after `timeout`.
#[derive(Debug)]
struct PenaltyGate {
    held: HeldGate,
    online: std::net::SocketAddr,
    timeout: time::Duration,
}

impl radicle::node::dial::Gate for PenaltyGate {
    fn allows(&self, _: &radicle::node::Address, _: &std::net::SocketAddr) -> bool {
        true
    }

    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
        if host == "online.test" {
            Ok(vec![self.online])
        } else {
            self.held.resolve(host, port)
        }
    }

    fn resolve_timeout(&self) -> time::Duration {
        self.timeout
    }
}

/// Alice, online through dan, with two resolvers (two outbound
/// connections), bob in her address book by name, and a gate that holds
/// every name but dan's. Returns her, bob, the gate, and her address book.
fn penalty_fixture(
    tmp: &std::path::Path,
    timeout: time::Duration,
) -> (
    NodeHandle,
    NodeHandle,
    NodeHandle,
    std::sync::Arc<PenaltyGate>,
    radicle::node::Database,
) {
    use radicle::node::address::{KnownAddress, Source, Store as _};

    let dan = Node::init(tmp, config::relay("dan"), 51).spawn();
    let bob = Node::init(tmp, config::relay("bob"), 37).spawn();
    let mut cfg = config::relay("alice");
    cfg.peers = radicle::node::config::PeerConfig::Static;
    cfg.limits.connection.outbound = 2.into();
    let mut node = Node::init(tmp, cfg, 13);
    node.db
        .addresses_mut()
        .insert(
            &bob.id,
            1,
            radicle::node::Features::SEED,
            &bob.alias,
            0,
            &radicle::node::UserAgent::default(),
            localtime::LocalTime::now().into(),
            [KnownAddress::new(by_name(&bob), Source::Peer)],
        )
        .unwrap();
    let book = node.home.database_mut(node.config.database).unwrap();
    let gate = std::sync::Arc::new(PenaltyGate {
        held: HeldGate::new(vec![bob.addr]),
        online: dan.addr,
        timeout,
    });
    let alice = node.spawn_with_gate(gate.clone());
    // Online: a dial that fails is then held against its peer.
    let online = format!("online.test:{}", dan.addr.port()).parse().unwrap();
    assert!(matches!(
        alice
            .handle
            .clone()
            .connect(dan.id, online, connect_options())
            .unwrap(),
        ConnectResult::Connected
    ));
    (alice, bob, dan, gate, book)
}

fn connect_options() -> ConnectOptions {
    ConnectOptions {
        persistent: false,
        timeout: time::Duration::from_secs(5),
    }
}

/// Bob's penalty in `book`, once alice's reactor has handled what came before.
fn penalty(
    alice: &NodeHandle,
    bob: &NodeHandle,
    book: &radicle::node::Database,
) -> radicle::node::Penalty {
    use radicle::node::address::Store as _;

    alice.handle.sessions().unwrap();
    book.get(&bob.id).unwrap().unwrap().penalty
}

/// Holds both of alice's resolvers with names of their own.
fn hold_resolvers(alice: &NodeHandle, gate: &PenaltyGate) {
    for i in 0..2u8 {
        let key = SigningKey::from_seed(radicle::crypto::Seed::new([90 + i; 32]));
        alice
            .handle
            .command(service::Command::Connect(
                *key.public_key(),
                format!("held-{i}.test:8776").parse().unwrap(),
                connect_options(),
            ))
            .unwrap();
    }
    gate.held.wait_for(2);
}

#[test]
// Review of heartwood #4, round 2: a dial refused because alice's resolver
// queue is full is her own failure, and costs bob nothing: 32 of them would
// have put him past the threshold of automatic connections.
fn test_dial_a_full_resolver_queue_costs_the_peer_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (alice, bob, _dan, gate, book) = penalty_fixture(tmp.path(), time::Duration::from_secs(30));
    let before = penalty(&alice, &bob, &book);
    hold_resolvers(&alice, &gate);
    // And fill the queue.
    for i in 0..2u8 {
        let key = SigningKey::from_seed(radicle::crypto::Seed::new([100 + i; 32]));
        alice
            .handle
            .command(service::Command::Connect(
                *key.public_key(),
                format!("queued-{i}.test:8776").parse().unwrap(),
                connect_options(),
            ))
            .unwrap();
    }
    for _ in 0..32 {
        let result = alice
            .handle
            .clone()
            .connect(bob.id, by_name(&bob), connect_options())
            .unwrap();
        assert!(
            matches!(&result, ConnectResult::Disconnected { reason } if reason.contains("too many names are being resolved")),
            "{result:?}"
        );
    }
    let after = penalty(&alice, &bob, &book);
    gate.held.release();
    assert_eq!(after, before);
    assert!(!after.is_connect_threshold_reached());
}

#[test]
// Review of heartwood #4, round 2: a name whose dial gives up while it waits
// in alice's queue was never tried, and costs bob nothing.
fn test_dial_a_name_left_in_the_queue_costs_the_peer_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (alice, bob, _dan, gate, book) =
        penalty_fixture(tmp.path(), time::Duration::from_millis(300));
    let before = penalty(&alice, &bob, &book);
    hold_resolvers(&alice, &gate);
    let result = alice
        .handle
        .clone()
        .connect(bob.id, by_name(&bob), connect_options())
        .unwrap();
    assert!(
        matches!(&result, ConnectResult::Disconnected { reason } if reason.contains("no resolver was free")),
        "{result:?}"
    );
    let after = penalty(&alice, &bob, &book);
    gate.held.release();
    assert_eq!(after, before);
}

#[test]
// Review of heartwood #4, round 2: a name a resolver tried, and that didn't
// resolve in time, is bob's, and costs him as a failed dial always has.
fn test_dial_a_name_too_slow_to_resolve_costs_the_peer() {
    let tmp = tempfile::tempdir().unwrap();
    let (alice, bob, _dan, gate, book) =
        penalty_fixture(tmp.path(), time::Duration::from_millis(300));
    let before = penalty(&alice, &bob, &book);
    let result = alice
        .handle
        .clone()
        .connect(bob.id, by_name(&bob), connect_options())
        .unwrap();
    assert!(
        matches!(&result, ConnectResult::Disconnected { reason } if reason.contains("name resolution timed out")),
        "{result:?}"
    );
    let after = penalty(&alice, &bob, &book);
    gate.held.release();
    assert!(after > before, "{after:?} after {before:?}");
}

/// A gate whose name `online.test` resolves to `online`, and every other
/// name to `target`, whose port it refuses.
#[derive(Debug)]
struct PolicyGate {
    online: std::net::SocketAddr,
    target: std::net::SocketAddr,
}

impl radicle::node::dial::Gate for PolicyGate {
    fn allows(&self, _: &radicle::node::Address, addr: &std::net::SocketAddr) -> bool {
        addr.port() != self.target.port()
    }

    fn resolve(&self, host: &str, _: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
        Ok(vec![if host == "online.test" {
            self.online
        } else {
            self.target
        }])
    }
}

#[test]
// Review of heartwood #4, round 3: an address alice's own policy refuses,
// given as an IP address or resolved from a name, costs bob nothing: 32
// refusals would have put him past the threshold of automatic connections.
fn test_dial_policy_refusals_cost_the_peer_nothing() {
    use radicle::node::address::{KnownAddress, Source, Store as _};

    let tmp = tempfile::tempdir().unwrap();
    let dan = Node::init(tmp.path(), config::relay("dan"), 51).spawn();
    let bob = Node::init(tmp.path(), config::relay("bob"), 37).spawn();
    let mut cfg = config::relay("alice");
    cfg.peers = radicle::node::config::PeerConfig::Static;
    cfg.limits.connection.outbound = 2.into();
    let mut node = Node::init(tmp.path(), cfg, 13);
    node.db
        .addresses_mut()
        .insert(
            &bob.id,
            1,
            radicle::node::Features::SEED,
            &bob.alias,
            0,
            &radicle::node::UserAgent::default(),
            localtime::LocalTime::now().into(),
            [KnownAddress::new(by_name(&bob), Source::Peer)],
        )
        .unwrap();
    let book = node.home.database_mut(node.config.database).unwrap();
    let alice = node.spawn_with_gate(std::sync::Arc::new(PolicyGate {
        online: dan.addr,
        target: bob.addr,
    }));
    let mut handle = alice.handle.clone();
    let online = format!("online.test:{}", dan.addr.port()).parse().unwrap();
    assert!(matches!(
        handle.connect(dan.id, online, connect_options()).unwrap(),
        ConnectResult::Connected
    ));
    let before = penalty(&alice, &bob, &book);

    let literal = handle
        .connect(bob.id, bob.addr.into(), connect_options())
        .unwrap();
    assert!(
        matches!(&literal, ConnectResult::Disconnected { reason } if reason.contains("refused")),
        "{literal:?}"
    );
    assert_eq!(penalty(&alice, &bob, &book), before);
    for _ in 0..31 {
        let resolved = handle
            .connect(bob.id, by_name(&bob), connect_options())
            .unwrap();
        assert!(
            matches!(&resolved, ConnectResult::Disconnected { reason } if reason.contains("refused")),
            "{resolved:?}"
        );
    }
    let after = penalty(&alice, &bob, &book);
    assert_eq!(after, before);
    assert!(!after.is_connect_threshold_reached());
}

/// Bob's dial, by name, whose lookup finishes `release_after` into a 700 ms
/// query that keeps alice's reactor busy, past its 300 ms deadline: the
/// dial's outcome, and bob's penalty before and after.
fn dial_answered_during_a_busy_reactor(
    release_after: time::Duration,
) -> (
    ConnectResult,
    radicle::node::Penalty,
    radicle::node::Penalty,
) {
    let tmp = tempfile::tempdir().unwrap();
    let (alice, bob, _dan, gate, book) =
        penalty_fixture(tmp.path(), time::Duration::from_millis(300));
    let before = penalty(&alice, &bob, &book);
    let (mut handle, nid, addr) = (alice.handle.clone(), bob.id, by_name(&bob));
    let call = thread::spawn(move || handle.connect(nid, addr, connect_options()).unwrap());
    gate.held.wait_for(1);
    let (entered, entering) = std::sync::mpsc::sync_channel(1);
    let busy: std::sync::Arc<service::QueryState> = std::sync::Arc::new(move |_| {
        entered.send(()).unwrap();
        thread::sleep(time::Duration::from_millis(700));
        Ok(())
    });
    let (answered, _) = std::sync::mpsc::sync_channel(1);
    alice
        .handle
        .command(service::Command::QueryState(busy, answered))
        .unwrap();
    entering.recv_timeout(time::Duration::from_secs(2)).unwrap();
    thread::sleep(release_after);
    gate.held.release();
    gate.held.wait_for(0);
    let result = call.join().unwrap();
    let after = penalty(&alice, &bob, &book);
    (result, before, after)
}

#[test]
// Review of heartwood #4, round 3: a lookup is judged by when it finished,
// not by when the reactor got to its answer. Both dials fail at their
// deadline; only the lookup that finished past it costs bob.
fn test_dial_a_lookup_is_judged_by_when_it_finished() {
    let timed_out = |result: &ConnectResult| matches!(result, ConnectResult::Disconnected { reason } if reason.contains("name resolution timed out"));
    // Done in 50 ms, consumed after 700: this node was too busy.
    let (result, before, after) =
        dial_answered_during_a_busy_reactor(time::Duration::from_millis(50));
    assert!(timed_out(&result), "{result:?}");
    assert_eq!(after, before, "a timely lookup cost the peer");
    // Done in 400 ms, past the 300 ms deadline: the peer's name was slow.
    let (result, before, after) =
        dial_answered_during_a_busy_reactor(time::Duration::from_millis(400));
    assert!(timed_out(&result), "{result:?}");
    assert!(after > before, "a late lookup cost the peer nothing");
}

#[test]
// Review of heartwood #4, round 3: a worker that checked a job's deadline,
// and is preempted before it claims it, finds the reactor has expired it, and
// never resolves it.
fn test_dial_an_expired_name_is_never_resolved_after() {
    use crate::resolver::seams::{self, Point};

    let tmp = tempfile::tempdir().unwrap();
    let (alice, bob, _dan, gate, book) =
        penalty_fixture(tmp.path(), time::Duration::from_millis(300));
    let before = penalty(&alice, &bob, &book);
    let host = "preempted.test";
    seams::pause(Point::Claim, host);
    let addr: radicle::node::Address = format!("{host}:{}", bob.addr.port()).parse().unwrap();
    let (mut handle, nid) = (alice.handle.clone(), bob.id);
    let call = thread::spawn(move || handle.connect(nid, addr, connect_options()).unwrap());
    let until = time::Instant::now() + time::Duration::from_secs(5);
    while !seams::waiting(Point::Claim, host) {
        assert!(time::Instant::now() < until, "no worker reached its claim");
        thread::sleep(time::Duration::from_millis(5));
    }
    // Past the deadline, with the worker held before its claim.
    let result = call.join().unwrap();
    assert!(
        matches!(&result, ConnectResult::Disconnected { reason } if reason.contains("no resolver was free")),
        "{result:?}"
    );
    seams::release(Point::Claim, host);
    let until = time::Instant::now() + time::Duration::from_secs(5);
    let claimed = loop {
        if let Some(claimed) = seams::claim(host) {
            break claimed;
        }
        assert!(time::Instant::now() < until, "the worker never claimed");
        thread::sleep(time::Duration::from_millis(5));
    };
    assert!(!claimed, "the worker took a job the reactor had expired");
    assert_eq!(
        gate.held.active.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the expired name was resolved"
    );
    assert_eq!(penalty(&alice, &bob, &book), before);
    gate.held.release();
}

#[test]
// Review of heartwood #4, round 3: a lookup that finished in time, whose
// answer reaches the reactor only after the deadline has expired the dial's
// timer, is still judged by when it finished: it costs bob nothing.
fn test_dial_a_timely_answer_the_deadline_overtook_costs_nothing() {
    use crate::resolver::seams::{self, Point};

    let tmp = tempfile::tempdir().unwrap();
    let (alice, bob, _dan, gate, book) =
        penalty_fixture(tmp.path(), time::Duration::from_millis(300));
    let before = penalty(&alice, &bob, &book);
    let host = "overtaken.test";
    seams::pause(Point::Answer, host);
    // The lookup finishes at once; its answer is held back.
    gate.held.release();
    let addr: radicle::node::Address = format!("{host}:{}", bob.addr.port()).parse().unwrap();
    let (mut handle, nid) = (alice.handle.clone(), bob.id);
    let call = thread::spawn(move || handle.connect(nid, addr, connect_options()).unwrap());
    let until = time::Instant::now() + time::Duration::from_secs(5);
    while !seams::waiting(Point::Answer, host) {
        assert!(time::Instant::now() < until, "no lookup finished");
        thread::sleep(time::Duration::from_millis(5));
    }
    // Past the deadline, the reactor's timer has fired, with the answer
    // still held back. The dial waits for it.
    thread::sleep(time::Duration::from_millis(500));
    alice.handle.sessions().unwrap();
    assert!(
        !call.is_finished(),
        "the dial failed before its answer came"
    );
    seams::release(Point::Answer, host);
    let result = call.join().unwrap();
    assert!(
        matches!(&result, ConnectResult::Disconnected { reason } if reason.contains("name resolution timed out")),
        "{result:?}"
    );
    assert_eq!(penalty(&alice, &bob, &book), before);
}

#[test]
// heartwood#14 (freedom-core design 0008): a fetch of a repository being
// repaired waits, through the runtime, until the host opens it again.
fn test_gate_a_fetch_waits_for_the_repair() {
    use radicle::node::gate::{RepoGate, RepoState};

    let tmp = tempfile::tempdir().unwrap();
    let alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let acme = bob.project("acme", "");
    let gate = RepoGate::new();
    let mut alice = alice.spawn_with_repositories(gate.clone());
    let bob = bob.spawn();
    alice.connect(&bob);
    converge([&alice, &bob]);
    alice.handle.seed(acme, Scope::All).unwrap();

    gate.close(acme, RepoState::Repairing, time::Duration::from_secs(5))
        .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let mut handle = alice.handle.clone();
    let fetching = thread::spawn(move || {
        tx.send(handle.fetch(acme, bob.id, DEFAULT_TIMEOUT, None))
            .unwrap();
    });
    // While it is being repaired, nothing of it is fetched.
    assert!(rx.recv_timeout(time::Duration::from_millis(500)).is_err());
    assert!(alice.storage.repository(acme).is_err());

    gate.open(acme);
    let result = rx
        .recv_timeout(time::Duration::from_secs(20))
        .unwrap()
        .unwrap();
    assert!(result.is_success(), "{result:?}");
    assert!(alice.storage.repository(acme).is_ok());
    fetching.join().unwrap();
}

#[test]
// heartwood#14: a repository quarantined for a namespace isn't served; one
// quarantined for its cache is.
fn test_gate_a_namespace_quarantine_isnt_served() {
    use radicle::node::gate::{Quarantine, RepoGate, RepoState};

    let tmp = tempfile::tempdir().unwrap();
    let alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let acme = bob.project("acme", "");
    let gate = RepoGate::new();
    let mut alice = alice.spawn();
    let bob = bob.spawn_with_repositories(gate.clone());
    alice.connect(&bob);
    converge([&alice, &bob]);
    alice.handle.seed(acme, Scope::All).unwrap();

    gate.close(
        acme,
        RepoState::Quarantined(Quarantine::Namespace),
        time::Duration::from_secs(5),
    )
    .unwrap();
    let result = alice
        .handle
        .fetch(acme, bob.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(!result.is_success(), "{result:?}");
    assert!(alice.storage.repository(acme).is_err());

    gate.close(
        acme,
        RepoState::Quarantined(Quarantine::Cache),
        time::Duration::from_secs(5),
    )
    .unwrap();
    let result = alice
        .handle
        .fetch(acme, bob.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(result.is_success(), "{result:?}");
}

#[test]
// Review of heartwood #26, round 3: under a permissive default, a removal
// blocks the repository (`Config::stop_seeding`), and the clone path, a seed
// and then a fetch, can't take it again while the block stands: a seed
// doesn't lift a block. An unblock through the control socket, as `rad
// unblock` sends it, is refused while the repository is quarantined, and taken
// once it opens; then the clone path takes the repository again.
fn test_gate_a_live_unblock_lets_a_removed_repository_be_cloned_again() {
    use radicle::node::config::DefaultSeedingPolicy;
    use radicle::node::gate::{Quarantine, RepoGate, RepoState};
    use radicle::node::policy;

    let tmp = tempfile::tempdir().unwrap();
    let alice = Node::init(
        tmp.path(),
        Config {
            seeding_policy: DefaultSeedingPolicy::permissive(),
            ..config::relay("alice")
        },
        13,
    );
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let acme = bob.project("acme-unblock", "");
    let gate = RepoGate::new();
    let mut alice = alice.spawn_with_repositories(gate.clone());
    let bob = bob.spawn();
    alice.connect(&bob);
    converge([&alice, &bob]);
    // What `rad` talks to: the node's control socket.
    let mut control = radicle::node::Node::new(alice.home.socket_default());
    let until = time::Instant::now() + time::Duration::from_secs(10);
    while control.clone().config().is_err() {
        assert!(time::Instant::now() < until, "the node never listened");
        thread::sleep(time::Duration::from_millis(10));
    }
    let clone = |control: &mut radicle::node::Node| {
        control.seed(acme, Scope::All).unwrap();
        control.fetch(acme, bob.id, DEFAULT_TIMEOUT, None)
    };
    let blocked = |alice: &NodeHandle| {
        alice
            .home
            .policies_mut()
            .unwrap()
            .seed_policy(&acme)
            .unwrap()
            .map(|p| p.policy)
            == Some(policy::SeedingPolicy::Block)
    };
    let result = clone(&mut control).unwrap();
    assert!(result.is_success(), "{result:?}");
    assert!(alice.storage.repository(acme).is_ok());

    // Quarantined, and removed: the removal's first two steps, its policy and
    // then its tree.
    let quarantined = RepoState::Quarantined(Quarantine::Namespace);
    gate.close(acme, quarantined, time::Duration::from_secs(5))
        .unwrap();
    policy::config::Config::new(
        policy::SeedingPolicy::Allow { scope: Scope::All },
        alice.home.policies_mut().unwrap(),
    )
    .stop_seeding(&acme)
    .unwrap();
    std::fs::remove_dir_all(alice.home.storage().join(acme.canonical())).unwrap();
    assert!(blocked(&alice));

    // While it is quarantined, the block stays.
    let refused = control.unblock_repo(acme);
    assert!(
        refused
            .as_ref()
            .is_err_and(|e| e.to_string().contains(&quarantined.to_string())),
        "{refused:?}"
    );
    assert!(blocked(&alice));

    // Open, the block stands, and the clone path doesn't take it.
    gate.open(acme);
    let result = clone(&mut control);
    assert!(!result.as_ref().is_ok_and(|r| r.is_success()), "{result:?}");
    assert!(blocked(&alice));
    assert!(alice.storage.repository(acme).is_err());

    // Unblocked through the node, it is seeded again, and cloned again.
    assert!(control.unblock_repo(acme).unwrap());
    assert!(!blocked(&alice));
    let result = clone(&mut control).unwrap();
    assert!(result.is_success(), "{result:?}");
    assert!(alice.storage.repository(acme).is_ok());
    assert!(
        alice
            .home
            .policies_mut()
            .unwrap()
            .is_seeding(&acme)
            .unwrap()
    );
}

#[test]
// heartwood#14: closing a repository waits for a fetch of it already under
// way, which holds its gate pass until it is done.
fn test_gate_closing_waits_for_a_fetch_under_way() {
    use crate::worker::seams::{self, Point};
    use radicle::node::gate::{Busy, RepoGate, RepoState};

    let tmp = tempfile::tempdir().unwrap();
    let alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);
    // A repository of its own: the seam is keyed by repository, across the
    // tests running at once, and other tests' `acme` has the same ID.
    let acme = bob.project("acme-fetch-seam", "");
    let gate = RepoGate::new();
    let mut alice = alice.spawn_with_repositories(gate.clone());
    let bob = bob.spawn();
    alice.connect(&bob);
    converge([&alice, &bob]);
    alice.handle.seed(acme, Scope::All).unwrap();

    seams::hold(Point::Fetch, acme);
    // Let go however the test ends, so that alice can stop.
    struct Release(radicle::identity::RepoId);
    impl Drop for Release {
        fn drop(&mut self) {
            seams::release(Point::Fetch, self.0);
        }
    }
    let _release = Release(acme);
    let mut handle = alice.handle.clone();
    let fetching =
        thread::spawn(move || handle.fetch(acme, bob.id, DEFAULT_TIMEOUT, None).unwrap());
    let until = time::Instant::now() + time::Duration::from_secs(10);
    while !seams::waiting(Point::Fetch, acme) {
        assert!(time::Instant::now() < until, "the fetch never began");
        thread::sleep(time::Duration::from_millis(5));
    }
    // The fetch holds its pass: closing can't finish, but closes all the same.
    assert_eq!(
        gate.close(acme, RepoState::Repairing, time::Duration::from_millis(200)),
        Err(Busy {
            rid: acme,
            passes: 1
        })
    );
    assert!(gate.enter(acme).is_none());
    // Let go, the fetch it already began completes, and the close with it.
    seams::release(Point::Fetch, acme);
    gate.close(acme, RepoState::Repairing, time::Duration::from_secs(20))
        .unwrap();
    assert!(fetching.join().unwrap().is_success());
}

#[test]
// Review of heartwood #7, round 1: a repository the gate quarantines before
// the node starts is neither migrated nor advertised as it starts, and comes
// back in its inventory once the host opens it.
fn test_gate_a_repository_closed_at_start_isnt_migrated_or_announced() {
    use radicle::node::gate::{Quarantine, RepoGate, RepoState};

    let tmp = tempfile::tempdir().unwrap();
    let alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let acme = bob.project("acme", "");
    let name = format!("refs/namespaces/{}/refs/rad/sigrefs", bob.id);
    let sigrefs = |storage: &radicle::storage::git::Storage| {
        storage
            .repository(acme)
            .unwrap()
            .backend
            .refname_to_id(&name)
            .unwrap()
    };
    // Its signed refs at the root of their history: they need migrating, as
    // a start would, were it open.
    let repo = bob.storage.repository(acme).unwrap();
    let mut root = repo.backend.find_commit(sigrefs(&bob.storage)).unwrap();
    while let Ok(parent) = root.parent(0) {
        root = parent;
    }
    repo.backend
        .reference(&name, root.id(), true, "test")
        .unwrap();
    let before = sigrefs(&bob.storage);
    let gate = RepoGate::new();
    gate.close(
        acme,
        RepoState::Quarantined(Quarantine::Namespace),
        time::Duration::ZERO,
    )
    .unwrap();
    let bob = bob.spawn_with_repositories(gate.clone());
    let alice = alice.spawn();
    let events = alice.handle.events();
    let mut handle = alice.handle.clone();
    handle
        .connect(bob.id, bob.addr.into(), ConnectOptions::default())
        .unwrap();

    // Bob's inventory, as he connects, leaves acme out.
    let inventory = |events: &radicle::node::events::Events| {
        events
            .wait(
                |e| match e {
                    Event::InventoryAnnounced { nid, inventory, .. } if *nid == bob.id => {
                        Some(inventory.clone())
                    }
                    _ => None,
                },
                time::Duration::from_secs(10),
            )
            .unwrap()
    };
    assert!(!inventory(&events).contains(&acme));
    // Nor was it migrated as he started.
    assert_eq!(
        sigrefs(&bob.storage),
        before,
        "a quarantined repository was migrated"
    );

    // Opened, it is in his inventory again.
    gate.open(acme);
    let until = time::Instant::now() + time::Duration::from_secs(10);
    while !inventory(&events).contains(&acme) {
        assert!(time::Instant::now() < until, "acme never came back");
    }
}

#[test]
// Review of heartwood #7, round 1: serving is fenced like a mutation. An
// upload admitted before a namespace quarantine holds its pass: the close is
// busy until the upload is done, and nothing is served after it.
fn test_gate_closing_waits_for_an_upload_under_way() {
    use crate::worker::seams::{self, Point};
    use radicle::node::gate::{Busy, Purpose, Quarantine, RepoGate, RepoState};

    let tmp = tempfile::tempdir().unwrap();
    let alice = Node::init(tmp.path(), config::relay("alice"), 13);
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);
    // A repository of its own: the seam is keyed by repository, across the
    // tests running at once, and other tests' `acme` has the same ID.
    let acme = bob.project("acme-serve-seam", "");
    let gate = RepoGate::new();
    let mut alice = alice.spawn();
    let bob = bob.spawn_with_repositories(gate.clone());
    alice.connect(&bob);
    converge([&alice, &bob]);
    alice.handle.seed(acme, Scope::All).unwrap();

    seams::hold(Point::Serve, acme);
    // Let go however the test ends, so that bob can stop.
    struct Release(radicle::identity::RepoId);
    impl Drop for Release {
        fn drop(&mut self) {
            seams::release(Point::Serve, self.0);
        }
    }
    let _release = Release(acme);
    let mut handle = alice.handle.clone();
    let fetching =
        thread::spawn(move || handle.fetch(acme, bob.id, DEFAULT_TIMEOUT, None).unwrap());
    let until = time::Instant::now() + time::Duration::from_secs(10);
    while !seams::waiting(Point::Serve, acme) {
        assert!(time::Instant::now() < until, "bob never began to serve");
        thread::sleep(time::Duration::from_millis(5));
    }
    // Admitted and authorized, the upload holds its pass: the quarantine
    // can't finish, but closes all the same.
    let namespace = RepoState::Quarantined(Quarantine::Namespace);
    assert_eq!(
        gate.close(acme, namespace, time::Duration::from_millis(200)),
        Err(Busy {
            rid: acme,
            passes: 1
        })
    );
    assert!(gate.admit(acme, Purpose::Serve).is_none());
    seams::release(Point::Serve, acme);
    gate.close(acme, namespace, time::Duration::from_secs(20))
        .unwrap();
    assert!(fetching.join().unwrap().is_success());
    // Quarantined, it isn't served.
    let result = alice
        .handle
        .fetch(acme, bob.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(!result.is_success(), "{result:?}");
}

/// Bob's refs announcements of acme kept, as he starts, to replay to peers
/// that subscribe: with acme migrated before he starts, so that it has refs
/// to announce, and quarantined for a namespace if `quarantined`.
fn kept_announcements(quarantined: bool) -> i64 {
    use radicle::node::gate::{Quarantine, RepoGate, RepoState};
    use radicle::storage::{SignRepository as _, WriteStorage as _};

    let tmp = tempfile::tempdir().unwrap();
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let acme = bob.project("acme", "");
    bob.storage
        .repository_mut(acme)
        .unwrap()
        .force_sign_refs(&bob.secret_key)
        .unwrap();
    let gate = RepoGate::new();
    if quarantined {
        gate.close(
            acme,
            RepoState::Quarantined(Quarantine::Namespace),
            time::Duration::ZERO,
        )
        .unwrap();
    }
    let bob = bob.spawn_with_repositories(gate);
    let db = sqlite::open(bob.home.node().join(radicle::node::NODE_DB_FILE)).unwrap();
    let mut stmt = db
        .prepare("SELECT COUNT(*) FROM announcements WHERE repo = ?1")
        .unwrap();
    stmt.bind((1, acme.to_string().as_str())).unwrap();
    stmt.next().unwrap();
    stmt.read::<i64, _>(0).unwrap()
}

#[test]
// Review of heartwood #7, round 1: as he starts, Bob keeps a refs
// announcement of a repository updated while he was stopped, to replay to
// peers; not of one the gate quarantines for a namespace.
fn test_gate_a_quarantined_repository_s_refs_arent_kept_to_announce() {
    assert!(kept_announcements(false) > 0, "nothing to tell apart");
    assert_eq!(kept_announcements(true), 0);
}

/// How many threads of the node `nid` run in this process, by their names,
/// which begin with its ID (Linux keeps a thread name's first 15 bytes).
///
/// A thread already exiting isn't counted: the kernel wakes a thread's joiner
/// as it exits, before its task leaves `/proc`.
#[cfg(target_os = "linux")]
fn threads_of(nid: &radicle::node::NodeId) -> usize {
    /// The kernel's flag of a task that is exiting.
    const PF_EXITING: u64 = 0x4;

    let prefix = nid.to_string();
    let prefix = &prefix[..15];
    std::fs::read_dir("/proc/self/task")
        .unwrap()
        .filter_map(|task| {
            let task = task.ok()?.path();
            let name = std::fs::read_to_string(task.join("comm")).ok()?;
            let stat = std::fs::read_to_string(task.join("stat")).ok()?;
            // After the name: the state, five fields more, then the flags.
            let flags: u64 = stat
                .rsplit_once(')')?
                .1
                .split_whitespace()
                .nth(6)?
                .parse()
                .ok()?;
            (name.starts_with(prefix) && flags & PF_EXITING == 0).then_some(())
        })
        .count()
}

#[test]
// Security R-16: no two nodes run on one home. A second start is refused, and
// the running node's control socket is left to it; once it has stopped, a
// node starts there again.
fn test_a_second_node_on_a_home_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let alice = Node::init(tmp.path(), config::relay("alice"), 13).spawn();
    let socket = alice.home.socket_default();
    // Once its run is under way, as well as before: the lock is held for the
    // node's whole life.
    thread::sleep(time::Duration::from_millis(300));
    assert!(matches!(
        init(Node::init(tmp.path(), config::relay("alice"), 13)),
        Err(crate::runtime::Error::HomeLocked(_))
    ));
    #[cfg(unix)]
    assert!(
        std::os::unix::net::UnixStream::connect(&socket).is_ok(),
        "the running node's socket was taken from it"
    );
    alice.shutdown();

    let runtime = init(Node::init(tmp.path(), config::relay("alice"), 13)).unwrap();
    let handle = runtime.handle.clone();
    let running = thread::spawn(move || runtime.run());
    handle.shutdown().unwrap();
    running.join().unwrap().unwrap();
}

#[cfg(unix)]
#[test]
// Security R-16: with the home's lock held, a control socket nothing listens
// on, left by a node that ended uncleanly, is removed and bound again; one
// something listens on is left to it.
fn test_a_stale_control_socket_is_replaced_and_a_live_one_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let node = Node::init(tmp.path(), config::relay("alice"), 13);
    let socket = node.home.socket_default();
    // A live one.
    let live = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    assert!(matches!(
        init(node),
        Err(crate::runtime::Error::AlreadyRunning(_))
    ));
    assert!(socket.exists());
    drop(live);
    // Now stale: its file is still there.
    assert!(socket.exists());
    let runtime = init(Node::init(tmp.path(), config::relay("alice"), 13)).unwrap();
    let handle = runtime.handle.clone();
    let running = thread::spawn(move || runtime.run());
    assert!(std::os::unix::net::UnixStream::connect(&socket).is_ok());
    handle.shutdown().unwrap();
    running.join().unwrap().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
// Security R-16: a start that fails leaves no thread of the node running, and
// lets go of the home's lock. The control socket is bound before any thread
// starts, so a socket that can't be bound stops the start there.
fn test_a_failed_start_leaves_nothing_running() {
    let tmp = tempfile::tempdir().unwrap();
    // A key of this test's own, so that its threads' names are its own.
    let node = Node::init(tmp.path(), config::relay("alice"), 4_242);
    let nid = node.id;
    let (_, signals) = std::sync::mpsc::sync_channel(1);
    let result = crate::runtime::Runtime::init(
        node.home.clone(),
        node.config,
        Some(tmp.path().join("missing").join("control.sock")),
        vec![([127, 0, 0, 1], 0).into()],
        signals,
        node.secret_key,
        std::sync::Arc::new(radicle::node::dial::Open),
        radicle::node::gate::RepoGate::new(),
    );
    assert!(result.is_err());
    assert_eq!(
        threads_of(&nid),
        0,
        "threads of a node that didn't start run on"
    );

    let runtime = init(Node::init(tmp.path(), config::relay("alice"), 4_242)).unwrap();
    assert!(threads_of(&nid) > 0);
    let handle = runtime.handle.clone();
    let running = thread::spawn(move || runtime.run());
    handle.shutdown().unwrap();
    running.join().unwrap().unwrap();
}

/// The environment variable that names the test a child process runs.
#[cfg(unix)]
const CHILD_TEST: &str = "RAD_E2E_CHILD_TEST";

/// Whether this process is the child that runs the test `name`. If it isn't,
/// the test runs again in a child process of its own, and fails unless it
/// passes there: a test that changes what a whole process shares, a hook or
/// the umask, runs its body there.
#[cfg(unix)]
fn in_child(name: &str) -> bool {
    if std::env::var(CHILD_TEST).as_deref() == Ok(name) {
        return true;
    }
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--test-threads=1", "--nocapture"])
        .env(CHILD_TEST, name)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "{name} failed in its child process: {status}"
    );
    false
}

/// `node`'s runtime, with no control socket: every thread its run starts is
/// joined by its end.
#[cfg(target_os = "linux")]
fn init_without_socket(
    node: crate::test::node::Node,
) -> Result<crate::runtime::Runtime, crate::runtime::Error> {
    let (_, signals) = std::sync::mpsc::sync_channel(1);
    crate::runtime::Runtime::init(
        node.home.clone(),
        node.config,
        None,
        vec![([127, 0, 0, 1], 0).into()],
        signals,
        node.secret_key,
        std::sync::Arc::new(radicle::node::dial::Open),
        radicle::node::gate::RepoGate::new(),
    )
}

/// Takes `home`'s node lock, on a thread of its own, as soon as it is let go
/// of, and counts the threads of the node `nid` still running at that moment.
#[cfg(target_os = "linux")]
fn on_release(
    home: &radicle::profile::Home,
    nid: &radicle::node::NodeId,
) -> thread::JoinHandle<usize> {
    let (home, nid) = (home.clone(), *nid);
    thread::spawn(move || {
        loop {
            match home.lock_node() {
                Ok(_lock) => return threads_of(&nid),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::yield_now(),
                Err(e) => panic!("{e}"),
            }
        }
    })
}

#[cfg(target_os = "linux")]
#[test]
// Review of heartwood #16, round 1: a worker's panic doesn't unwind the
// node's run. The run stops the reactor and joins every thread of the node
// before it lets go of the home, and returns the panic as an error.
fn test_a_worker_panic_stops_the_node_before_it_lets_go_of_its_home() {
    if !in_child("tests::e2e::test_a_worker_panic_stops_the_node_before_it_lets_go_of_its_home") {
        return;
    }
    crate::worker::PANIC_ON_START.store(true, std::sync::atomic::Ordering::SeqCst);
    let tmp = tempfile::tempdir().unwrap();
    let node = Node::init(tmp.path(), config::relay("alice"), 4_343);
    let (nid, home) = (node.id, node.home.clone());
    let runtime = init_without_socket(node).unwrap();
    let released = on_release(&home, &nid);

    let result = runtime.run();
    assert!(
        matches!(result, Err(crate::runtime::Error::Panicked("worker"))),
        "{result:?}"
    );
    assert_eq!(
        released.join().unwrap(),
        0,
        "the home was let go of while threads of its node ran"
    );
}

#[cfg(target_os = "linux")]
#[test]
// Review of heartwood #16, round 1: a runtime dropped without a run, as an
// unwind drops it, stops and joins its threads before it lets go of the home.
fn test_a_runtime_dropped_unrun_stops_before_it_lets_go_of_its_home() {
    let tmp = tempfile::tempdir().unwrap();
    let node = Node::init(tmp.path(), config::relay("alice"), 4_344);
    let (nid, home) = (node.id, node.home.clone());
    let runtime = init_without_socket(node).unwrap();
    assert!(threads_of(&nid) > 0);
    let released = on_release(&home, &nid);

    drop(runtime);
    assert_eq!(
        released.join().unwrap(),
        0,
        "the home was let go of while threads of its node ran"
    );
}

#[cfg(target_os = "linux")]
#[test]
// Review of heartwood #16, round 1: a resolver still in a lookup as the node
// stops is joined once the lookup returns, within the time a stop waits for
// one, before the home is let go of.
fn test_a_resolver_in_a_lookup_is_joined_before_the_home_is_let_go_of() {
    let tmp = tempfile::tempdir().unwrap();
    let node = Node::init(tmp.path(), config::relay("alice"), 4_345);
    let (nid, home) = (node.id, node.home.clone());
    let gate = std::sync::Arc::new(HeldGate::new(vec![]));
    let (_, signals) = std::sync::mpsc::sync_channel(1);
    let runtime = crate::runtime::Runtime::init(
        home.clone(),
        node.config,
        None,
        vec![],
        signals,
        node.secret_key,
        gate.clone(),
        radicle::node::gate::RepoGate::new(),
    )
    .unwrap();
    let handle = runtime.handle.clone();
    let running = thread::spawn(move || runtime.run());
    let peer = SigningKey::from_seed(radicle::crypto::Seed::new([77; 32]));
    handle
        .command(service::Command::Connect(
            *peer.public_key(),
            "held.test:8776".parse().unwrap(),
            ConnectOptions {
                persistent: false,
                timeout: time::Duration::from_secs(2),
            },
        ))
        .unwrap();
    gate.wait_for(1);
    let released = on_release(&home, &nid);

    let lookup = {
        let gate = gate.clone();
        thread::spawn(move || {
            thread::sleep(time::Duration::from_millis(300));
            gate.release();
        })
    };
    handle.shutdown().unwrap();
    running.join().unwrap().unwrap();
    lookup.join().unwrap();
    assert_eq!(
        released.join().unwrap(),
        0,
        "the home was let go of while threads of its node ran"
    );
}

/// A runtime for a node of `seed` on `tmp`, with its default control socket,
/// dialling through `gate`.
fn init_gated(
    tmp: &std::path::Path,
    seed: usize,
    gate: std::sync::Arc<dyn radicle::node::dial::Gate>,
) -> (
    radicle::node::NodeId,
    radicle::profile::Home,
    crate::runtime::Runtime,
) {
    let node = Node::init(tmp, config::relay("alice"), seed);
    let (nid, home) = (node.id, node.home.clone());
    let (_, signals) = std::sync::mpsc::sync_channel(1);
    let runtime = crate::runtime::Runtime::init(
        home.clone(),
        node.config,
        Some(home.socket_default()),
        vec![],
        signals,
        node.secret_key,
        gate,
        radicle::node::gate::RepoGate::new(),
    )
    .unwrap();
    (nid, home, runtime)
}

#[test]
// The control socket takes a connection as soon as it arrives. Twenty
// commands in a row, each on a connection of its own, as the CLI sends them,
// take well under the 50 ms each could otherwise wait to be taken, the
// listener's interval for checking whether it is to stop. `rad init` races
// a seed's fetch, subscribing to events only after its `seed` and
// `addInventory` have started it, and that wait made it lose.
fn test_control_connections_are_taken_at_once() {
    use radicle::node::Handle as _;

    let tmp = tempfile::tempdir().unwrap();
    let (_, home, runtime) = init_gated(
        tmp.path(),
        4_352,
        std::sync::Arc::new(radicle::node::dial::Open),
    );
    let handle = runtime.handle.clone();
    let running = thread::spawn(move || runtime.run());
    let control = radicle::node::Node::new(home.socket_default());
    // The first command waits for the node to listen.
    let until = time::Instant::now() + time::Duration::from_secs(10);
    while control.clone().config().is_err() {
        assert!(time::Instant::now() < until, "the node never listened");
        thread::sleep(time::Duration::from_millis(10));
    }

    let started = time::Instant::now();
    for _ in 0..20 {
        control.clone().config().unwrap();
    }
    let took = started.elapsed();
    assert!(
        took < time::Duration::from_millis(300),
        "twenty commands took {took:?}"
    );

    handle.shutdown().unwrap();
    running.join().unwrap().unwrap();
}

/// Two connections to the control socket at `path`, each keeping a command
/// thread of it busy: one that sends nothing, and one that streams the
/// node's events.
#[cfg(target_os = "linux")]
fn busy_control(path: &std::path::Path) -> [std::os::unix::net::UnixStream; 2] {
    use std::io::Write as _;

    let idle = std::os::unix::net::UnixStream::connect(path).unwrap();
    let mut events = std::os::unix::net::UnixStream::connect(path).unwrap();
    writeln!(
        events,
        "{}",
        serde_json::to_string(&radicle::node::Command::Subscribe).unwrap()
    )
    .unwrap();
    [idle, events]
}

/// Has `gate` hold a lookup of the node `handle` controls.
#[cfg(target_os = "linux")]
fn hold_a_lookup(handle: &crate::runtime::handle::Handle, gate: &HeldGate) {
    let peer = SigningKey::from_seed(radicle::crypto::Seed::new([77; 32]));
    handle
        .command(service::Command::Connect(
            *peer.public_key(),
            "held.test:8776".parse().unwrap(),
            ConnectOptions {
                persistent: false,
                timeout: time::Duration::from_secs(2),
            },
        ))
        .unwrap();
    gate.wait_for(1);
}

#[cfg(target_os = "linux")]
#[test]
// Review of heartwood #16, round 2: a node's control socket listener, and
// the commands it serves, an idle one and one streaming events among them,
// are stopped and joined before the node lets go of its home. It runs in a
// process of its own, where each command's thread stays a while once its
// command has returned, so that one ended but not joined would be seen.
fn test_a_node_s_control_threads_end_before_it_lets_go_of_its_home() {
    use std::io::Read as _;

    if !in_child("tests::e2e::test_a_node_s_control_threads_end_before_it_lets_go_of_its_home") {
        return;
    }
    crate::control::COMMAND_LINGER.store(300, std::sync::atomic::Ordering::SeqCst);
    let tmp = tempfile::tempdir().unwrap();
    let (nid, home, runtime) = init_gated(
        tmp.path(),
        4_346,
        std::sync::Arc::new(radicle::node::dial::Open),
    );
    let handle = runtime.handle.clone();
    let running = thread::spawn(move || runtime.run());
    let mut clients = busy_control(&home.socket_default());
    // Both are taken, and served.
    thread::sleep(time::Duration::from_millis(300));
    let released = on_release(&home, &nid);

    handle.shutdown().unwrap();
    running.join().unwrap().unwrap();
    assert_eq!(
        released.join().unwrap(),
        0,
        "the home was let go of while threads of its node ran"
    );
    // Their connections were closed.
    for client in &mut clients {
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).unwrap();
    }
}

#[cfg(target_os = "linux")]
#[test]
// Review of heartwood #16, round 2: a resolver still in its lookup past the
// time a stop waits for one keeps the node's home: the run returns, and the
// home's lock is released only once the lookup has ended.
fn test_a_resolver_past_its_limit_keeps_the_home_until_it_ends() {
    let tmp = tempfile::tempdir().unwrap();
    let gate = std::sync::Arc::new(HeldGate::new(vec![]));
    let (nid, home, runtime) = init_gated(tmp.path(), 4_347, gate.clone());
    let handle = runtime.handle.clone();
    let running = thread::spawn(move || runtime.run());
    hold_a_lookup(&handle, &gate);

    handle.shutdown().unwrap();
    running.join().unwrap().unwrap();
    // The run has returned, past its wait for a resolver, and the home is
    // still held.
    assert_eq!(
        home.lock_node().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let released = on_release(&home, &nid);
    gate.release();
    assert_eq!(
        released.join().unwrap(),
        0,
        "the home was let go of while threads of its node ran"
    );
}

#[cfg(target_os = "linux")]
#[test]
// Review of heartwood #16, round 2: a worker's panic stops the node, with its
// control socket's commands and a resolver past its limit, before the home is
// let go of.
fn test_a_worker_panic_with_control_and_a_lookup_lets_go_of_the_home_last() {
    if !in_child(
        "tests::e2e::test_a_worker_panic_with_control_and_a_lookup_lets_go_of_the_home_last",
    ) {
        return;
    }
    crate::worker::PANIC_ON_START.store(true, std::sync::atomic::Ordering::SeqCst);
    let tmp = tempfile::tempdir().unwrap();
    let gate = std::sync::Arc::new(HeldGate::new(vec![]));
    let (nid, home, runtime) = init_gated(tmp.path(), 4_348, gate.clone());
    let handle = runtime.handle.clone();
    hold_a_lookup(&handle, &gate);
    let _clients = busy_control(&home.socket_default());
    let released = on_release(&home, &nid);
    let lookup = {
        let gate = gate.clone();
        thread::spawn(move || {
            thread::sleep(time::Duration::from_millis(1_500));
            gate.release();
        })
    };

    let result = runtime.run();
    assert!(
        matches!(result, Err(crate::runtime::Error::Panicked("worker"))),
        "{result:?}"
    );
    lookup.join().unwrap();
    assert_eq!(
        released.join().unwrap(),
        0,
        "the home was let go of while threads of its node ran"
    );
}

#[cfg(target_os = "linux")]
#[test]
// Review of heartwood #16, round 3: if the thread that is to wait for a
// resolver past its limit won't start, the stop waits for it instead, with
// the home held: the home is let go of only once the lookup has ended, and
// with no thread of the node left.
fn test_a_reaper_that_won_t_start_keeps_the_home_until_the_lookup_ends() {
    if !in_child("tests::e2e::test_a_reaper_that_won_t_start_keeps_the_home_until_the_lookup_ends")
    {
        return;
    }
    crate::runtime::REAPER_SPAWN_FAILS.store(true, std::sync::atomic::Ordering::SeqCst);
    let tmp = tempfile::tempdir().unwrap();
    let gate = std::sync::Arc::new(HeldGate::new(vec![]));
    let (nid, home, runtime) = init_gated(tmp.path(), 4_349, gate.clone());
    let handle = runtime.handle.clone();
    let running = thread::spawn(move || runtime.run());
    hold_a_lookup(&handle, &gate);
    let released = on_release(&home, &nid);
    // Past the time a stop waits for a resolver, the home is still held;
    // then the lookup ends.
    let lookup = {
        let (gate, home) = (gate.clone(), home.clone());
        thread::spawn(move || {
            thread::sleep(time::Duration::from_millis(1_500));
            let held = home.lock_node().map(drop).map_err(|e| e.kind());
            gate.release();
            held
        })
    };

    handle.shutdown().unwrap();
    running.join().unwrap().unwrap();
    assert_eq!(
        lookup.join().unwrap(),
        Err(std::io::ErrorKind::WouldBlock),
        "the home was let go of during the lookup"
    );
    assert_eq!(
        released.join().unwrap(),
        0,
        "the home was let go of while threads of its node ran"
    );
}

#[cfg(target_os = "linux")]
#[test]
// Review of heartwood #16, round 3: a connection whose command thread won't
// start is closed, and the listener goes on: a command already running is
// still served and joined, a later connection is served, and every thread of
// the node has ended when it lets go of its home.
fn test_a_command_thread_that_won_t_start_closes_its_connection_and_the_node_goes_on() {
    use std::io::Read as _;
    use std::sync::atomic::Ordering;

    if !in_child(
        "tests::e2e::test_a_command_thread_that_won_t_start_closes_its_connection_and_the_node_goes_on",
    ) {
        return;
    }
    crate::control::COMMAND_LINGER.store(300, Ordering::SeqCst);
    let tmp = tempfile::tempdir().unwrap();
    let (nid, home, runtime) = init_gated(
        tmp.path(),
        4_350,
        std::sync::Arc::new(radicle::node::dial::Open),
    );
    let handle = runtime.handle.clone();
    let running = thread::spawn(move || runtime.run());
    let socket = home.socket_default();
    // An idle command, already running.
    let mut idle = std::os::unix::net::UnixStream::connect(&socket).unwrap();
    thread::sleep(time::Duration::from_millis(300));

    // The next connection's thread won't start: it is closed.
    crate::control::COMMAND_SPAWN_FAILS.store(true, Ordering::SeqCst);
    let mut refused = std::os::unix::net::UnixStream::connect(&socket).unwrap();
    refused
        .set_read_timeout(Some(time::Duration::from_secs(5)))
        .unwrap();
    let mut rest = Vec::new();
    refused.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());
    crate::control::COMMAND_SPAWN_FAILS.store(false, Ordering::SeqCst);
    // The listener goes on.
    radicle::node::Node::new(&socket)
        .config()
        .expect("a later command is served");

    let released = on_release(&home, &nid);
    handle.shutdown().unwrap();
    running.join().unwrap().unwrap();
    assert_eq!(
        released.join().unwrap(),
        0,
        "the home was let go of while threads of its node ran"
    );
    let mut rest = Vec::new();
    idle.read_to_end(&mut rest).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
// Review of heartwood #16, round 3: a listener that unwinds still shuts down
// and joins the commands it serves, an idle one among them, and the node
// lets go of its home only once they have ended, reporting the panic.
fn test_a_listener_that_panics_still_joins_its_commands() {
    use std::io::Read as _;
    use std::sync::atomic::Ordering;

    if !in_child("tests::e2e::test_a_listener_that_panics_still_joins_its_commands") {
        return;
    }
    crate::control::COMMAND_LINGER.store(300, Ordering::SeqCst);
    let tmp = tempfile::tempdir().unwrap();
    let (nid, home, runtime) = init_gated(
        tmp.path(),
        4_351,
        std::sync::Arc::new(radicle::node::dial::Open),
    );
    let handle = runtime.handle.clone();
    let running = thread::spawn(move || runtime.run());
    let socket = home.socket_default();
    let mut idle = std::os::unix::net::UnixStream::connect(&socket).unwrap();
    thread::sleep(time::Duration::from_millis(300));

    // The listener panics as it takes the next connection; the idle command's
    // connection is shut down as it unwinds.
    crate::control::LISTENER_PANICS.store(true, Ordering::SeqCst);
    let _next = std::os::unix::net::UnixStream::connect(&socket).unwrap();
    idle.set_read_timeout(Some(time::Duration::from_secs(5)))
        .unwrap();
    let mut rest = Vec::new();
    idle.read_to_end(&mut rest).unwrap();

    let released = on_release(&home, &nid);
    handle.shutdown().unwrap();
    let result = running.join().unwrap();
    assert!(
        matches!(result, Err(crate::runtime::Error::Panicked("control"))),
        "{result:?}"
    );
    assert_eq!(
        released.join().unwrap(),
        0,
        "the home was let go of while threads of its node ran"
    );
}

#[test]
// Review of heartwood #16, round 1: once a node has stopped, a shutdown asked
// of its handle doesn't reach the control socket's path, which the next node
// on the home has bound.
fn test_a_stopped_node_s_handle_leaves_the_next_node_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime = init(Node::init(tmp.path(), config::relay("alice"), 13)).unwrap();
    let stale = runtime.handle.clone();
    // Stopped through its reactor, as a host stops it, not through a handle.
    let stop = runtime.controller();
    let running = thread::spawn(move || runtime.run());
    assert!(stop.shutdown().is_ok());
    running.join().unwrap().unwrap();

    let runtime = init(Node::init(tmp.path(), config::relay("alice"), 13)).unwrap();
    let handle = runtime.handle.clone();
    let running = thread::spawn(move || runtime.run());
    stale.shutdown().ok();
    thread::sleep(time::Duration::from_millis(500));
    assert!(
        !running.is_finished(),
        "the stopped node's handle stopped the next node"
    );
    handle.shutdown().unwrap();
    running.join().unwrap().unwrap();
}

#[cfg(unix)]
#[test]
// Review of heartwood #16, round 1: what takes the control socket's place
// while the node runs, a symbolic link here, is left as it is at its end,
// and so is what the link names.
fn test_a_replaced_control_socket_is_left_as_it_is() {
    let tmp = tempfile::tempdir().unwrap();
    let node = Node::init(tmp.path(), config::relay("alice"), 13);
    let socket = node.home.socket_default();
    let runtime = init(node).unwrap();
    let handle = runtime.handle.clone();
    let running = thread::spawn(move || runtime.run());

    let marker = tmp.path().join("marker");
    std::fs::write(&marker, "marker").unwrap();
    std::fs::remove_file(&socket).unwrap();
    std::os::unix::fs::symlink(&marker, &socket).unwrap();
    handle.shutdown().unwrap();
    running.join().unwrap().unwrap();

    assert!(
        socket.symlink_metadata().unwrap().file_type().is_symlink(),
        "the link put in the socket's place was removed"
    );
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "marker");
}

#[cfg(unix)]
#[test]
// Review of heartwood #16, round 1: at start, a symbolic link at the control
// socket's path, even to a stale socket, and a file that isn't a socket, are
// neither connected to nor removed: the start is refused.
fn test_a_control_socket_path_that_names_no_socket_is_left_as_it_is() {
    use crate::runtime::Error;

    let tmp = tempfile::tempdir().unwrap();
    let node = || Node::init(tmp.path(), config::relay("alice"), 13);
    let socket = node().home.socket_default();
    // A stale socket, which a link names.
    let stale = tmp.path().join("stale.sock");
    drop(std::os::unix::net::UnixListener::bind(&stale).unwrap());
    std::os::unix::fs::symlink(&stale, &socket).unwrap();
    assert!(matches!(
        init(node()),
        Err(Error::ControlPath(_, "a symbolic link"))
    ));
    assert!(socket.symlink_metadata().unwrap().file_type().is_symlink());
    assert!(stale.symlink_metadata().is_ok());

    std::fs::remove_file(&socket).unwrap();
    std::fs::write(&socket, "a file").unwrap();
    assert!(matches!(
        init(node()),
        Err(Error::ControlPath(_, "a file that isn't a socket"))
    ));
    assert_eq!(std::fs::read_to_string(&socket).unwrap(), "a file");
}

#[cfg(unix)]
#[test]
// Review of heartwood #16, round 1: under a umask that leaves files readable
// by all, the control socket the node binds is `0600`, and the home's `node`
// directory is made `0700`. A socket bound in a directory of the host's is
// `0600` too, and that directory is left as it is.
fn test_a_control_socket_is_its_user_s_alone_whatever_the_umask() {
    use std::os::unix::fs::PermissionsExt as _;

    if !in_child("tests::e2e::test_a_control_socket_is_its_user_s_alone_whatever_the_umask") {
        return;
    }
    let mode = |path: &std::path::Path| {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let tmp = tempfile::tempdir().unwrap();
    let node = Node::init(tmp.path(), config::relay("alice"), 13);
    let home = node.home.clone();
    assert_eq!(mode(&home.node()), 0o755);
    let runtime = init(node).unwrap();
    assert_eq!(mode(&home.socket_default()), 0o600);
    assert_eq!(mode(&home.node()), 0o700);
    drop(runtime);

    let shared = tmp.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    assert_eq!(mode(&shared), 0o755);
    let socket = shared.join("control.sock");
    let node = Node::init(tmp.path(), config::relay("alice"), 13);
    let (_, signals) = std::sync::mpsc::sync_channel(1);
    let runtime = crate::runtime::Runtime::init(
        node.home.clone(),
        node.config,
        Some(socket.clone()),
        vec![],
        signals,
        node.secret_key,
        std::sync::Arc::new(radicle::node::dial::Open),
        radicle::node::gate::RepoGate::new(),
    )
    .unwrap();
    assert_eq!(mode(&socket), 0o600);
    assert_eq!(mode(&shared), 0o755);
    drop(runtime);
    assert!(
        socket.symlink_metadata().is_err(),
        "the socket was left behind"
    );
}

/// A SOCKS5 connection's handshake, as a proxy saw it.
#[derive(Debug, Default)]
struct Handshake {
    greeting: Vec<u8>,
    credentials: Option<(Vec<u8>, Vec<u8>)>,
    /// The `CONNECT` request's address and port, as sent.
    target: Vec<u8>,
}

/// A SOCKS5 proxy that records the handshakes of the first `count`
/// connections it takes within ten seconds, then refuses each connection.
fn recording_proxy(count: usize) -> (std::net::SocketAddr, thread::JoinHandle<Vec<Handshake>>) {
    use std::io::{Read as _, Write as _};

    fn record(stream: &mut std::net::TcpStream) -> std::io::Result<Handshake> {
        let read = |stream: &mut std::net::TcpStream, len: usize| {
            let mut buf = vec![0; len];
            stream.read_exact(&mut buf).map(|()| buf)
        };
        let mut handshake = Handshake {
            greeting: read(stream, 3)?,
            ..Handshake::default()
        };
        match handshake.greeting[2] {
            0 => stream.write_all(&[5, 0])?,
            2 => {
                stream.write_all(&[5, 2])?;
                let _version = read(stream, 1)?;
                let len = read(stream, 1)?[0];
                let username = read(stream, len.into())?;
                let len = read(stream, 1)?[0];
                let password = read(stream, len.into())?;
                handshake.credentials = Some((username, password));
                stream.write_all(&[1, 0])?;
            }
            _ => {
                stream.write_all(&[5, 0xff])?;
                return Ok(handshake);
            }
        }
        let request = read(stream, 4)?;
        let addr = match request[3] {
            1 => read(stream, 4 + 2)?,
            4 => read(stream, 16 + 2)?,
            _ => {
                let len = read(stream, 1)?;
                [len.clone(), read(stream, usize::from(len[0]) + 2)?].concat()
            }
        };
        handshake.target = [&request[3..], &addr].concat();
        // Connection refused.
        stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])?;
        Ok(handshake)
    }

    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = thread::spawn(move || {
        let deadline = time::Instant::now() + time::Duration::from_secs(10);
        let mut recorded = Vec::new();
        while recorded.len() < count && time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(time::Duration::from_secs(5)))
                        .unwrap();
                    recorded.push(record(&mut stream).unwrap_or_default());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(time::Duration::from_millis(10));
                }
                Err(e) => panic!("{e}"),
            }
        }
        recorded
    });
    (addr, recorded)
}

/// A gate that allows every address, and isolates streams if asked to.
#[derive(Debug)]
struct Isolating(bool);

impl radicle::node::dial::Gate for Isolating {
    fn allows(&self, _: &radicle::node::Address, _: &std::net::SocketAddr) -> bool {
        true
    }

    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
        radicle::node::dial::Open.resolve(host, port)
    }

    fn isolates_streams(&self) -> bool {
        self.0
    }
}

/// Has `alice` dial, through `proxy`, Bob twice, at two addresses, and Eve
/// once, and returns each handshake the proxy saw, by its target's port.
fn dial_through(
    tmp: &std::path::Path,
    isolates: bool,
) -> std::collections::BTreeMap<u16, Handshake> {
    let (proxy, recorded) = recording_proxy(3);
    let mut cfg = config::relay("alice");
    cfg.proxy = Some(proxy);
    let alice = Node::init(tmp, cfg, 13).spawn_with_gate(std::sync::Arc::new(Isolating(isolates)));
    let [bob, eve] = [41, 42]
        .map(|seed| *SigningKey::from_seed(radicle::crypto::Seed::new([seed; 32])).public_key());
    let connect = |nid, port| {
        alice
            .handle
            .command(service::Command::Connect(
                nid,
                format!("192.0.2.1:{port}").parse().unwrap(),
                ConnectOptions {
                    persistent: false,
                    timeout: time::Duration::from_secs(5),
                },
            ))
            .unwrap();
    };
    connect(bob, 8776);
    connect(eve, 8778);
    // Bob again, once his first connection has failed.
    thread::sleep(time::Duration::from_secs(1));
    connect(bob, 8777);
    let recorded = recorded.join().unwrap();
    alice.shutdown();
    assert_eq!(recorded.len(), 3, "{recorded:?}");
    recorded
        .into_iter()
        .map(|handshake| {
            // An IPv4 address, `192.0.2.1`, then the port.
            assert_eq!(handshake.target[..5], [1, 192, 0, 2, 1], "{handshake:?}");
            let port = u16::from_be_bytes([handshake.target[5], handshake.target[6]]);
            (port, handshake)
        })
        .collect()
}

/// The environment variable that names the test a process of its own runs.
const OWN_PROCESS: &str = "RAD_E2E_OWN_PROCESS";

/// Whether this process is the one of its own that runs the test `name`.
/// If it isn't, the test runs again in such a process, and fails unless it
/// passes there: a test that sets what a whole process shares, its logger,
/// runs its body there.
fn in_own_process(name: &str) -> bool {
    if std::env::var(OWN_PROCESS).as_deref() == Ok(name) {
        return true;
    }
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--test-threads=1", "--nocapture"])
        .env(OWN_PROCESS, name)
        .env_remove("RUST_LOG")
        .status()
        .unwrap();
    assert!(
        status.success(),
        "{name} failed in a process of its own: {status}"
    );
    false
}

/// A logger that keeps every record, at every level.
struct Captured(std::sync::Mutex<Vec<String>>);

impl log::Log for Captured {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }

    fn log(&self, record: &log::Record) {
        self.0
            .lock()
            .unwrap()
            .push(format!("{} {}", record.target(), record.args()));
    }

    fn flush(&self) {}
}

// Not `test_log`'s: this test's process keeps its own logger.
#[core::prelude::v1::test]
// Review of heartwood #19, round 1: the SOCKS5 handshake is logged at trace
// level by its acts' lengths only, so a node's credentials, its derived
// passwords among them, never reach its logs.
fn test_a_node_logs_no_socks_credentials() {
    if !in_own_process("tests::e2e::test_a_node_logs_no_socks_credentials") {
        return;
    }
    static LOGS: std::sync::LazyLock<Captured> =
        std::sync::LazyLock::new(|| Captured(std::sync::Mutex::new(Vec::new())));
    log::set_logger(&*LOGS).unwrap();
    log::set_max_level(log::LevelFilter::Trace);

    let tmp = tempfile::tempdir().unwrap();
    let seen = dial_through(tmp.path(), true);
    let logs = LOGS.0.lock().unwrap().join("\n");
    // The handshake was logged at trace level.
    assert!(
        logs.contains("socks5 Sending handshake act on read: "),
        "{logs}"
    );
    for handshake in seen.values() {
        let (username, password) = handshake.credentials.as_ref().unwrap();
        let password = String::from_utf8(password.clone()).unwrap();
        assert!(!logs.contains(&password), "a password was logged");
        // Nor as the bytes of an act.
        for secret in [username.as_slice(), password.as_bytes()] {
            let bytes = format!("{secret:02x?}");
            assert!(
                !logs.contains(bytes.trim_matches(['[', ']'])),
                "credentials were logged as bytes"
            );
        }
    }
}

#[test]
// Security R-12, part 4: a node whose gate asks for stream isolation asks
// its SOCKS5 proxy with username and password only, and with credentials of
// each remote node's own: the same for each of Bob's connections, and others
// for Eve's.
fn test_a_node_isolates_each_peer_s_streams_through_its_proxy() {
    let tmp = tempfile::tempdir().unwrap();
    let seen = dial_through(tmp.path(), true);
    for handshake in seen.values() {
        assert_eq!(handshake.greeting, [5, 1, 2], "username and password only");
        let (username, password) = handshake.credentials.as_ref().unwrap();
        assert_eq!(username, b"radicle");
        assert_eq!(password.len(), 64);
    }
    let password = |port| &seen[&port].credentials.as_ref().unwrap().1;
    assert_eq!(
        password(8776),
        password(8777),
        "Bob's connections share theirs"
    );
    assert_ne!(password(8776), password(8778), "Eve's are her own");
}

#[test]
// Security R-12, part 4: with a gate that doesn't ask for isolation, a node
// asks its SOCKS5 proxy with no authentication, as it always has.
fn test_a_node_asks_its_proxy_with_no_authentication_unless_its_gate_isolates() {
    let tmp = tempfile::tempdir().unwrap();
    let seen = dial_through(tmp.path(), false);
    for handshake in seen.values() {
        assert_eq!(handshake.greeting, [5, 1, 0]);
        assert!(handshake.credentials.is_none());
    }
}

/// A dial gate that refuses every target, and counts those it was asked
/// about.
#[derive(Debug, Default)]
struct Counting {
    seen: std::sync::atomic::AtomicUsize,
}

impl radicle::node::dial::Gate for Counting {
    fn allows(&self, _: &radicle::node::Address, _: &std::net::SocketAddr) -> bool {
        self.seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        false
    }

    fn resolve(&self, _: &str, _: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
        self.seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err(std::io::ErrorKind::PermissionDenied.into())
    }
}

#[test]
// Security R-12, part 3: a node with a static peer set and no `connect` peers
// is isolated: it takes no bootstrap nodes, so Iris and Rosa never enter its
// address book, and its dial gate never sees a target. One with a dynamic
// peer set still takes them.
fn test_a_static_node_with_no_peers_dials_no_one() {
    use radicle::node::address::Store as _;
    use radicle::node::config::{Network, PeerConfig};

    let tmp = tempfile::tempdir().unwrap();
    let bootstrap = Network::Main
        .bootstrap()
        .into_iter()
        .flat_map(|(_, _, addrs)| addrs)
        .map(|addr| <(radicle::node::NodeId, radicle::node::Address)>::from(addr).0)
        .collect::<std::collections::BTreeSet<_>>();
    assert!(!bootstrap.is_empty());

    for (peers, alias, id) in [
        (PeerConfig::Static, "isolated", 51),
        (PeerConfig::Dynamic, "dynamic", 52),
    ] {
        let mut node = Node::init(tmp.path(), config::relay(alias), id);
        node.config.network = Network::Main;
        node.config.peers = peers.clone();
        node.config.connect.clear();
        let gate = std::sync::Arc::new(Counting::default());
        let node = node.spawn_with_gate(gate.clone());
        // Long enough for the service's first connection round.
        thread::sleep(time::Duration::from_millis(1500));
        let book = radicle::node::Database::reader(
            node.home.node().join(radicle::node::NODE_DB_FILE),
            radicle::node::db::config::Config::default(),
        )
        .unwrap();
        let known = bootstrap
            .iter()
            .filter(|nid| book.get(nid).unwrap().is_some())
            .count();
        let seen = gate.seen.load(std::sync::atomic::Ordering::SeqCst);
        node.shutdown();
        match peers {
            PeerConfig::Static => {
                assert_eq!(known, 0, "an isolated node took bootstrap nodes");
                assert_eq!(seen, 0, "an isolated node's gate saw {seen} target(s)");
            }
            PeerConfig::Dynamic => assert_eq!(known, bootstrap.len()),
        }
    }
}

#[test]
// Freedom's "Don't announce what I seed" (inventory mode `none`): Alice's
// inventory reaches Bob empty, so he has no route to her repository; asked for
// it by its RID, she serves it. The refs of her later COB write still reach
// him, and he fetches them.
fn inventory_none_serves_a_fetch_by_rid() {
    use radicle::node::config::InventoryMode;
    use radicle::storage::refs::RefsAt;

    let tmp = tempfile::tempdir().unwrap();
    let mut alice = Node::init(
        tmp.path(),
        Config {
            inventory: InventoryMode::None,
            ..config::relay("alice")
        },
        13,
    );
    let bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let acme = alice.project("acme", "");

    let mut alice = alice.spawn();
    let mut bob = bob.spawn();
    let events = bob.handle.events();
    bob.connect(&alice);

    let inventory = events
        .wait(
            |e| match e {
                Event::InventoryAnnounced { nid, inventory, .. } if *nid == alice.id => {
                    Some(inventory.clone())
                }
                _ => None,
            },
            time::Duration::from_secs(6),
        )
        .unwrap();
    assert!(inventory.is_empty(), "Alice announced {inventory:?}");
    assert!(
        !bob.routing().any(|(rid, _)| rid == acme),
        "Bob has a route to {acme}"
    );

    // Bob asks Alice for it by its RID.
    bob.handle.seed(acme, Scope::All).unwrap();
    let result = bob
        .handle
        .fetch(acme, alice.id, DEFAULT_TIMEOUT, None)
        .unwrap();
    assert!(result.is_success(), "the fetch by RID failed: {result:?}");
    assert!(bob.storage.contains(&acme).unwrap());

    // Alice writes an issue and announces its refs.
    let issue_id = alice.issue(acme, Title::new("Alice's issue").unwrap(), "[..]");
    let refs = alice.handle.announce_refs_for(acme, [alice.id]).unwrap();
    let until = time::Instant::now() + time::Duration::from_secs(20);
    loop {
        let repo = bob.storage.repository(acme).unwrap();
        if RefsAt::new(&repo, alice.id).map(|r| r.at).ok() == Some(refs.at) {
            break;
        }
        assert!(
            time::Instant::now() < until,
            "the refs of Alice's write never reached Bob"
        );
        events
            .wait(
                |e| matches!(e, Event::RefsFetched { .. }).then_some(()),
                time::Duration::from_millis(500),
            )
            .ok();
    }
    let repo = bob.storage.repository(acme).unwrap();
    let issues = issue::Issues::open(&repo, WriteAs::new(&bob.signer)).unwrap();
    assert!(issues.get(&issue_id).unwrap().is_some());
}

/// A gate that takes `delay` over each address of the seeds announced in
/// TEST-NET-3 (203.0.113.0/24), as each new seed's announcement took in
/// release builds before freedom-core #612, but for the first, where it waits
/// for the test. Every other address passes at once. It counts the calls made
/// after `asked` is set.
#[derive(Debug)]
struct SlowSeeds {
    delay: time::Duration,
    first: std::sync::Mutex<
        Option<(
            crossbeam_channel::Sender<()>,
            crossbeam_channel::Receiver<()>,
        )>,
    >,
    asked: std::sync::atomic::AtomicBool,
    after: std::sync::atomic::AtomicUsize,
}

impl radicle::node::dial::Gate for SlowSeeds {
    fn allows(&self, _: &radicle::node::Address, addr: &std::net::SocketAddr) -> bool {
        use std::sync::atomic::Ordering;

        let std::net::IpAddr::V4(ip) = addr.ip() else {
            return true;
        };
        if ip.octets()[..3] != [203, 0, 113] {
            return true;
        }
        if self.asked.load(Ordering::SeqCst) {
            self.after.fetch_add(1, Ordering::SeqCst);
        }
        let first = self
            .first
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        match first {
            Some((paused, resume)) => {
                paused.send(()).unwrap();
                resume.recv().unwrap();
            }
            None => thread::sleep(self.delay),
        }
        true
    }

    fn resolve(&self, _: &str, _: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
        Ok(vec![])
    }
}

#[test]
// freedom-core #612: a host's stop doesn't wait for the gossip burst the node
// is handling. Bob holds the announcements of 100 seeds, and Alice, fresh,
// receives them as she subscribes; each takes her 50 ms. The stop is asked
// through her reactor's controller, as a host asks it, while she handles the
// first: she handles none after it, and her runtime ends at once, not after
// the 5 s the other 99 take.
fn test_a_stop_preempts_a_gossip_burst() {
    use protocol::service::gossip::Store as _;
    use protocol::service::message::{Message, NodeAnnouncement};
    use std::sync::atomic::Ordering;

    const SEEDS: usize = 100;
    const DELAY: time::Duration = time::Duration::from_millis(50);

    let tmp = tempfile::tempdir().unwrap();
    let mut bob = Node::init(tmp.path(), config::relay("bob"), 37);
    let timestamp = radicle::node::Timestamp::from(
        localtime::LocalTime::now() - localtime::LocalDuration::from_secs(1),
    );
    for i in 0..SEEDS {
        let signer = SigningKey::mock(1000 + i);
        let addresses: Vec<radicle::node::Address> =
            vec![std::net::SocketAddr::from(([203, 0, 113, i as u8 + 1], 8776)).into()];
        let ann = NodeAnnouncement {
            version: radicle::node::PROTOCOL_VERSION,
            features: radicle::node::Features::SEED,
            timestamp,
            alias: Alias::new(format!("seed{i}")),
            addresses: addresses.try_into().unwrap(),
            nonce: 0,
            agent: radicle::node::UserAgent::default(),
        }
        .solve(0)
        .unwrap();
        let Message::Announcement(ann) = Message::node(ann, &signer) else {
            unreachable!("a node announcement");
        };
        assert!(
            bob.db
                .gossip_mut()
                .announced(&ann.node, &ann)
                .unwrap()
                .is_some()
        );
    }
    let bob = bob.spawn();

    let (paused, at_pause) = crossbeam_channel::bounded(1);
    let (go_on, resume) = crossbeam_channel::bounded(1);
    let gate = std::sync::Arc::new(SlowSeeds {
        delay: DELAY,
        first: std::sync::Mutex::new(Some((paused, resume))),
        asked: Default::default(),
        after: Default::default(),
    });
    let mut cfg = config::relay("alice");
    cfg.peers = radicle::node::config::PeerConfig::Static;
    let alice = Node::init(tmp.path(), cfg, 13);
    let (_, signals) = std::sync::mpsc::sync_channel(1);
    let runtime = crate::runtime::Runtime::init(
        alice.home.clone(),
        alice.config,
        None,
        vec![([127, 0, 0, 1], 0).into()],
        signals,
        alice.secret_key,
        gate.clone(),
        radicle::node::gate::RepoGate::new(),
    )
    .unwrap();
    let stop = runtime.controller();
    let mut handle = runtime.handle.clone();
    let running = thread::spawn(move || runtime.run());
    handle
        .connect(bob.id, bob.addr.into(), ConnectOptions::default())
        .unwrap();

    at_pause
        .recv_timeout(time::Duration::from_secs(60))
        .expect("Alice handles Bob's seeds");
    gate.asked.store(true, Ordering::SeqCst);
    assert!(stop.shutdown().is_ok());
    let resumed = time::Instant::now();
    go_on.send(()).unwrap();
    running.join().unwrap().unwrap();
    let ended = resumed.elapsed();

    assert_eq!(
        gate.after.load(Ordering::SeqCst),
        0,
        "Alice handled seeds after the stop"
    );
    let rest = DELAY * (SEEDS - 1) as u32;
    assert!(
        ended < rest / 2,
        "Alice's runtime ended {ended:?} after the stop; the seeds after it take {rest:?}"
    );
}
