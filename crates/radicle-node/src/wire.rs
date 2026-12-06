//! Implementation of the transport protocol.
//!
//! We use the Noise XK handshake pattern to establish an encrypted stream with a remote peer.
use std::collections::HashMap;
use std::collections::HashSet;
use std::collections::VecDeque;
use std::collections::hash_map::Entry;
use std::fmt::Debug;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;
use std::{io, net, time};

use crossbeam_channel as chan;
use cyphernet::addr::{HostName, InetHost, NetAddr};
use cyphernet::encrypt::noise::{HandshakePattern, Keyset, NoiseState};
use cyphernet::{Digest, Sha256};
use localtime::{LocalDuration, LocalTime};
use mio::net::TcpStream;
use protocol::deserializer::Deserializer;
use protocol::service;
use protocol::service::io::Io;
use protocol::service::{DisconnectReason, Metrics, Service, session};
use protocol::wire::frame;
use protocol::wire::frame::{Frame, FrameData, StreamId};
use protocol::wire::*;
use protocol::worker::{FetchRequest, FetchResult};
use radicle::collections::{RandomMap, RandomSet};
use radicle::crypto::{self, Signer as _};
use radicle::node::Address;
use radicle::node::Link;
use radicle::node::NodeId;
#[cfg(any(feature = "i2p", feature = "tor"))]
use radicle::node::config::AddressConfig;
use radicle::node::dial::Gate;
use radicle::storage::WriteStorage;

use crate::reactor;
use crate::reactor::socks5;
use crate::reactor::{Listener, Transport};
use crate::reactor::{NoiseSession, ProtocolArtifact, SessionEvent, Socks5Session};
use crate::reactor::{Token, Tokens};
use crate::resolver;
use crate::worker;
use crate::worker::channels::{ChannelEvent, Channels, ChannelsConfig, TrySend};
use crate::worker::{Task, TaskResult};

/// NoiseXK handshake pattern.
pub const NOISE_XK: HandshakePattern = HandshakePattern {
    initiator: cyphernet::encrypt::noise::InitiatorPattern::Xmitted,
    responder: cyphernet::encrypt::noise::OneWayPattern::Known,
};

/// Default time to wait until a network connection is considered inactive.
pub const DEFAULT_CONNECTION_TIMEOUT: time::Duration = time::Duration::from_secs(6);

/// Maximum size of a peer inbox, in bytes.
pub const MAX_INBOX_SIZE: usize = 1024 * 1024 * 2;

/// Control message used internally between workers, users, and the service.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Control {
    /// Message from the user to the service.
    User(service::Command),
    /// Message from a worker to the service.
    Worker(TaskResult),
    /// Flush data in the given stream to the remote.
    Flush { remote: NodeId, stream: StreamId },
    /// The addresses a dial's name resolved to, from its resolver thread,
    /// and when its lookup finished.
    Resolved {
        id: u64,
        answers: io::Result<Vec<net::SocketAddr>>,
        finished: Instant,
    },
}

/// A dial waiting for its name to resolve.
#[derive(Debug)]
struct Resolving {
    nid: NodeId,
    addr: Address,
    /// `None` for a timeout too large to add to the current time.
    deadline: Option<Instant>,
    /// Who has its name: no one yet, a worker, or the reactor.
    claim: Arc<resolver::Claim>,
}

/// Why a dial failed, and whose failure it was. Only the remote's counts
/// against the peer.
#[derive(Debug)]
enum DialFailure {
    /// This node's own: its policy refused the address, it had no resolver
    /// free, or it didn't get to a timely answer in time. The peer may never
    /// have been tried.
    Local(io::Error),
    /// The peer's: its name didn't resolve, or resolved too slowly, or its
    /// address couldn't be reached.
    Remote(io::Error),
}

/// Peer session type.
pub(crate) type WireSession = NoiseSession<crypto::SigningKey, Sha256, Socks5Session<TcpStream>>;

/// Reactor action.
type Action = reactor::Action<Listener, Transport<WireSession>>;

/// How many bytes a peer's write buffer may hold before a worker's stream to
/// it waits: the stream's data stays in its bounded channel, so its worker
/// waits too, rather than the buffer growing with whatever the worker makes.
pub const STREAM_BUFFER_LIMIT: usize = 512 * 1024;

/// How soon a stream that waited for its peer's write buffer, or a frame that
/// waited for its worker, tries again.
const STREAM_RETRY: time::Duration = time::Duration::from_millis(10);

/// The most streams one peer may have open with the node at once, its fetches
/// from the node and the node's from it together.
pub const MAX_PEER_STREAMS: usize = 16;

/// The most streams open with every peer together.
pub const MAX_STREAMS: usize = 256;

/// How many stream opens a peer may have refused before it is disconnected.
const MAX_REFUSED_OPENS: usize = 64;

/// Where the wire leaves the error the service stopped the node with, for the
/// runtime to return once the reactor has ended.
pub type Stopped = Arc<Mutex<Option<service::Error>>>;

/// A worker stream.
struct Stream {
    /// Channels.
    channels: worker::channels::Channels,
    /// Data sent.
    sent_bytes: usize,
    /// Data received.
    received_bytes: usize,
}

impl Stream {
    fn new(channels: worker::channels::Channels) -> Self {
        Self {
            channels,
            sent_bytes: 0,
            received_bytes: 0,
        }
    }
}

/// Streams associated with a connected peer.
struct Streams {
    /// Active streams and their associated worker channels.
    /// Note that the gossip and control streams are not included here as they are always
    /// implied to exist.
    streams: RandomMap<StreamId, Stream>,
    /// Connection direction.
    link: Link,
    /// Sequence number used to compute the next stream id.
    seq: u64,
}

impl Streams {
    /// Create a new [`Streams`] object, passing the connection link.
    fn new(link: Link) -> Self {
        Self {
            streams: RandomMap::default(),
            link,
            seq: 0,
        }
    }

    /// Get a known stream, mutably.
    fn get_mut(&mut self, stream: &StreamId) -> Option<&mut Stream> {
        self.streams.get_mut(stream)
    }

    /// Open a new stream.
    fn open(&mut self, config: ChannelsConfig) -> (StreamId, worker::channels::Channels) {
        self.seq += 1;

        let id = StreamId::git(self.link)
            .nth(self.seq)
            .expect("Streams::open: too many streams");
        let channels = self
            .register(id, config)
            .expect("Streams::open: stream was already open");

        (id, channels)
    }

    /// Register an open stream.
    fn register(
        &mut self,
        stream: StreamId,
        config: ChannelsConfig,
    ) -> Option<worker::channels::Channels> {
        let (wire, worker) = worker::channels::Channels::pair(config)
            .expect("Streams::register: fatal: unable to create channels");

        match self.streams.entry(stream) {
            Entry::Vacant(e) => {
                e.insert(Stream::new(worker));
                Some(wire)
            }
            Entry::Occupied(_) => None,
        }
    }

    /// Unregister an open stream.
    fn unregister(&mut self, stream: &StreamId) -> Option<Stream> {
        self.streams.remove(stream)
    }

    /// Close all streams.
    fn shutdown(&mut self) {
        for (sid, stream) in self.streams.drain() {
            log::debug!(target: "wire", "Closing worker stream {sid}");
            stream.channels.close();
        }
    }
}

/// The initial state of an outbound peer before handshake is completed.
#[derive(Debug)]
struct Outbound {
    /// Token for I/O event notification.
    token: Token,
    /// Remote address.
    addr: NetAddr<HostName>,
    /// Remote Node ID.
    nid: NodeId,
}

/// Peer connection state machine.
enum Peer {
    /// The state after handshake is completed.
    /// Peers in this state are handled by the underlying service.
    Connected {
        #[allow(dead_code)]
        addr: NetAddr<HostName>,
        link: Link,
        nid: NodeId,
        inbox: Deserializer<MAX_INBOX_SIZE, Frame>,
        streams: Streams,
        /// A frame of a stream whose worker's channel was full, held until it
        /// has room: no frame of the peer's is taken after it meanwhile, and
        /// the peer's transport doesn't read.
        held: Option<(StreamId, ChannelEvent)>,
        /// How many of its stream opens were refused.
        refused: usize,
    },
    /// The peer was scheduled for disconnection. Once the transport is handed over
    /// by the reactor, we can consider it disconnected.
    Disconnecting {
        link: Link,
        nid: Option<NodeId>,
        reason: DisconnectReason,
    },
}

impl std::fmt::Debug for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connected { link, nid, .. } => write!(f, "Connected({link:?}, {nid})"),
            Self::Disconnecting { .. } => write!(f, "Disconnecting"),
        }
    }
}

impl Peer {
    /// Return the peer's id, if any.
    fn id(&self) -> Option<&NodeId> {
        match self {
            Peer::Connected { nid, .. } | Peer::Disconnecting { nid: Some(nid), .. } => Some(nid),
            Peer::Disconnecting { nid: None, .. } => None,
        }
    }

    fn link(&self) -> Link {
        match self {
            Peer::Connected { link, .. } => *link,
            Peer::Disconnecting { link, .. } => *link,
        }
    }

    /// Connected peer.
    fn connected(nid: NodeId, addr: NetAddr<HostName>, link: Link) -> Self {
        Self::Connected {
            link,
            addr,
            nid,
            inbox: Deserializer::default(),
            streams: Streams::new(link),
            held: None,
            refused: 0,
        }
    }
}

/// Holds connected peers.
struct Peers(RandomMap<Token, Peer>);

impl Peers {
    fn get_mut(&mut self, token: &Token) -> Option<&mut Peer> {
        self.0.get_mut(token)
    }

    fn entry(&mut self, token: Token) -> Entry<'_, Token, Peer> {
        self.0.entry(token)
    }

    fn insert(&mut self, token: Token, peer: Peer) {
        if self.0.insert(token, peer).is_some() {
            log::debug!(target: "wire", token=token.0; "Replacing existing peer");
        }
    }

    fn remove(&mut self, id: &Token) -> Option<Peer> {
        self.0.remove(id)
    }

    fn lookup(&self, id: &NodeId) -> Option<(Token, &Peer)> {
        self.0
            .iter()
            .find(|(_, peer)| peer.id() == Some(id))
            .map(|(token, peer)| (*token, peer))
    }

    fn lookup_mut(&mut self, id: &NodeId) -> Option<(Token, &mut Peer)> {
        self.0
            .iter_mut()
            .find(|(_, peer)| peer.id() == Some(id))
            .map(|(fd, peer)| (*fd, peer))
    }

    fn active(&self) -> impl Iterator<Item = (Token, &NodeId, Link)> {
        self.0.iter().filter_map(|(id, peer)| match peer {
            Peer::Connected { nid, link, .. } => Some((*id, nid, *link)),
            Peer::Disconnecting { .. } => None,
        })
    }

    fn connected(&self) -> impl Iterator<Item = (Token, &NodeId)> {
        self.0.iter().filter_map(|(id, peer)| {
            if let Peer::Connected { nid, .. } = peer {
                Some((*id, nid))
            } else {
                None
            }
        })
    }

    fn iter(&self) -> impl Iterator<Item = &Peer> {
        self.0.values()
    }
}

/// Wire protocol implementation for a set of peers.
pub(crate) struct Wire<D, S> {
    /// Backing service instance.
    service: Service<D, S>,
    /// Worker pool interface.
    worker: chan::Sender<Task>,
    /// Used for authentication.
    secret_key: radicle::crypto::SigningKey,
    /// Node metrics.
    metrics: service::Metrics,
    /// Internal queue of actions to send to the reactor.
    actions: VecDeque<Action>,
    /// Outbound attempted peers without a session.
    outbound: RandomMap<Token, Outbound>,
    /// Inbound peers without a session.
    inbound: RandomSet<Token>,
    /// Listening addresses that are not yet registered.
    listening: RandomMap<Token, net::SocketAddr>,
    /// Peer (established) sessions.
    peers: Peers,
    /// A (practically) infinite source of tokens to identify transports and listeners.
    tokens: Tokens,
    /// Which addresses the node may dial, and how names resolve.
    gate: Arc<dyn Gate>,
    /// The resolver pool's queue.
    resolvers: resolver::Resolvers,
    /// Dials waiting for their name to resolve, by resolution.
    resolving: HashMap<u64, Resolving>,
    /// The next resolution's ID.
    next_resolution: u64,
    /// The error the service stopped the node with, once it has.
    stopped: Stopped,
    /// Set once a shutdown has been asked of the reactor: the frames of a peer's
    /// inbox after it aren't handled.
    shutdown: reactor::ShutdownFlag,
    /// Each peer's transport write buffer, as the wire sees it.
    outboxes: HashMap<Token, Outbox>,
    /// The streams whose data waits for their peer's write buffer to drain.
    waiting: HashSet<(NodeId, StreamId)>,
    /// The secret its SOCKS5 credentials are derived from, per remote node.
    isolation: Isolation,
}

/// Stream isolation per remote node, through a SOCKS5 proxy: each remote
/// node gets credentials of its own (RFC 1929), so that a proxy that isolates
/// streams by their credentials, as Tor's Arti does, keeps each peer's
/// connections on circuits apart from every other peer's.
///
/// Each password is derived from the remote's node ID and a secret of the
/// node's own, made from the operating system's generator as the node starts
/// and never written: the proxy can't tell from it which node a connection
/// is for, nor link one run's passwords to another's.
#[derive(Clone)]
struct Isolation {
    secret: [u8; Isolation::SECRET_LEN],
}

impl Isolation {
    /// 128 bits.
    const SECRET_LEN: usize = 16;
    /// The username every connection gives.
    const USERNAME: &'static str = "radicle";

    fn new() -> Self {
        let mut secret = [0; Self::SECRET_LEN];
        getrandom::fill(&mut secret).expect("failed get random bytes from the operating system");
        Self { secret }
    }

    /// The credentials for connections to `nid`: HMAC-SHA-256 of its node
    /// ID, under the node's secret, in hexadecimal.
    fn credentials(&self, nid: &NodeId) -> socks5::Credentials {
        use hmac::Mac as _;

        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&self.secret)
            .expect("HMAC takes a key of any length");
        mac.update(nid.as_ref());
        let password = mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        socks5::Credentials::new(Self::USERNAME, password)
            .expect("a fixed username and a 64-character password are within bounds")
    }
}

impl<D, S> Wire<D, S>
where
    D: service::Store,
    S: WriteStorage + 'static,
{
    pub fn new(
        service: Service<D, S>,
        worker: chan::Sender<Task>,
        secret_key: crypto::SigningKey,
        gate: Arc<dyn Gate>,
        resolvers: resolver::Resolvers,
        stopped: Stopped,
        shutdown: reactor::ShutdownFlag,
    ) -> Self {
        assert!(service.started().is_some(), "Service must be initialized");

        Self {
            service,
            worker,
            secret_key,
            metrics: Metrics::default(),
            actions: VecDeque::new(),
            inbound: RandomSet::default(),
            outbound: RandomMap::default(),
            listening: RandomMap::default(),
            peers: Peers(RandomMap::default()),
            tokens: Tokens::default(),
            gate,
            resolvers,
            resolving: HashMap::new(),
            next_resolution: 0,
            stopped,
            shutdown,
            outboxes: HashMap::new(),
            waiting: HashSet::new(),
            isolation: Isolation::new(),
        }
    }

    pub fn listen(&mut self, socket: Listener) {
        let token = self.tokens.advance();
        self.listening.insert(token, socket.local_addr());
        self.actions
            .push_back(Action::RegisterListener(token, socket));
    }

    fn disconnect(&mut self, token: Token, reason: DisconnectReason) -> Option<(NodeId, Link)> {
        match self.peers.entry(token) {
            Entry::Vacant(_) => {
                // Connecting peer with no session.
                log::debug!(target: "wire", token=token.0; "Disconnecting pending peer: {reason}");
                self.actions.push_back(Action::UnregisterTransport(token));

                // Check for attempted outbound connections. Unestablished inbound connections don't
                // have an NID yet.
                self.outbound
                    .values()
                    .find(|o| o.token == token)
                    .map(|o| (o.nid, Link::Outbound))
            }
            Entry::Occupied(mut e) => match e.get_mut() {
                Peer::Disconnecting { nid, link, .. } => {
                    log::debug!(target: "wire", token=token.0; "Peer is already disconnecting");

                    nid.map(|n| (n, *link))
                }
                Peer::Connected {
                    nid, streams, link, ..
                } => {
                    log::debug!(target: "wire", token=token.0; "Disconnecting peer: {reason}");
                    let nid = *nid;
                    let link = *link;

                    streams.shutdown();
                    e.insert(Peer::Disconnecting {
                        nid: Some(nid),
                        link,
                        reason,
                    });
                    self.actions.push_back(Action::UnregisterTransport(token));

                    Some((nid, link))
                }
            },
        }
    }

    fn worker_result(&mut self, task: TaskResult) {
        let nid = task.remote;
        let Some((fd, peer)) = self.peers.lookup_mut(&nid) else {
            log::debug!(target: "wire", "Peer {nid} not found; ignoring fetch result");
            return;
        };

        if let Peer::Connected { link, streams, .. } = peer {
            // Nb. It's possible that the stream would already be unregistered if we received an
            // early "close" from the remote. Otherwise, we unregister it here and send the "close"
            // ourselves.
            if let Some(s) = streams.unregister(&task.stream) {
                log::debug!(
                    target: "wire", "Stream {} of {} closing with {} byte(s) sent and {} byte(s) received",
                    task.stream, task.remote, s.sent_bytes, s.received_bytes
                );
                let frame = Frame::<service::Message>::control(
                    *link,
                    frame::Control::Close {
                        stream: task.stream,
                    },
                );
                self.actions
                    .push_back(Action::Send(fd, frame.encode_to_vec()));
            }
        } else {
            // If the peer disconnected, we still let the service know about the fetch result.
            // Otherwise the fetcher's `active` entry for this repo is never cleared, which blocks
            // the repository from being fetched from any node until the node restarts.
            log::debug!(target: "wire", "Peer {nid} is not connected; reporting fetch result anyway");
        };

        // Only call into the service if we initiated this fetch.
        match task.result {
            FetchResult::Initiator { rid, result } => {
                self.service.fetched(rid, nid, result);
            }
            FetchResult::Responder { rid, result } => {
                if let Some(rid) = rid {
                    if let Some(err) = result.err() {
                        log::info!(target: "wire", "Peer {nid} failed to fetch {rid} from us: {err}");
                    } else {
                        log::info!(target: "wire", "Peer {nid} fetched {rid} from us successfully");
                    }
                }
            }
        }
    }

    /// Opens the outbound connection `route` names, for `nid` at `addr`.
    fn connect(&mut self, nid: NodeId, addr: Address, route: Route) {
        if !matches!(route, Route::Connect { .. }) {
            let err = io::Error::other("a dial needs a resolved route");
            return self.dial_failed(nid, &addr, DialFailure::Local(err));
        }
        // Through a proxy, a gate that asks for it gets each remote node's
        // connections isolated from every other's.
        let credentials = self
            .gate
            .isolates_streams()
            .then(|| self.isolation.credentials(&nid));
        match dial(route, nid, self.secret_key.clone(), credentials)
            .and_then(Transport::<WireSession>::with_session)
        {
            Ok(transport) => {
                let token = self.tokens.advance();
                self.outbound.insert(
                    token,
                    Outbound {
                        token,
                        nid,
                        addr: (*addr).clone(),
                    },
                );
                log::debug!(target: "wire", "Registering outbound transport for {nid}..");
                self.actions
                    .push_back(reactor::Action::RegisterTransport(token, transport));
            }
            Err(err) => self.dial_failed(nid, &addr, DialFailure::Remote(err)),
        }
    }

    /// Fails the dial of `nid` at `addr`: only a remote failure is held
    /// against the peer.
    fn dial_failed(&mut self, nid: NodeId, addr: &Address, failure: DialFailure) {
        let reason = match failure {
            DialFailure::Local(err) => {
                logger::establish_connection(addr, &err);
                DisconnectReason::Local(Arc::new(err))
            }
            DialFailure::Remote(err) => {
                logger::establish_connection(addr, &err);
                DisconnectReason::Dial(Arc::new(err))
            }
        };
        self.service.disconnected(nid, Link::Outbound, &reason);
    }

    /// Resolves `host` on a thread of its own, through the gate, and dials
    /// `nid` at `addr` once the answer is back, or fails the dial at the
    /// deadline. The reactor never waits on a resolver.
    fn resolve(&mut self, nid: NodeId, addr: Address, host: String, port: u16) {
        let id = self.next_resolution;
        self.next_resolution += 1;
        let timeout = self.gate.resolve_timeout();
        let deadline = Instant::now().checked_add(timeout);
        let claim = Arc::new(resolver::Claim::default());
        let job = resolver::Job {
            id,
            host,
            port,
            deadline,
            claim: claim.clone(),
        };
        if self.resolvers.submit(job).is_err() {
            // Every resolver is busy and the queue is full: fail at once, as
            // this node's own failure.
            let err = io::Error::new(
                io::ErrorKind::WouldBlock,
                "too many names are being resolved",
            );
            return self.dial_failed(nid, &addr, DialFailure::Local(err));
        }
        self.resolving.insert(
            id,
            Resolving {
                nid,
                addr,
                deadline,
                claim,
            },
        );
        if deadline.is_some() {
            self.actions.push_back(reactor::Action::SetTimer(timeout));
        }
    }

    /// A resolution's answer, and when its lookup `finished`: the dial goes
    /// on to a checked address, or fails.
    ///
    /// An answer the reactor gets to after its dial's deadline fails it,
    /// however long the reactor took. Whose failure that is depends on when
    /// the lookup finished: one that answered in time, but waited for the
    /// reactor, is this node's; one that finished late, or failed, is the
    /// peer's.
    fn resolved(&mut self, id: u64, answers: io::Result<Vec<net::SocketAddr>>, finished: Instant) {
        // Expired, and failed already.
        let Some(Resolving {
            nid,
            addr,
            deadline,
            ..
        }) = self.resolving.remove(&id)
        else {
            return;
        };
        if let Some(deadline) = deadline
            && Instant::now() >= deadline
        {
            let failure = if answers.is_ok() && finished < deadline {
                DialFailure::Local(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "name resolution timed out: its answer came in time, \
                     but waited on this node past the deadline",
                ))
            } else {
                DialFailure::Remote(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "name resolution timed out",
                ))
            };
            return self.dial_failed(nid, &addr, failure);
        }
        match checked(&addr, answers, self.service.config(), self.gate.as_ref()) {
            Ok(route) => self.connect(nid, addr, route),
            Err(failure) => self.dial_failed(nid, &addr, failure),
        }
    }

    /// Fails the dials whose names haven't resolved by `now`, and asks to be
    /// woken again at the next deadline still ahead: a timer can fire before
    /// the deadline it was set for.
    ///
    /// A name no worker has taken is expired, so none will: this node's
    /// failure. One a worker is still resolving is the peer's: it is too
    /// slow. One whose lookup has finished has its answer on the way, and
    /// [`Wire::resolved`] judges it by when it finished.
    fn expire_resolutions(&mut self, now: Instant) {
        let expired = self
            .resolving
            .iter()
            .filter(|(_, r)| r.deadline.is_some_and(|deadline| deadline <= now))
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        for id in expired {
            let Some(resolving) = self.resolving.get(&id) else {
                continue;
            };
            let failure = if resolving.claim.expire() {
                // No worker was free before the deadline: the name was never
                // tried, and now no worker will try it.
                DialFailure::Local(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "no resolver was free before the dial's deadline",
                ))
            } else if resolving.claim.finished().is_some() {
                // Its lookup has finished: its answer, on its way, decides.
                continue;
            } else {
                // A worker is resolving the name, and it is too slow.
                DialFailure::Remote(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "name resolution timed out",
                ))
            };
            if let Some(Resolving { nid, addr, .. }) = self.resolving.remove(&id) {
                self.dial_failed(nid, &addr, failure);
            }
        }
        if let Some(next) = self
            .resolving
            .values()
            .filter(|r| r.claim.finished().is_none())
            .filter_map(|r| r.deadline)
            .min()
        {
            self.actions.push_back(reactor::Action::SetTimer(
                next.saturating_duration_since(now) + time::Duration::from_millis(1),
            ));
        }
    }

    fn flush(&mut self, remote: NodeId, stream: StreamId) {
        let Some((fd, peer)) = self.peers.lookup_mut(&remote) else {
            log::debug!(target: "wire", "Peer {remote} is not known; ignoring flush");
            return;
        };
        let Peer::Connected { streams, link, .. } = peer else {
            log::debug!(target: "wire", "Peer {remote} is not connected; ignoring flush");
            return;
        };
        let Some(s) = streams.get_mut(&stream) else {
            log::debug!(target: "wire", "Stream {stream} cannot be found; ignoring flush");
            return;
        };
        let metrics = self.metrics.peer(remote);
        let outbox = self.outboxes.entry(fd).or_default();

        let link = *link;
        let (frames, more) = take_within(&s.channels, outbox, |event| {
            match event {
                ChannelEvent::Data(data) => {
                    metrics.sent_git_bytes += data.len();
                    metrics.sent_bytes += data.len();
                    Frame::<service::Message>::git(stream, data)
                }
                ChannelEvent::Close => Frame::control(link, frame::Control::Close { stream }),
                ChannelEvent::Eof => Frame::control(link, frame::Control::Eof { stream }),
            }
            .encode_to_vec()
        });
        for frame in frames {
            self.actions.push_back(reactor::Action::Send(fd, frame));
        }
        // The rest waits in the stream's channel, which is bounded: its worker
        // waits once it is full. It is tried again soon.
        if more {
            if self.waiting.insert((remote, stream)) {
                log::trace!(target: "wire", "Stream {stream} to {remote} waits for its peer's write buffer");
            }
            self.actions
                .push_back(reactor::Action::SetTimer(STREAM_RETRY));
        } else {
            self.waiting.remove(&(remote, stream));
        }
    }

    /// Takes the frames the peer of `token` has sent, from its inbox, in order:
    /// a frame held for its worker first. A stream's frame whose worker's
    /// channel is full is held, and the peer's transport stops reading until
    /// it is delivered. Nothing here waits on a worker.
    ///
    /// Once a shutdown has been asked of the reactor, the frames left stay in
    /// the inbox: the reactor ends without them.
    fn take_frames(&mut self, token: Token) {
        // The streams open with every peer.
        let mut open = self
            .peers
            .0
            .values()
            .map(|peer| match peer {
                Peer::Connected { streams, .. } => streams.streams.len(),
                Peer::Disconnecting { .. } => 0,
            })
            .sum::<usize>();
        let Some(Peer::Connected {
            nid,
            inbox,
            streams,
            held,
            refused,
            link,
            ..
        }) = self.peers.get_mut(&token)
        else {
            return;
        };
        let nid = *nid;
        let link = *link;
        let metrics = self.metrics.peer(nid);
        let reading = self
            .outboxes
            .get(&token)
            .map(|outbox| outbox.reading.clone());

        // A frame that waited for its worker goes first.
        if let Some((stream, event)) = held.take()
            && let Some(event) = deliver(streams, stream, event)
        {
            *held = Some((stream, event));
            self.actions
                .push_back(reactor::Action::SetTimer(STREAM_RETRY));
            return;
        }

        loop {
            if self.shutdown.is_set() {
                break;
            }
            match inbox.deserialize_next() {
                Ok(Some(Frame {
                    data: FrameData::Control(frame::Control::Open { stream }),
                    ..
                })) => {
                    log::debug!(target: "wire", "Received `open` command for stream {stream} from {nid}");
                    metrics.streams_opened += 1;
                    metrics.received_fetch_requests += 1;
                    let limits = &self.service.config().limits;
                    let reader_limit = limits.fetch_pack_receive;
                    let fetch_timeout: time::Duration =
                        LocalDuration::from(limits.fetch_timeout).into();
                    let admitted = if streams.streams.len() >= MAX_PEER_STREAMS
                        || open >= MAX_STREAMS
                    {
                        log::debug!(target: "wire", "Refusing stream {stream} of {nid}: too many streams open");
                        None
                    } else {
                        match streams.register(
                            stream,
                            ChannelsConfig::new(fetch_timeout).with_reader_limit(reader_limit),
                        ) {
                            Some(channels) => {
                                let task = Task {
                                    fetch: FetchRequest::Responder {
                                        remote: nid,
                                        emitter: self.service.emitter(),
                                    },
                                    stream,
                                    channels,
                                };
                                match self.worker.try_send(task) {
                                    Ok(()) => {
                                        open += 1;
                                        Some(())
                                    }
                                    Err(e) => {
                                        log::warn!(
                                            target: "wire",
                                            "Worker pool failed to accept incoming fetch request: {e}"
                                        );
                                        // Its stream goes with it.
                                        if let Some(s) = streams.unregister(&stream) {
                                            s.channels.close();
                                        }
                                        None
                                    }
                                }
                            }
                            None => {
                                log::debug!(target: "wire", "Peer attempted to open already-open stream {stream}");
                                continue;
                            }
                        }
                    };
                    if admitted.is_none() {
                        // Refused: the peer is told, and one that keeps
                        // opening streams the node refuses is disconnected.
                        *refused += 1;
                        let frame = Frame::<service::Message>::control(
                            link,
                            frame::Control::Close { stream },
                        );
                        self.actions
                            .push_back(reactor::Action::Send(token, frame.encode_to_vec()));
                        if *refused > MAX_REFUSED_OPENS {
                            log::warn!(target: "wire", "Peer {nid} keeps opening streams the node refuses; disconnecting..");
                            self.disconnect(
                                token,
                                DisconnectReason::Session(session::Error::Misbehavior),
                            );
                            return;
                        }
                    }
                }
                Ok(Some(Frame {
                    data: FrameData::Control(frame::Control::Eof { stream }),
                    ..
                })) => {
                    log::debug!(target: "wire", "Received `end-of-file` on stream {stream} from {nid}");
                    if let Some(event) = deliver(streams, stream, ChannelEvent::Eof) {
                        *held = Some((stream, event));
                        break;
                    }
                }
                Ok(Some(Frame {
                    data: FrameData::Control(frame::Control::Close { stream }),
                    ..
                })) => {
                    log::debug!(target: "wire", "Received `close` command for stream {stream} from {nid}");

                    if let Some(s) = streams.unregister(&stream) {
                        log::debug!(
                            target: "wire",
                            "Stream {stream} of {nid} closed with {} byte(s) sent and {} byte(s) received",
                            s.sent_bytes, s.received_bytes
                        );
                        s.channels.close();
                    }
                }
                Ok(Some(Frame {
                    data: FrameData::Gossip(msg),
                    ..
                })) => {
                    metrics.received_gossip_messages += 1;
                    self.service.received_message(nid, msg);
                }
                Ok(Some(Frame {
                    stream,
                    data: FrameData::Git(data),
                    ..
                })) => {
                    // Counts as liveness: this peer is sending something
                    self.service.received_bytes(nid);

                    metrics.received_git_bytes += data.len();
                    if let Some(event) = deliver(streams, stream, ChannelEvent::Data(data)) {
                        *held = Some((stream, event));
                        break;
                    }
                }
                Ok(None) => {
                    // Buffer is empty, or message isn't complete.
                    break;
                }
                Err(e) => {
                    log::warn!(target: "wire", "Invalid gossip message from {nid}: {e}");

                    if !inbox.is_empty() {
                        log::debug!(target: "wire", "Dropping read buffer for {nid} with {} bytes", inbox.len());
                    }
                    self.disconnect(
                        token,
                        DisconnectReason::Session(session::Error::Misbehavior),
                    );
                    return;
                }
            }
        }
        // Held: the peer waits, and the frame is tried again soon. Otherwise
        // it is read again.
        let holding = held.is_some();
        if let Some(reading) = reading {
            reading.store(!holding, Ordering::Relaxed);
        }
        if holding {
            log::trace!(target: "wire", "Peer {nid} waits for a worker to take its stream's data");
            self.actions
                .push_back(reactor::Action::SetTimer(STREAM_RETRY));
        }
    }

    fn cleanup(&mut self, token: Token) {
        self.outboxes.remove(&token);
        if self.inbound.remove(&token) {
            log::debug!(target: "wire", token=token.0; "Cleaning up inbound peer state");
        } else if let Some(outbound) = self.outbound.remove(&token) {
            log::debug!(target: "wire", token=token.0; "Cleaning up outbound peer state");
            self.service.disconnected(
                outbound.nid,
                Link::Outbound,
                &DisconnectReason::connection(),
            );
        } else {
            log::debug!(target: "wire", token=token.0; "Tried to cleanup unknown peer");
        }
    }
}

/// Hands `event` to the worker of `stream`, without waiting: the event back
/// if its channel is full. One for a stream that is gone, or whose worker is,
/// is dropped.
fn deliver(streams: &mut Streams, stream: StreamId, event: ChannelEvent) -> Option<ChannelEvent> {
    let Some(s) = streams.get_mut(&stream) else {
        log::debug!(target: "wire", "Ignoring frame on closed or unknown stream {stream}");
        return None;
    };
    match s.channels.try_send(event) {
        Ok(()) => None,
        Err(TrySend::Full(event)) => Some(event),
        Err(TrySend::Disconnected) => {
            log::debug!(target: "wire", "Worker of stream {stream} is disconnected; dropping its frame");
            None
        }
    }
}

/// A peer's transport write buffer, as the wire sees it: what the transport
/// holds, and what was queued to it since the reactor last applied the
/// actions, which isn't in the buffer yet.
struct Outbox {
    buffered: Arc<AtomicUsize>,
    queued: usize,
    /// Whether the transport reads from the peer ([`Transport::reading`]).
    reading: Arc<AtomicBool>,
}

impl Default for Outbox {
    fn default() -> Self {
        Self {
            buffered: Arc::default(),
            queued: 0,
            reading: Arc::new(AtomicBool::new(true)),
        }
    }
}

impl Outbox {
    fn holds(&self) -> usize {
        self.buffered
            .load(Ordering::Relaxed)
            .saturating_add(self.queued)
    }
}

/// The events waiting on a worker's `channels`, taken while the peer's
/// `outbox`, with those taken, holds less than [`STREAM_BUFFER_LIMIT`], each
/// encoded as a frame by `encode`; and whether any are left. What is taken
/// counts as queued to it, framing included.
fn take_within(
    channels: &Channels,
    outbox: &mut Outbox,
    mut encode: impl FnMut(ChannelEvent) -> Vec<u8>,
) -> (Vec<Vec<u8>>, bool) {
    let mut taken = Vec::new();
    while outbox.holds() < STREAM_BUFFER_LIMIT {
        let Some(event) = channels.try_iter().next() else {
            return (taken, false);
        };
        let frame = encode(event);
        outbox.queued = outbox.queued.saturating_add(frame.len());
        taken.push(frame);
    }
    (taken, !channels.is_empty())
}

impl<D, S> reactor::ReactionHandler for Wire<D, S>
where
    D: service::Store + Send,
    S: WriteStorage + Send + 'static,
{
    type Listener = Listener;
    type Transport = Transport<WireSession>;

    fn tick(&mut self) {
        self.metrics.open_channels = self
            .peers
            .iter()
            .filter_map(|p| {
                if let Peer::Connected { streams, .. } = p {
                    Some(streams.streams.len())
                } else {
                    None
                }
            })
            .sum();
        self.metrics.worker_queue_size = self.worker.len();

        // The reactor has applied every action since the last tick: what was
        // queued is in the peers' buffers now. The streams that waited for
        // them try again.
        for outbox in self.outboxes.values_mut() {
            outbox.queued = 0;
        }
        for (remote, stream) in std::mem::take(&mut self.waiting) {
            self.flush(remote, stream);
        }
        // So do the frames that waited for their worker.
        let holding = self
            .peers
            .0
            .iter()
            .filter(|(_, peer)| matches!(peer, Peer::Connected { held: Some(_), .. }))
            .map(|(token, _)| *token)
            .collect::<Vec<_>>();
        for token in holding {
            self.take_frames(token);
        }

        self.service.tick(LocalTime::now(), &self.metrics);
    }

    fn has_committed_actions(&self) -> bool {
        // Each queued action comes of an outbox item already taken, or of an event, frame or
        // command already handled.
        !self.actions.is_empty()
    }

    fn stopped(&mut self) -> bool {
        if !self.service.is_stopped() {
            return false;
        }
        if let Some(error) = self.service.take_fatal() {
            log::error!(target: "wire", "Stopping the node: {error}");
            self.stopped
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_or_insert(error);
        }
        true
    }

    fn timer_reacted(&mut self) {
        self.expire_resolutions(Instant::now());
        self.service.wake();
    }

    fn listener_reacted(
        &mut self,
        _: Token, // Note that this is the token of the listener socket.
        event: io::Result<(TcpStream, std::net::SocketAddr)>,
        _: Instant,
    ) {
        match event {
            Ok((connection, peer)) => {
                let remote = NetAddr::from(peer);
                let InetHost::Ip(ip) = remote.host else {
                    log::debug!(target: "wire", "Unexpected host type for inbound connection {remote}; dropping..");
                    drop(connection);

                    return;
                };
                log::debug!(target: "wire", "Inbound connection from {remote}..");

                // If the service doesn't want to accept this connection,
                // we drop the connection here, which disconnects the socket.
                if !self.service.accepted(ip) {
                    log::debug!(target: "wire", "Rejecting inbound connection from {ip}..");
                    drop(connection);

                    return;
                }

                let session = accept(remote.clone().into(), connection, self.secret_key.clone());
                let transport = match Transport::with_session(session) {
                    Ok(transport) => transport,
                    Err(err) => {
                        log::warn!(target: "wire", "Failed to create transport for accepted connection: {err}");
                        return;
                    }
                };

                let token = self.tokens.advance();
                log::debug!(target: "wire", token=token.0; "Accepted inbound connection from {remote}..");

                self.inbound.insert(token);
                self.actions
                    .push_back(reactor::Action::RegisterTransport(token, transport))
            }
            Err(err) => {
                log::error!(target: "wire", "Error listening for inbound connections: {err}");
            }
        }
    }

    fn listener_registered(&mut self, token: Token, _listener: &Self::Listener) {
        if let Some(local_addr) = self.listening.remove(&token) {
            self.service.listening(local_addr);
        }
    }

    fn transport_registered(&mut self, token: Token, transport: &Self::Transport) {
        self.outboxes.insert(
            token,
            Outbox {
                buffered: transport.buffered(),
                queued: 0,
                reading: transport.reading(),
            },
        );
        if let Some(outbound) = self.outbound.get(&token) {
            log::debug!(target: "wire", token=token.0; "Outbound peer resource registered for {}", outbound.nid);
        } else if self.inbound.contains(&token) {
            log::debug!(target: "wire", token=token.0; "Inbound peer resource registered");
        } else {
            log::debug!(target: "wire", token=token.0; "Unknown peer registered");
        }
    }

    fn transport_reacted(&mut self, token: Token, event: SessionEvent<WireSession>, _: Instant) {
        match event {
            SessionEvent::Established(ProtocolArtifact { state, session }) => {
                // SAFETY: With the NoiseXK protocol, there is always a remote static key.
                let nid: NodeId = NodeId::from(*state.remote_static_key.unwrap().public_key());
                // Make sure we don't try to connect to ourselves by mistake.
                if &nid == self.secret_key.public_key() {
                    log::warn!(target: "wire", "Self-connection detected, disconnecting..");
                    self.disconnect(token, DisconnectReason::SelfConnection);

                    return;
                }

                let established_addr: NetAddr<HostName> = session.state;
                let (addr, link) = if self.inbound.remove(&token) {
                    self.metrics.peer(nid).inbound_connection_attempts += 1;
                    (established_addr, Link::Inbound)
                } else if let Some(peer) = self.outbound.remove(&token) {
                    assert_eq!(nid, peer.nid);
                    (peer.addr, Link::Outbound)
                } else {
                    log::debug!(target: "wire", token=token.0; "Session for {nid} not found");
                    return;
                };
                log::debug!(
                    target: "wire", token=token.0, direction:display=link; "Session established with {nid}"
                );

                // Connections to close.
                let mut disconnect = Vec::new();

                // Handle conflicting connections.
                // This is typical when users have mutually configured their nodes to connect to
                // each other on startup. We handle this by deterministically choosing one node
                // whose outbound connection is the one that is kept. The other connections are
                // dropped.
                {
                    // Having precedence means that our outbound connection will win over
                    // the other node's outbound connection.
                    enum Precedence {
                        Ours,
                        Theirs,
                    }

                    use Link::*;
                    use Precedence::*;

                    // Whether we have precedence in case of conflicting connections.
                    let precedence = if NodeId::from(*self.secret_key.public_key()) > nid {
                        Ours
                    } else {
                        Theirs
                    };

                    // Active sessions with the same NID but a different token are conflicting.
                    let peers = self.peers.active().filter_map(|(c_id, d, link)| {
                        (*d == nid && c_id != token).then_some((c_id, link))
                    });

                    // Outbound connection attempts with the same remote key but a different file
                    // descriptor are conflicting.
                    let outbound = self.outbound.iter().filter_map(|(c_id, other)| {
                        (other.nid == nid && *c_id != token).then_some((*c_id, Outbound))
                    });

                    for (c_token, c_link) in peers.chain(outbound) {
                        // If we have precedence, the inbound connection is closed.
                        // In the case where both connections are inbound or outbound,
                        // we close the newer connection, ie. the one with the higher
                        // token.
                        let close = match (link, c_link, &precedence) {
                            (Inbound, Outbound, Ours) => token,
                            (Inbound, Outbound, Theirs) => c_token,
                            (Outbound, Inbound, Ours) => c_token,
                            (Outbound, Inbound, Theirs) => token,
                            (Inbound, Inbound, _) => token.max(c_token),
                            (Outbound, Outbound, _) => token.max(c_token),
                        };

                        log::trace!(
                            target: "wire", "Established session with token {} conflicts with existing session with token {} for {nid}. Disconnecting session with token {}.", token.0, c_token.0, close.0
                        );
                        disconnect.push(close);
                    }
                }
                for id in &disconnect {
                    log::info!(
                        target: "wire", token=token.0; "Closing conflicting session with {nid}.."
                    );
                    // Disconnect and return the associated NID of the peer, if available.
                    if let Some((nid, link)) = self.disconnect(*id, DisconnectReason::Conflict) {
                        // We disconnect the session eagerly because otherwise we will get the new
                        // `connected` event before the `disconnect`, resulting in a duplicate
                        // connection.
                        self.service
                            .disconnected(nid, link, &DisconnectReason::Conflict);
                    }
                }
                if !disconnect.contains(&token) {
                    self.peers
                        .insert(token, Peer::connected(nid, addr.clone(), link));
                    self.service.connected(nid, addr.into(), link);
                }
            }
            SessionEvent::Data(data) => {
                if let Some(Peer::Connected { nid, inbox, .. }) = self.peers.get_mut(&token) {
                    let metrics = self.metrics.peer(*nid);
                    metrics.received_bytes += data.len();

                    if inbox.input(&data).is_err() {
                        log::warn!(target: "wire", "Maximum inbox size ({MAX_INBOX_SIZE}) reached for peer {nid}");
                        log::warn!(target: "wire", "Unable to process messages fast enough for peer {nid}; disconnecting..");
                        self.disconnect(
                            token,
                            DisconnectReason::Session(session::Error::Misbehavior),
                        );

                        return;
                    }
                    self.take_frames(token);
                } else {
                    log::debug!(target: "wire", token=token.0; "Dropping message from unconnected peer");
                }
            }
            SessionEvent::Terminated(err) => {
                self.disconnect(token, DisconnectReason::Connection(Arc::new(err)));
            }
        }
    }

    fn handle_command(&mut self, cmd: Control) {
        match cmd {
            Control::User(cmd) => self.service.command(cmd),
            Control::Worker(result) => self.worker_result(result),
            Control::Flush { remote, stream } => self.flush(remote, stream),
            Control::Resolved {
                id,
                answers,
                finished,
            } => self.resolved(id, answers, finished),
        }
    }

    fn handle_error(&mut self, err: reactor::Error<Listener, Transport<WireSession>>) {
        match err {
            reactor::Error::Poll(err) | reactor::Error::Registration(err) => {
                // TODO: This should be a fatal error, there's nothing we can do here.
                log::error!(target: "wire", "Can't poll connections: {err}");
            }
            reactor::Error::ListenerDisconnect(token, _) => {
                // TODO: This should be a fatal error, there's nothing we can do here.
                log::error!(target: "wire", token=token.0; "Listener disconnected");
            }
            reactor::Error::TransportDisconnect(token, transport) => {
                log::trace!(target: "wire", token=token.0; "Peer disconnected");

                // We're dropping the TCP connection here.
                drop(transport);

                // The peer transport is already disconnected and removed from the reactor;
                // therefore there is no need to initiate a disconnection. We simply remove
                // the peer from the map.
                self.outboxes.remove(&token);
                match self.peers.remove(&token) {
                    Some(mut peer) => {
                        if let Peer::Connected { streams, .. } = &mut peer {
                            streams.shutdown();
                        }

                        if let Some(id) = peer.id() {
                            self.service.disconnected(
                                *id,
                                peer.link(),
                                &DisconnectReason::connection(),
                            );
                        } else {
                            log::debug!(target: "wire", "Inbound disconnection before handshake; ignoring..")
                        }
                    }
                    None => self.cleanup(token),
                }
            }
        }
    }

    fn handover_listener(&mut self, token: Token, _listener: Self::Listener) {
        log::warn!(target: "wire", token=token.0; "Listener handover is not supported");
    }

    fn handover_transport(&mut self, token: Token, transport: Self::Transport) {
        match self.peers.entry(token) {
            Entry::Occupied(e) => {
                match e.get() {
                    Peer::Disconnecting {
                        nid, reason, link, ..
                    } => {
                        log::debug!(target: "wire", token=token.0; "Transport handover for disconnecting peer");

                        // Disconnect TCP stream.
                        drop(transport);

                        // If there is no NID, the service is not aware of the peer.
                        if let Some(nid) = nid {
                            // In the case of a conflicting connection, there will be two resources
                            // for the peer. However, at the service level, there is only one, and
                            // it is identified by NID.
                            //
                            // Therefore, we specify which of the connections we're closing by
                            // passing the `link`.
                            self.service.disconnected(*nid, *link, reason);
                        }
                        e.remove();
                    }
                    Peer::Connected { nid, .. } => {
                        panic!(
                            "Wire::handover_transport: Unexpected handover of connected peer {nid} with token {}",
                            token.0
                        );
                    }
                }
            }
            Entry::Vacant(_) => self.cleanup(token),
        }
    }
}

impl<D, S> Iterator for Wire<D, S>
where
    D: service::Store,
    S: WriteStorage + 'static,
{
    type Item = Action;

    fn next(&mut self) -> Option<Self::Item> {
        // Once a shutdown has been asked of the reactor, nothing more is taken from the
        // service's outbox: no write, dial or fetch starts after it, and the reactor ends
        // without them. An item taken before it is applied whole: every action it queued is
        // still handed back (see `has_committed_actions`), so that a fetch's task never
        // reaches the workers without its stream's `Open`.
        while !self.shutdown.is_set() {
            let Some(ev) = self.service.next() else {
                break;
            };
            match ev {
                Io::Write(node_id, msgs) => {
                    let (fd, link) = match self.peers.lookup(&node_id) {
                        Some((fd, Peer::Connected { link, .. })) => (fd, *link),
                        Some((_, peer)) => {
                            // If the peer is disconnected by the wire protocol, the service may
                            // not be aware of this yet, and may continue to write messages to it.
                            log::debug!(target: "wire", "Dropping {} message(s) to {node_id} ({peer:?})", msgs.len());
                            continue;
                        }
                        None => {
                            log::debug!(target: "wire", "Dropping {} message(s) to {node_id}: unknown peer", msgs.len());
                            continue;
                        }
                    };
                    log::trace!(
                        target: "wire", "Writing {} message(s) to {}", msgs.len(), node_id
                    );
                    let mut data = Vec::new();
                    let metrics = self.metrics.peer(node_id);
                    metrics.sent_gossip_messages += msgs.len();

                    for msg in msgs {
                        Frame::gossip(link, msg).encode(&mut data);
                    }
                    metrics.sent_bytes += data.len();

                    self.actions.push_back(reactor::Action::Send(fd, data));
                }
                Io::Connect(node_id, addr) => {
                    if self.peers.connected().any(|(_, id)| id == &node_id) {
                        log::debug!(
                            target: "wire",
                            "Attempt to connect to already connected peer {node_id}"
                        );
                        // FIXME: The problem here is the session will stay in "initial" state,
                        // because it can't transition to attempted.
                        continue;
                    }
                    self.service.attempted(node_id, addr.clone());
                    self.metrics.peer(node_id).outbound_connection_attempts += 1;

                    match route(&addr, self.service.config(), self.gate.as_ref()) {
                        Ok(Route::Resolve { host, port }) => {
                            self.resolve(node_id, addr, host, port)
                        }
                        Ok(route) => self.connect(node_id, addr, route),
                        // The node's own policy, or its configuration, refused
                        // the address: no socket was opened.
                        Err(err) => self.dial_failed(node_id, &addr, DialFailure::Local(err)),
                    }
                }
                Io::Disconnect(nid, reason) => {
                    if let Some((id, Peer::Connected { .. })) = self.peers.lookup(&nid) {
                        if let Some((nid, _)) = self.disconnect(id, reason) {
                            self.metrics.peer(nid).disconnects += 1;
                        }
                    } else {
                        log::debug!(target: "wire", "Peer {nid} is not connected: ignoring disconnect");
                    }
                }
                Io::Wakeup(d) => {
                    self.actions.push_back(reactor::Action::SetTimer(d.into()));
                }
                Io::Fetch {
                    rid,
                    remote,
                    reader_limit,
                    refs_at,
                    config,
                } => {
                    log::trace!(target: "wire", "Processing fetch for {rid} from {remote}..");

                    let Some((fd, Peer::Connected { link, streams, .. })) =
                        self.peers.lookup_mut(&remote)
                    else {
                        // Nb. It's possible that a peer is disconnected while an `Io::Fetch`
                        // is in the service's i/o buffer. Since the service may not purge the
                        // buffer on disconnect, we drop fetches that don't have a connected peer.
                        // We must still report the failure so the fetcher clears its `active`
                        // entry; otherwise the repository can no longer be fetched from any node.
                        log::debug!(target: "wire", "Peer {remote} is not connected: dropping fetch");
                        self.service.fetched(
                            rid,
                            remote,
                            Err(protocol::worker::FetchError::Io(io::Error::new(
                                io::ErrorKind::NotConnected,
                                "peer disconnected before fetch could start",
                            ))),
                        );
                        continue;
                    };
                    let (stream, channels) = streams.open(
                        ChannelsConfig::new(config.timeout()).with_reader_limit(reader_limit),
                    );

                    log::debug!(target: "wire", "Opened new stream with id {stream} for {rid} and remote {remote}");

                    let link = *link;
                    let task = Task {
                        fetch: FetchRequest::Initiator {
                            rid,
                            remote,
                            refs_at,
                            config: config.fetch_config(),
                        },
                        stream,
                        channels,
                    };

                    if !self.worker.is_empty() {
                        log::warn!(
                            target: "wire",
                            "Worker pool is busy: {} tasks pending, fetch requests may be delayed", self.worker.len()
                        );
                    }
                    if let Err(e) = self.worker.try_send(task) {
                        log::warn!(
                            target: "wire",
                            "Worker pool failed to accept outgoing fetch request: {e}"
                        );
                        // No worker owns the stream: it is closed, the peer never hears of
                        // it, and the fetch fails, so that the service clears it and answers
                        // its callers.
                        if let Some(s) = streams.unregister(&stream) {
                            s.channels.close();
                        }
                        self.service.fetched(
                            rid,
                            remote,
                            Err(protocol::worker::FetchError::Io(io::Error::other(format!(
                                "the worker pool didn't take the fetch: {e}"
                            )))),
                        );
                        continue;
                    }
                    let metrics = self.metrics.peer(remote);
                    metrics.streams_opened += 1;
                    metrics.sent_fetch_requests += 1;

                    self.actions.push_back(Action::Send(
                        fd,
                        Frame::<service::Message>::control(link, frame::Control::Open { stream })
                            .encode_to_vec(),
                    ));
                }
            }
        }
        self.actions.pop_front()
    }
}

/// How to reach a peer address.
#[derive(Debug, PartialEq, Eq)]
enum Route {
    /// Open a connection to `connect`. Through a proxy, ask it for `socks`.
    Connect {
        connect: net::SocketAddr,
        socks: Option<NetAddr<HostName>>,
    },
    /// Resolve `host` first, off the reactor ([`checked`] then routes the answer).
    Resolve { host: String, port: u16 },
}

/// The refusal of an address the gate doesn't allow.
fn refused(addr: impl std::fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{addr} is refused by the address policy"),
    )
}

/// How to reach `target`, given the node's configuration and its gate:
/// - an IP address is checked, then dialled, directly or through the proxy as
///   that IP address;
/// - a DNS name is resolved first, whether or not there is a proxy, so that
///   every address it resolves to is checked ([`checked`]). Only a gate that
///   lets the proxy resolve names ([`Gate::proxy_resolves_names`], as
///   [`radicle::node::dial::Open`] does) hands it the name instead;
/// - an onion or I2P name goes to the proxy its address family is configured
///   with, as the name, on a path of its own.
fn route(target: &Address, config: &radicle::node::Config, gate: &dyn Gate) -> io::Result<Route> {
    #[cfg(any(feature = "i2p", feature = "tor"))]
    fn proxy_or_forward<H: std::fmt::Display>(
        config: &AddressConfig,
        global_proxy: Option<net::SocketAddr>,
        host: HostName,
        name: H,
        port: u16,
    ) -> io::Result<Route> {
        match config {
            // In proxy mode, simply use the configured proxy address.
            // This takes precedence over any global proxy.
            AddressConfig::Proxy { address } => Ok(Route::Connect {
                connect: *address,
                socks: Some(NetAddr::new(host, port)),
            }),
            // In "forward" mode, if a global proxy is set, we use that; otherwise,
            // we treat the address as a regular DNS name.
            AddressConfig::Forward => Ok(match global_proxy {
                Some(proxy) => Route::Connect {
                    connect: proxy,
                    socks: Some(NetAddr::new(host, port)),
                },
                None => Route::Resolve {
                    host: name.to_string(),
                    port,
                },
            }),
            // If address type support isn't configured, refuse to connect.
            AddressConfig::Drop => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no configuration found for address type",
            )),
        }
    }

    let port = target.port;
    match &target.host {
        HostName::Ip(ip) => {
            let addr = net::SocketAddr::new(*ip, port);
            if !gate.allows(target, &addr) {
                return Err(refused(addr));
            }
            Ok(through(addr, config.proxy))
        }
        HostName::Dns(name) => match config.proxy {
            Some(proxy) if gate.proxy_resolves_names() => Ok(Route::Connect {
                connect: proxy,
                socks: Some(NetAddr::new(HostName::Dns(name.clone()), port)),
            }),
            _ => Ok(Route::Resolve {
                host: name.clone(),
                port,
            }),
        },
        // For onion addresses, handle with care.
        #[cfg(feature = "tor")]
        host @ HostName::Tor(onion) => {
            proxy_or_forward(&config.onion, config.proxy, host.clone(), onion, port)
        }
        #[cfg(feature = "i2p")]
        host @ HostName::I2p(i2p) => {
            proxy_or_forward(&config.i2p, config.proxy, host.clone(), i2p, port)
        }
        #[allow(unreachable_patterns)]
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported remote address type",
        )),
    }
}

/// The route to a checked IP address: directly, or through `proxy` as that
/// IP address, never as a name.
fn through(addr: net::SocketAddr, proxy: Option<net::SocketAddr>) -> Route {
    match proxy {
        Some(proxy) => Route::Connect {
            connect: proxy,
            socks: Some(NetAddr::new(HostName::Ip(addr.ip()), addr.port())),
        },
        None => Route::Connect {
            connect: addr,
            socks: None,
        },
    }
}

/// The route for `target` once its name has resolved to `answers`: the first
/// address the gate allows. A failed lookup, an empty answer or one whose
/// every address is refused fails the dial; the name is never handed to a
/// proxy instead.
fn checked(
    target: &Address,
    answers: io::Result<Vec<net::SocketAddr>>,
    config: &radicle::node::Config,
    gate: &dyn Gate,
) -> Result<Route, DialFailure> {
    // A name that doesn't resolve is the peer's.
    let answers = answers.map_err(DialFailure::Remote)?;
    if answers.is_empty() {
        return Err(DialFailure::Remote(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("{target} resolved to no address"),
        )));
    }
    // One whose every address the node's policy refuses is the node's.
    let addr = answers
        .into_iter()
        .find(|addr| gate.allows(target, addr))
        .ok_or_else(|| {
            DialFailure::Local(refused(format!("every address {target} resolved to")))
        })?;

    Ok(match &target.host {
        HostName::Dns(_) => through(addr, config.proxy),
        // An onion or I2P name forwarded without a proxy, as the node always
        // has: to the address its name resolves to, which a forwarder there
        // is asked for the name.
        host => Route::Connect {
            connect: addr,
            socks: Some(NetAddr::new(host.clone(), target.port)),
        },
    })
}

/// Establish a new outgoing connection, along `route`, which must be a
/// [`Route::Connect`]. Through a proxy, it authenticates with `credentials`,
/// if there are any, and with no authentication otherwise.
fn dial(
    route: Route,
    remote_id: crypto::PublicKey,
    signer: crypto::SigningKey,
    credentials: Option<socks5::Credentials>,
) -> io::Result<WireSession> {
    let Route::Connect { connect, socks } = route else {
        return Err(io::Error::other("a dial needs a resolved route"));
    };
    // TODO: Nicer error.
    let remote_id = crypto::VerifyingKey::try_from(&remote_id)
        .map_err(|source| io::Error::new(io::ErrorKind::InvalidInput, source.to_string()))?;

    // NOTE: Previously, here was a note about setting the timeout for connecting
    // to DEFAULT_DIAL_TIMEOUT, for which we have not figured out a way yet.
    // Generally, we should understand what happens if the following call to
    // `connect` fails. How do we learn about it? Where's the leak?

    let connection = TcpStream::connect(connect)?;

    // Through a proxy, the session asks it for `socks`; otherwise it talks to
    // the peer directly.
    let socks = match socks {
        Some(socks) => socks5::Socks5::through(socks, credentials),
        None => socks5::Socks5::direct(NetAddr::new(HostName::Ip(connect.ip()), connect.port())),
    };

    Ok(session(socks, Some(remote_id), connection, signer))
}

/// Accept a new connection.
pub fn accept(
    remote_addr: NetAddr<HostName>,
    connection: TcpStream,
    secret_key: crypto::SigningKey,
) -> WireSession {
    session(
        socks5::Socks5::direct(remote_addr),
        None,
        connection,
        secret_key,
    )
}

/// Create a new [`WireSession`], with `socks` as its SOCKS5 handshake, or
/// none.
fn session(
    socks: socks5::Socks5,
    remote_id: Option<crypto::VerifyingKey>,
    connection: TcpStream,
    secret_key: crypto::SigningKey,
) -> WireSession {
    if let Err(e) = connection.set_nodelay(true) {
        log::warn!(target: "wire", "Unable to set TCP_NODELAY on socket {connection:?}: {e}");
    }

    let connection = std::net::TcpStream::from(connection);

    if let Err(e) = connection.set_read_timeout(Some(DEFAULT_CONNECTION_TIMEOUT)) {
        log::warn!(target: "wire", "Unable to set TCP read timeout on socket {connection:?}: {e}");
    }

    if let Err(e) = connection.set_write_timeout(Some(DEFAULT_CONNECTION_TIMEOUT)) {
        log::warn!(target: "wire", "Unable to set TCP write timeout on socket {connection:?}: {e}");
    }

    #[cfg(feature = "socket2")]
    {
        let connection = socket2::SockRef::from(&connection);

        let ka = socket2::TcpKeepalive::new().with_time(time::Duration::from_secs(30));

        #[cfg(any(
            target_os = "android",
            target_os = "dragonfly",
            target_os = "freebsd",
            target_os = "fuchsia",
            target_os = "illumos",
            target_os = "ios",
            target_os = "visionos",
            target_os = "linux",
            target_os = "macos",
            target_os = "netbsd",
            target_os = "tvos",
            target_os = "watchos",
            target_os = "windows",
            target_os = "cygwin",
        ))]
        let ka = ka.with_interval(time::Duration::from_secs(10));

        #[cfg(any(
            target_os = "android",
            target_os = "dragonfly",
            target_os = "freebsd",
            target_os = "fuchsia",
            target_os = "illumos",
            target_os = "ios",
            target_os = "visionos",
            target_os = "linux",
            target_os = "macos",
            target_os = "netbsd",
            target_os = "tvos",
            target_os = "watchos",
            target_os = "cygwin",
        ))]
        let ka = ka.with_retries(3);

        if let Err(e) = connection.set_tcp_keepalive(&ka) {
            log::warn!(target: "wire", "Failed to set TCP_KEEPALIVE on socket {connection:?}: {e}");
        }
    }

    #[cfg(not(feature = "socket2"))]
    log::debug!(target: "wire", "Not attempting to set TCP_KEEPALIVE on socket {connection:?}");

    let connection = TcpStream::from_std(connection);

    let proxy = Socks5Session::new(connection, socks);

    let mut random = [0; 32];
    getrandom::fill(&mut random).expect("failed get random bytes from the operating system");

    let noise = {
        let keyset = Keyset {
            e: crypto::SigningKey::from_seed(crypto::Seed::new(random)),
            s: Some(secret_key),
            re: None,
            rs: remote_id,
        };

        NoiseState::initialize::<{ Sha256::OUTPUT_LEN }>(NOISE_XK, remote_id.is_some(), &[], keyset)
    };

    WireSession::new(proxy, noise)
}

mod logger {
    use radicle::node::Address;

    pub fn establish_connection(addr: &Address, err: &std::io::Error) {
        use std::io::ErrorKind::*;
        match err.kind() {
            ConnectionRefused | ConnectionReset | HostUnreachable | ConnectionAborted
            | NotConnected => {
                log::info!(target: "wire", "Could not establish connection to {addr}: {err}")
            }
            _ => log::warn!(target: "wire", "Failed to establish connection to {addr}: {err}"),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use protocol::service::ServiceState as _;
    use protocol::service::{Message, ZeroBytes};
    use radicle::assert_matches;
    use radicle::identity::RepoId;
    use radicle::node;
    use radicle::test::arbitrary;
    use radicle::test::storage::MockStorage;

    use crate::wire;
    use crate::wire::varint;

    /// A gate that allows only `allowed`, and answers every name with
    /// `answers`.
    #[derive(Debug, Default)]
    struct Fixed {
        allowed: Vec<net::IpAddr>,
        answers: Vec<net::SocketAddr>,
        proxy_resolves_names: bool,
    }

    impl Gate for Fixed {
        fn allows(&self, _target: &Address, addr: &net::SocketAddr) -> bool {
            self.allowed.contains(&addr.ip())
        }

        fn resolve(&self, _host: &str, _port: u16) -> io::Result<Vec<net::SocketAddr>> {
            Ok(self.answers.clone())
        }

        fn proxy_resolves_names(&self) -> bool {
            self.proxy_resolves_names
        }
    }

    const ALLOWED: [u8; 4] = [203, 0, 113, 7];
    const REFUSED: [u8; 4] = [10, 0, 0, 7];
    const PROXY: ([u8; 4], u16) = ([127, 0, 0, 1], 9150);

    fn gate() -> Fixed {
        Fixed {
            allowed: vec![ALLOWED.into()],
            ..Fixed::default()
        }
    }

    fn config(proxy: bool) -> radicle::node::Config {
        let mut config = radicle::node::Config::test(node::Alias::new("dial"));
        if proxy {
            config.proxy = Some(PROXY.into());
            config.onion = AddressConfig::Proxy {
                address: PROXY.into(),
            };
        }
        config
    }

    fn address(s: &str) -> Address {
        s.parse().unwrap()
    }

    fn ip(addr: [u8; 4], port: u16) -> NetAddr<HostName> {
        NetAddr::new(HostName::Ip(addr.into()), port)
    }

    #[test]
    fn an_ip_address_is_checked_then_dialled() {
        let target = address("203.0.113.7:8776");
        assert_eq!(
            route(&target, &config(false), &gate()).unwrap(),
            Route::Connect {
                connect: (ALLOWED, 8776).into(),
                socks: None
            }
        );
        // Through the proxy, as that address.
        assert_eq!(
            route(&target, &config(true), &gate()).unwrap(),
            Route::Connect {
                connect: PROXY.into(),
                socks: Some(ip(ALLOWED, 8776)),
            }
        );
        let refused = route(&address("10.0.0.7:8776"), &config(true), &gate()).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn a_name_is_resolved_first_with_or_without_a_proxy() {
        let target = address("seed.example:8776");
        for proxy in [false, true] {
            assert_eq!(
                route(&target, &config(proxy), &gate()).unwrap(),
                Route::Resolve {
                    host: "seed.example".to_owned(),
                    port: 8776
                }
            );
        }
        // Only a gate that lets the proxy resolve names hands it the name, as
        // the node always did.
        let open = Fixed {
            proxy_resolves_names: true,
            ..gate()
        };
        assert_eq!(
            route(&target, &config(true), &open).unwrap(),
            Route::Connect {
                connect: PROXY.into(),
                socks: Some(NetAddr::new(HostName::Dns("seed.example".to_owned()), 8776)),
            }
        );
        assert_eq!(
            route(&target, &config(false), &open).unwrap(),
            Route::Resolve {
                host: "seed.example".to_owned(),
                port: 8776
            }
        );
    }

    #[test]
    fn a_resolved_name_goes_to_the_first_allowed_address_never_as_the_name() {
        let target = address("seed.example:8776");
        let answers = || Ok(vec![(REFUSED, 8776).into(), (ALLOWED, 8776).into()]);
        assert_eq!(
            checked(&target, answers(), &config(false), &gate()).unwrap(),
            Route::Connect {
                connect: (ALLOWED, 8776).into(),
                socks: None
            }
        );
        assert_eq!(
            checked(&target, answers(), &config(true), &gate()).unwrap(),
            Route::Connect {
                connect: PROXY.into(),
                socks: Some(ip(ALLOWED, 8776)),
            }
        );
    }

    #[test]
    fn a_failed_empty_or_refused_answer_fails_the_dial() {
        let target = address("seed.example:8776");
        for proxy in [false, true] {
            let config = config(proxy);
            let failed = checked(
                &target,
                Err(io::ErrorKind::NotFound.into()),
                &config,
                &gate(),
            );
            // A name that doesn't resolve, or resolves to nothing, is the
            // peer's; an answer the policy refuses is this node's.
            assert_matches!(
                failed,
                Err(DialFailure::Remote(e)) if e.kind() == io::ErrorKind::NotFound
            );
            let empty = checked(&target, Ok(vec![]), &config, &gate());
            assert_matches!(
                empty,
                Err(DialFailure::Remote(e)) if e.kind() == io::ErrorKind::AddrNotAvailable
            );
            let refused = checked(&target, Ok(vec![(REFUSED, 8776).into()]), &config, &gate());
            assert_matches!(
                refused,
                Err(DialFailure::Local(e)) if e.kind() == io::ErrorKind::PermissionDenied
            );
        }
    }

    // Security R-12, part 4: each remote node gets SOCKS5 credentials of its
    // own, the same each time within a run, and the password, derived under
    // the node's secret, tells nothing of the node ID it is for.
    #[test]
    fn each_remote_node_gets_credentials_of_its_own() {
        let isolation = Isolation::new();
        let [alice, bob] = [7, 9].map(|seed| *crypto::SigningKey::mock(seed).public_key());
        let credentials = isolation.credentials(&alice);
        assert_eq!(credentials.username(), b"radicle");
        assert_eq!(credentials.password().len(), 64);
        assert!(credentials.password().iter().all(u8::is_ascii_hexdigit));
        assert_eq!(isolation.credentials(&alice), credentials);
        assert_ne!(isolation.credentials(&bob), credentials);
        // Another run's secret gives other passwords.
        assert_ne!(Isolation::new().credentials(&alice), credentials);
        // Not the node ID, in any form.
        let password = String::from_utf8(credentials.password().to_vec()).unwrap();
        let hex = alice
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert!(!password.contains(&hex[..16]));
        assert!(!password.contains(&alice.to_human()));
    }

    // Review of heartwood #4, round 1: with `Open`, an onion or I2P name
    // forwarded without a proxy takes exactly the route it always has: its
    // name is resolved, and the address it resolves to is asked for the name
    // over SOCKS, byte for byte as before.
    #[test]
    fn a_forwarded_name_keeps_its_socks_handshake_under_open() {
        let open = radicle::node::dial::Open;
        let resolved: net::SocketAddr = (ALLOWED, 9050).into();
        let mut config = config(false);
        config.onion = AddressConfig::Forward;
        config.i2p = AddressConfig::Forward;
        for name in [
            "xmrhfasfg5suueegrnc4gsgyi2tyclcy5oz7f5drnrodmdtob6t2ioyd.onion:8776",
            "f2atcc7udeub5kh4nkljtjwyk7ikjviorufzgwnfwhkphljl3vhq.b32.i2p:8776",
        ] {
            let target = address(name);
            let host = match route(&target, &config, &open).unwrap() {
                Route::Resolve { host, port } => {
                    assert_eq!(port, 8776);
                    host
                }
                other => panic!("{name}: unexpected route {other:?}"),
            };
            assert_eq!(format!("{host}:8776"), name);
            let Route::Connect { connect, socks } =
                checked(&target, Ok(vec![resolved]), &config, &open).unwrap()
            else {
                panic!("{name}: not a connection");
            };
            assert_eq!(connect, resolved);
            // What the node always sent: SOCKS to the resolved address, for
            // the name, with no authentication.
            let mut socks = socks5::Socks5::through(socks.expect("SOCKS"), None);
            assert_eq!(socks.advance(&[]).unwrap(), vec![5, 1, 0]);
            let host = name.rsplit_once(':').unwrap().0;
            assert_eq!(
                socks.advance(&[5, 0]).unwrap(),
                [
                    &[5, 1, 0, 3, host.len() as u8][..],
                    host.as_bytes(),
                    &8776u16.to_be_bytes()
                ]
                .concat(),
                "{name}"
            );
        }
    }

    #[test]
    fn an_onion_name_goes_to_its_proxy_as_the_name() {
        let onion = "xmrhfasfg5suueegrnc4gsgyi2tyclcy5oz7f5drnrodmdtob6t2ioyd.onion:8776";
        let target = address(onion);
        match route(&target, &config(true), &gate()).unwrap() {
            Route::Connect {
                connect,
                socks: Some(socks),
            } => {
                assert_eq!(connect, net::SocketAddr::from(PROXY));
                assert!(matches!(socks.host, HostName::Tor(_)));
            }
            other => panic!("unexpected route {other:?}"),
        }
        // Without an onion route, it is refused before any socket.
        let dropped = route(&target, &config(false), &gate()).unwrap_err();
        assert_eq!(dropped.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn pong_message_with_extension() {
        use protocol::deserializer;

        let mut stream = Vec::new();
        let pong = Message::Pong {
            zeroes: ZeroBytes::new(42),
        };
        frame::PROTOCOL_VERSION_STRING.encode(&mut stream);
        frame::StreamId::gossip(Link::Outbound).encode(&mut stream);

        // Serialize gossip message with some extension fields.
        let mut gossip = pong.encode_to_vec();
        String::from("extra").encode(&mut gossip);
        48u8.encode(&mut gossip);

        // Encode gossip message using the varint-prefix format into the stream.
        varint::payload::encode(&gossip, &mut stream);

        let mut de = deserializer::Deserializer::<1024, Frame>::new(1024);
        de.input(&stream).unwrap();

        // The "pong" message decodes successfully, even though there is trailing data.
        assert_eq!(
            de.deserialize_next().unwrap().unwrap(),
            Frame::gossip(Link::Outbound, pong)
        );
        assert!(de.deserialize_next().unwrap().is_none());
        assert!(de.is_empty());
    }

    #[test]
    fn inventory_ann_with_extension() {
        use protocol::deserializer;

        #[derive(Debug)]
        struct MessageWithExt {
            msg: Message,
            ext: String,
        }

        impl wire::Encode for MessageWithExt {
            fn encode(&self, writer: &mut impl bytes::BufMut) {
                self.msg.encode(writer);
                self.ext.encode(writer);
            }
        }

        impl wire::Decode for MessageWithExt {
            fn decode(reader: &mut impl bytes::Buf) -> Result<Self, wire::Error> {
                let msg = Message::decode(reader)?;
                let ext = String::decode(reader).unwrap_or_default();

                Ok(MessageWithExt { msg, ext })
            }
        }

        let rid = arbitrary::r#gen(1);
        let pk = arbitrary::r#gen(1);
        let sig: [u8; 64] = arbitrary::r#gen(1);

        // Message with extension.
        let mut stream = Vec::new();
        let ann = Message::announcement(
            pk,
            service::gossip::inventory(radicle::node::Timestamp::MAX, [rid]),
            radicle::crypto::Signature::from(sig),
        );
        let pong = Message::Pong {
            zeroes: ZeroBytes::new(42),
        };
        // Framed message with extension.
        frame::Frame::gossip(
            Link::Outbound,
            MessageWithExt {
                msg: ann.clone(),
                ext: String::from("extra"),
            },
        )
        .encode(&mut stream);
        // Pong message that comes after, without extension.
        frame::Frame::gossip(Link::Outbound, pong.clone()).encode(&mut stream);

        // First test deserializing using the message with extension type.
        {
            let mut de = deserializer::Deserializer::<1024, Frame<MessageWithExt>>::new(1024);
            de.input(&stream).unwrap();

            radicle::assert_matches!(
                de.deserialize_next().unwrap().unwrap().data,
                FrameData::Gossip(MessageWithExt {
                    msg,
                    ext,
                }) if msg == ann && ext == *"extra"
            );
            radicle::assert_matches!(
                de.deserialize_next().unwrap().unwrap().data,
                FrameData::Gossip(MessageWithExt {
                    msg,
                    ext,
                }) if msg == pong && ext.is_empty()
            );
            assert!(de.deserialize_next().unwrap().is_none());
            assert!(de.is_empty());
        }

        // Then test deserializing using the current message type without the extension.
        {
            let mut de = deserializer::Deserializer::<1024, Frame<Message>>::new(1024);
            de.input(&stream).unwrap();

            radicle::assert_matches!(
                de.deserialize_next().unwrap().unwrap().data,
                FrameData::Gossip(msg)
                if msg == ann
            );
            radicle::assert_matches!(
                de.deserialize_next().unwrap().unwrap().data,
                FrameData::Gossip(msg)
                if msg == pong
            );
            assert!(de.deserialize_next().unwrap().is_none());
            assert!(de.is_empty());
        }
    }

    // Builds a service holding an active fetch from `bob`, wrapped in a `Wire`.
    // Returns the wire, the repo id, and bob's id/address.
    #[allow(clippy::type_complexity)]
    fn wire_with_active_fetch() -> (
        Wire<radicle::node::Database, MockStorage>,
        RepoId,
        NodeId,
        NetAddr<HostName>,
    ) {
        use crate::test::peer::Peer as TestPeer;

        let storage = arbitrary::nonempty_storage(1);
        let rid = *storage.repos.keys().next().unwrap();
        let mut alice = TestPeer::with_storage("alice", 7, storage);
        let bob = TestPeer::bob();
        let bob_id = *bob.nid();
        let bob_addr = NetAddr {
            host: HostName::Ip(net::IpAddr::from([8, 8, 8, 8])),
            port: node::DEFAULT_PORT,
        };

        // Start a fetch from Bob so the service holds `active[rid] = { from: bob }`.
        alice.connect_to(&bob);
        let (cmd, _recv) =
            protocol::service::Command::fetch(rid, bob_id, radicle::node::DEFAULT_TIMEOUT, None);
        alice.command(cmd);
        assert!(
            alice.fetches().any(|(r, _)| r == rid),
            "fetch should be initiated"
        );
        assert!(alice.fetcher().active_fetches().contains_key(&rid));

        let (worker_tx, _worker_rx) = chan::unbounded::<Task>();
        let wire = Wire::new(
            alice.into_service(),
            worker_tx,
            crypto::SigningKey::mock(100),
            Arc::new(radicle::node::dial::Open),
            resolver::Resolvers::closed(),
            Stopped::default(),
            reactor::ShutdownFlag::default(),
        );

        (wire, rid, bob_id, bob_addr)
    }

    fn timed_out_fetch_result(rid: RepoId, remote: NodeId) -> TaskResult {
        TaskResult {
            remote,
            stream: StreamId::git(Link::Outbound).nth(1).unwrap(),
            result: FetchResult::Initiator {
                rid,
                result: Err(protocol::worker::FetchError::Io(std::io::Error::from(
                    std::io::ErrorKind::TimedOut,
                ))),
            },
        }
    }

    // Regression test: a fetch result for a non-`Connected` peer must still reach
    // `service.fetched` so `active[rid]` is cleared; otherwise the repo can no
    // longer be fetched from any node until the process restarts.
    #[test]
    fn worker_result_clears_active_when_peer_disconnecting() {
        let (mut wire, rid, bob_id, _addr) = wire_with_active_fetch();

        // Bob is mid-disconnect at the wire layer: present, but not `Connected`.
        wire.peers.insert(
            Token(1),
            Peer::Disconnecting {
                link: Link::Outbound,
                nid: Some(bob_id),
                reason: DisconnectReason::connection(),
            },
        );

        wire.worker_result(timed_out_fetch_result(rid, bob_id));

        assert!(
            !wire.service.fetcher().active_fetches().contains_key(&rid),
            "fetch result must be reported even when the peer disconnected"
        );
    }

    // Contrast: with the peer still `Connected`, the active entry clears too,
    // confirming the test above exercises the disconnect path, not a vacuous
    // assertion.
    #[test]
    fn worker_result_clears_active_when_peer_connected() {
        let (mut wire, rid, bob_id, addr) = wire_with_active_fetch();

        wire.peers
            .insert(Token(1), Peer::connected(bob_id, addr, Link::Outbound));

        wire.worker_result(timed_out_fetch_result(rid, bob_id));

        assert!(
            !wire.service.fetcher().active_fetches().contains_key(&rid),
            "fetch result should have cleared active[rid]"
        );
    }

    // Security R-10: a worker's stream is taken off its channel only while
    // its peer's write buffer has room. The rest waits in the channel, which
    // is bounded, so its worker waits too.
    #[test]
    fn a_stream_waits_for_its_peer_s_write_buffer() {
        use crate::worker::channels::Channels;

        let (wire, worker) =
            Channels::<Vec<u8>>::pair(ChannelsConfig::new(time::Duration::from_secs(1))).unwrap();
        let chunk = 100 * 1024;
        for _ in 0..12 {
            worker.send(ChannelEvent::Data(vec![0; chunk])).unwrap();
        }
        let mut outbox = Outbox::default();
        // Each frame is its data: room for six chunks, the last one passing
        // the limit.
        let raw = |event: ChannelEvent| match event {
            ChannelEvent::Data(data) => data,
            ChannelEvent::Eof => b"eof".to_vec(),
            ChannelEvent::Close => b"close".to_vec(),
        };
        let (taken, more) = take_within(&wire, &mut outbox, raw);
        let room = STREAM_BUFFER_LIMIT.div_ceil(chunk);
        assert_eq!(taken.len(), room);
        assert!(more);
        // In the same turn, what was taken counts: nothing more is.
        let (taken, more) = take_within(&wire, &mut outbox, raw);
        assert!(taken.is_empty());
        assert!(more);
        // Nor is anything while the transport's buffer is full.
        outbox.queued = 0;
        outbox
            .buffered
            .store(STREAM_BUFFER_LIMIT, Ordering::Relaxed);
        let (taken, more) = take_within(&wire, &mut outbox, raw);
        assert!(taken.is_empty());
        assert!(more);
        // Framing counts: with 28 KiB of it a frame, two chunks fewer fit.
        outbox.buffered.store(0, Ordering::Relaxed);
        let framed = |event: ChannelEvent| {
            let mut frame = vec![0; 28 * 1024];
            frame.extend(raw(event));
            frame
        };
        let (taken, more) = take_within(&wire, &mut outbox, framed);
        assert_eq!(taken.len(), STREAM_BUFFER_LIMIT.div_ceil(chunk + 28 * 1024));
        assert!(more);
        // Once it drains, the rest is taken, with the stream's end.
        outbox.queued = 0;
        worker.send(ChannelEvent::Eof).unwrap();
        let left = 12 - room - STREAM_BUFFER_LIMIT.div_ceil(chunk + 28 * 1024);
        let (taken, more) = take_within(&wire, &mut outbox, raw);
        assert_eq!(taken.len(), left + 1);
        assert_eq!(taken.last().map(Vec::as_slice), Some(b"eof".as_slice()));
        assert!(!more);
    }

    /// A wire whose worker queue holds `capacity` tasks, with Bob connected
    /// inbound on token 1 and Eve on token 2, and the queue's receiver.
    #[allow(clippy::type_complexity)]
    fn connected(
        capacity: usize,
    ) -> (
        Wire<radicle::node::Database, MockStorage>,
        NodeId,
        NodeId,
        chan::Receiver<Task>,
    ) {
        use crate::test::peer::Peer as TestPeer;

        let alice = TestPeer::with_storage("alice", 7, arbitrary::nonempty_storage(1));
        let (bob, eve) = (TestPeer::bob(), TestPeer::eve());
        let (worker_tx, worker_rx) = chan::bounded::<Task>(capacity);
        let mut wire = Wire::new(
            alice.into_service(),
            worker_tx,
            crypto::SigningKey::mock(100),
            Arc::new(radicle::node::dial::Open),
            resolver::Resolvers::closed(),
            Stopped::default(),
            reactor::ShutdownFlag::default(),
        );
        for (token, peer) in [(Token(1), &bob), (Token(2), &eve)] {
            let addr = NetAddr {
                host: HostName::Ip(net::IpAddr::from([8, 8, 8, 8])),
                port: node::DEFAULT_PORT,
            };
            wire.peers
                .insert(token, Peer::connected(*peer.nid(), addr, Link::Inbound));
            wire.outboxes.insert(token, Outbox::default());
        }
        (wire, *bob.nid(), *eve.nid(), worker_rx)
    }

    /// The streams `token`'s peer has open.
    fn streams_of(
        wire: &mut Wire<radicle::node::Database, MockStorage>,
        token: Token,
    ) -> &mut Streams {
        match wire.peers.get_mut(&token) {
            Some(Peer::Connected { streams, .. }) => streams,
            other => panic!("{other:?}"),
        }
    }

    fn git(stream: StreamId, data: &[u8]) -> Vec<u8> {
        Frame::<service::Message>::git(stream, data.to_vec()).encode_to_vec()
    }

    fn open(stream: StreamId) -> Vec<u8> {
        Frame::<service::Message>::control(Link::Inbound, frame::Control::Open { stream })
            .encode_to_vec()
    }

    fn timers(wire: &Wire<radicle::node::Database, MockStorage>) -> usize {
        wire.actions
            .iter()
            .filter(|action| matches!(action, reactor::Action::SetTimer(d) if *d == STREAM_RETRY))
            .count()
    }

    // Review of heartwood #11, round 1: a frame whose worker's channel is full
    // is held, never waited for on the reactor: the peer's transport stops
    // reading, other peers are served meanwhile, and the frame is delivered
    // once the worker takes the ones before it.
    #[test]
    fn a_full_worker_channel_holds_the_frame_without_waiting() {
        use reactor::ReactionHandler as _;

        let (mut wire, _, _, _rx) = connected(4);
        let stream = StreamId::git(Link::Inbound).nth(1).unwrap();
        let worker = streams_of(&mut wire, Token(1))
            .register(stream, ChannelsConfig::new(time::Duration::from_secs(30)))
            .unwrap();
        let theirs = StreamId::git(Link::Inbound).nth(2).unwrap();
        let eves = streams_of(&mut wire, Token(2))
            .register(theirs, ChannelsConfig::new(time::Duration::from_secs(30)))
            .unwrap();

        // Bob fills his worker's channel, and sends one frame more.
        let mut data = Vec::new();
        for _ in 0..crate::worker::channels::MAX_WORKER_CHANNEL_SIZE + 1 {
            data.extend(git(stream, b"x"));
        }
        let started = Instant::now();
        wire.transport_reacted(Token(1), SessionEvent::Data(data), Instant::now());
        assert!(
            started.elapsed() < time::Duration::from_secs(1),
            "the reactor waited {:?} for a worker",
            started.elapsed()
        );
        assert!(matches!(
            wire.peers.get_mut(&Token(1)),
            Some(Peer::Connected { held: Some(_), .. })
        ));
        assert!(!wire.outboxes[&Token(1)].reading.load(Ordering::Relaxed));
        assert!(timers(&wire) > 0, "no retry was scheduled");

        // Eve is served meanwhile.
        wire.transport_reacted(
            Token(2),
            SessionEvent::Data(git(theirs, b"eve")),
            Instant::now(),
        );
        assert!(matches!(eves.try_iter().next(), Some(ChannelEvent::Data(d)) if d == b"eve"));

        // Still full, a tick holds it again; once the worker takes one, the
        // held frame goes, and Bob is read again.
        wire.tick();
        assert!(!wire.outboxes[&Token(1)].reading.load(Ordering::Relaxed));
        assert!(worker.try_iter().next().is_some());
        wire.tick();
        assert!(matches!(
            wire.peers.get_mut(&Token(1)),
            Some(Peer::Connected { held: None, .. })
        ));
        assert!(wire.outboxes[&Token(1)].reading.load(Ordering::Relaxed));
        assert_eq!(
            worker.try_iter().count(),
            crate::worker::channels::MAX_WORKER_CHANNEL_SIZE
        );
    }

    // Review of heartwood #11, round 1: a stream whose admission fails is
    // undone, and the peer told; a peer has at most `MAX_PEER_STREAMS` open,
    // and one that keeps opening streams the node refuses is disconnected.
    #[test]
    fn a_refused_open_leaves_no_stream_behind() {
        use reactor::ReactionHandler as _;

        // A worker queue of one, never taken from.
        let (mut wire, _, _, _rx) = connected(1);
        let mut data = Vec::new();
        for i in 1..=10 {
            data.extend(open(StreamId::git(Link::Inbound).nth(i).unwrap()));
        }
        wire.transport_reacted(Token(1), SessionEvent::Data(data), Instant::now());
        assert_eq!(streams_of(&mut wire, Token(1)).streams.len(), 1);
        let closes = wire
            .actions
            .iter()
            .filter(|action| matches!(action, reactor::Action::Send(Token(1), _)))
            .count();
        assert_eq!(closes, 9, "each refused open is answered");

        // Past `MAX_REFUSED_OPENS`, Bob is disconnected.
        let mut data = Vec::new();
        for i in 11..=11 + MAX_REFUSED_OPENS as u64 {
            data.extend(open(StreamId::git(Link::Inbound).nth(i).unwrap()));
        }
        wire.transport_reacted(Token(1), SessionEvent::Data(data), Instant::now());
        assert!(matches!(
            wire.peers.get_mut(&Token(1)),
            Some(Peer::Disconnecting { .. })
        ));

        // With room in the queue, a peer opens at most `MAX_PEER_STREAMS`.
        let (mut wire, _, _, _rx) = connected(1024);
        let mut data = Vec::new();
        for i in 1..=MAX_PEER_STREAMS as u64 + 4 {
            data.extend(open(StreamId::git(Link::Inbound).nth(i).unwrap()));
        }
        wire.transport_reacted(Token(1), SessionEvent::Data(data), Instant::now());
        assert_eq!(
            streams_of(&mut wire, Token(1)).streams.len(),
            MAX_PEER_STREAMS
        );
    }

    // Review of heartwood #11, round 1: a stream that waits for its peer's
    // write buffer schedules a bounded wake, and a quiet reactor makes
    // progress at the next tick, with no other event.
    #[test]
    fn a_waiting_stream_wakes_the_reactor_and_resumes_on_a_tick() {
        use reactor::ReactionHandler as _;

        let (mut wire, bob, _, _rx) = connected(4);
        let stream = StreamId::git(Link::Inbound).nth(1).unwrap();
        let worker = streams_of(&mut wire, Token(1))
            .register(stream, ChannelsConfig::new(time::Duration::from_secs(30)))
            .unwrap();
        worker.send(ChannelEvent::Data(vec![1; 1024])).unwrap();
        wire.outboxes[&Token(1)]
            .buffered
            .store(STREAM_BUFFER_LIMIT, Ordering::Relaxed);

        wire.flush(bob, stream);
        assert!(wire.waiting.contains(&(bob, stream)));
        assert!(timers(&wire) > 0, "no wake was scheduled");
        let sent = |wire: &Wire<radicle::node::Database, MockStorage>| {
            wire.actions
                .iter()
                .filter(|action| matches!(action, reactor::Action::Send(Token(1), _)))
                .count()
        };
        assert_eq!(sent(&wire), 0);

        // The peer reads; the reactor wakes, with nothing else to do.
        wire.outboxes[&Token(1)]
            .buffered
            .store(0, Ordering::Relaxed);
        wire.tick();
        assert_eq!(sent(&wire), 1);
        assert!(!wire.waiting.contains(&(bob, stream)));
    }

    /// A gate that asks the reactor's shutdown when it is asked about `at`,
    /// and answers `allows` for every address.
    struct ShutdownAt {
        at: net::IpAddr,
        controller: reactor::Controller,
        allows: bool,
    }

    impl std::fmt::Debug for ShutdownAt {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("ShutdownAt").field("at", &self.at).finish()
        }
    }

    impl Gate for ShutdownAt {
        fn allows(&self, _target: &Address, addr: &net::SocketAddr) -> bool {
            if addr.ip() == self.at {
                self.controller.clone().shutdown().ok();
            }
            self.allows
        }

        fn resolve(&self, _host: &str, _port: u16) -> io::Result<Vec<net::SocketAddr>> {
            Ok(vec![])
        }
    }

    // freedom-core #612: a shutdown asked while the wire handles a peer's
    // frames leaves the frames after it in the inbox, for the reactor to end
    // without them. Bob sends Cid's and Dan's node announcements at once; the
    // shutdown is asked while Cid's is handled, as the service checks its
    // address. Cid enters the address book, and Dan's frame isn't handled.
    #[test]
    fn frames_after_a_shutdown_are_not_handled() {
        use crate::test::peer::Peer as TestPeer;
        use protocol::service::message::NodeAnnouncement;
        use radicle::node::address::Store as _;
        use reactor::ReactionHandler as _;

        let poll = mio::Poll::new().unwrap();
        let waker = Arc::new(mio::Waker::new(poll.registry(), mio::Token(0)).unwrap());
        let (sender, _control) = chan::unbounded();
        let controller = reactor::Controller::new(sender, waker);
        let cids = net::IpAddr::from([8, 8, 8, 8]);
        let gate = Arc::new(ShutdownAt {
            at: cids,
            controller: controller.clone(),
            allows: true,
        });
        let mut alice = TestPeer::new_with("alice", 7, MockStorage::empty(), |config| {
            config.gate = gate;
        });
        let (bob, cid, dan) = (TestPeer::bob(), TestPeer::cid(), TestPeer::dan());
        alice.connect_to(&bob);

        let timestamp = node::Timestamp::from(*alice.clock());
        let announcement = |signer: &crypto::SigningKey, ip: [u8; 4]| {
            let addresses: Vec<Address> = vec![net::SocketAddr::from((ip, 8776)).into()];
            let ann = NodeAnnouncement {
                version: node::PROTOCOL_VERSION,
                features: node::Features::SEED,
                timestamp,
                alias: node::Alias::new("seed"),
                addresses: addresses.try_into().unwrap(),
                nonce: 0,
                agent: node::UserAgent::default(),
            }
            .solve(0)
            .unwrap();
            Frame::gossip(Link::Inbound, Message::node(ann, signer)).encode_to_vec()
        };
        let mut data = announcement(cid.secret_key(), [8, 8, 8, 8]);
        data.extend(announcement(dan.secret_key(), [9, 9, 9, 9]));

        let (worker, _tasks) = chan::unbounded::<Task>();
        let mut wire = Wire::new(
            alice.into_service(),
            worker,
            crypto::SigningKey::mock(100),
            Arc::new(radicle::node::dial::Open),
            resolver::Resolvers::closed(),
            Stopped::default(),
            controller.shutdown_flag(),
        );
        let addr = NetAddr {
            host: HostName::Ip(net::IpAddr::from([8, 8, 4, 4])),
            port: node::DEFAULT_PORT,
        };
        wire.peers
            .insert(Token(1), Peer::connected(*bob.nid(), addr, Link::Outbound));
        wire.outboxes.insert(Token(1), Outbox::default());
        wire.transport_reacted(Token(1), SessionEvent::Data(data), Instant::now());

        assert!(controller.shutdown_flag().is_set());
        let addresses = wire.service.database().addresses();
        assert!(
            addresses.get(cid.nid()).unwrap().is_some(),
            "Cid's frame wasn't handled"
        );
        assert!(
            addresses.get(dan.nid()).unwrap().is_none(),
            "Dan's frame was handled"
        );
        assert!(matches!(
            wire.peers.get_mut(&Token(1)),
            Some(Peer::Connected { inbox, .. }) if !inbox.is_empty()
        ));
    }

    /// What Alice's outbox holds, for the outbox tests.
    #[derive(Clone, Copy)]
    enum Queued {
        /// A write to Bob: her inventory.
        Write,
        /// A dial of Cid, at 8.8.8.8.
        Dial,
        /// A fetch from Bob.
        Fetch,
    }

    /// Alice, connected to Bob, with `queued` in her outbox in that order, in
    /// a wire whose gate asks the reactor's shutdown as it checks Cid's
    /// address, and refuses it, so that no socket is opened. Returns the
    /// wire, its controller, the workers' queue, and the fetch's repository.
    #[allow(clippy::type_complexity)]
    fn outbox_with(
        queued: &[Queued],
    ) -> (
        Wire<radicle::node::Database, MockStorage>,
        reactor::Controller,
        chan::Receiver<Task>,
        RepoId,
    ) {
        use crate::test::peer::Peer as TestPeer;

        let poll = mio::Poll::new().unwrap();
        let waker = Arc::new(mio::Waker::new(poll.registry(), mio::Token(0)).unwrap());
        let (sender, _control) = chan::unbounded();
        let controller = reactor::Controller::new(sender, waker);
        let cids = net::IpAddr::from([8, 8, 8, 8]);

        let storage = arbitrary::nonempty_storage(1);
        let rid = *storage.repos.keys().next().unwrap();
        let mut alice = TestPeer::with_storage("alice", 7, storage);
        let (bob, cid) = (TestPeer::bob(), TestPeer::cid());
        alice.connect_to(&bob);
        for item in queued {
            match item {
                Queued::Write => alice.command(protocol::service::Command::AnnounceInventory),
                Queued::Dial => alice.command(protocol::service::Command::Connect(
                    *cid.nid(),
                    net::SocketAddr::new(cids, node::DEFAULT_PORT).into(),
                    radicle::node::ConnectOptions::default(),
                )),
                Queued::Fetch => {
                    let (fetch, _fetched) = protocol::service::Command::fetch(
                        rid,
                        *bob.nid(),
                        radicle::node::DEFAULT_TIMEOUT,
                        None,
                    );
                    alice.command(fetch);
                }
            }
        }
        let positions = queued
            .iter()
            .map(|item| {
                Service::outbox(&mut alice)
                    .queue()
                    .iter()
                    .position(|io| match item {
                        Queued::Write => matches!(io, Io::Write(nid, _) if nid == bob.nid()),
                        Queued::Dial => matches!(io, Io::Connect(nid, _) if nid == cid.nid()),
                        Queued::Fetch => matches!(io, Io::Fetch { rid: r, .. } if *r == rid),
                    })
                    .expect("queued")
            })
            .collect::<Vec<_>>();
        assert!(positions.is_sorted(), "{positions:?}");

        let (worker, tasks) = chan::unbounded::<Task>();
        let mut wire = Wire::new(
            alice.into_service(),
            worker,
            crypto::SigningKey::mock(100),
            Arc::new(ShutdownAt {
                at: cids,
                controller: controller.clone(),
                allows: false,
            }),
            resolver::Resolvers::closed(),
            Stopped::default(),
            controller.shutdown_flag(),
        );
        let addr = NetAddr {
            host: HostName::Ip(net::IpAddr::from([8, 8, 4, 4])),
            port: node::DEFAULT_PORT,
        };
        wire.peers
            .insert(Token(1), Peer::connected(*bob.nid(), addr, Link::Outbound));
        wire.outboxes.insert(Token(1), Outbox::default());

        (wire, controller, tasks, rid)
    }

    /// Takes `wire`'s actions as the reactor's `handle_actions` does: once
    /// the shutdown has been asked, only while the wire has committed actions.
    fn drain(wire: &mut Wire<radicle::node::Database, MockStorage>) -> Vec<Action> {
        use reactor::ReactionHandler as _;

        let mut actions = Vec::new();
        while !(wire.shutdown.is_set() && !wire.has_committed_actions()) {
            let Some(action) = wire.next() else {
                break;
            };
            actions.push(action);
        }
        actions
    }

    /// What `wire` still holds of `rid`'s fetch, and of writes, in its
    /// service's outbox.
    fn left_in_outbox(
        wire: &mut Wire<radicle::node::Database, MockStorage>,
        rid: RepoId,
    ) -> (bool, bool) {
        let queue = Service::outbox(&mut wire.service).queue();
        (
            queue
                .iter()
                .any(|io| matches!(io, Io::Fetch { rid: r, .. } if *r == rid)),
            queue.iter().any(|io| matches!(io, Io::Write(..))),
        )
    }

    // Review of heartwood #36, rounds 1 and 2: a shutdown asked while the
    // wire takes the service's outbox stops the drain, and what was taken
    // before it is applied whole. Alice's outbox holds a write to Bob, a dial
    // of Cid, then a fetch from Bob; the shutdown is asked as the dial's
    // address is checked at the gate. The write's action is handed back. The
    // fetch isn't taken: no stream is opened and no task reaches the workers.
    #[test]
    fn a_shutdown_stops_the_outbox_drain() {
        let (mut wire, controller, tasks, rid) =
            outbox_with(&[Queued::Write, Queued::Dial, Queued::Fetch]);

        let actions = drain(&mut wire);

        assert!(
            controller.shutdown_flag().is_set(),
            "Cid's dial wasn't taken"
        );
        assert!(tasks.try_recv().is_err(), "the fetch reached the workers");
        assert!(streams_of(&mut wire, Token(1)).streams.is_empty());
        assert!(
            matches!(actions.as_slice(), [reactor::Action::Send(Token(1), _)]),
            "not the write's action alone: {}",
            actions
                .iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
        assert_eq!(left_in_outbox(&mut wire, rid), (true, false));
    }

    // Review of heartwood #36, round 2: a shutdown asked after a fetch was
    // handed to the workers, but before its stream's `Open` was handed back,
    // still hands the `Open` back, as every action of what was taken before
    // it. Alice's outbox holds a write to Bob, a fetch from Bob, then a dial
    // of Cid; the shutdown is asked as the dial's address is checked. The
    // fetch's task is with the workers, its stream is open, and the write's
    // action and the fetch's `Open` are handed back, in that order.
    #[test]
    fn a_fetch_taken_before_a_shutdown_hands_back_its_open() {
        let (mut wire, controller, tasks, rid) =
            outbox_with(&[Queued::Write, Queued::Fetch, Queued::Dial]);

        let actions = drain(&mut wire);

        assert!(
            controller.shutdown_flag().is_set(),
            "Cid's dial wasn't taken"
        );
        assert!(
            tasks.try_recv().is_ok(),
            "the fetch didn't reach the workers"
        );
        let streams = streams_of(&mut wire, Token(1))
            .streams
            .keys()
            .copied()
            .collect::<Vec<_>>();
        let [stream] = streams.as_slice() else {
            panic!("streams open: {streams:?}");
        };
        let open = Frame::<service::Message>::control(
            Link::Outbound,
            frame::Control::Open { stream: *stream },
        )
        .encode_to_vec();
        assert!(
            matches!(
                actions.as_slice(),
                [reactor::Action::Send(Token(1), _), reactor::Action::Send(Token(1), data)]
                if *data == open
            ),
            "not the write's action, then the fetch's `Open`: {}",
            actions
                .iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
        assert_eq!(left_in_outbox(&mut wire, rid), (false, false));
    }

    /// Alice, connected to Bob on token 1, with a fetch from Bob in her
    /// outbox, in a wire whose workers' queue is `worker`. Returns the wire,
    /// the fetch's repository, and its reply.
    #[allow(clippy::type_complexity)]
    fn fetch_with(
        worker: chan::Sender<Task>,
    ) -> (
        Wire<radicle::node::Database, MockStorage>,
        RepoId,
        std::sync::mpsc::Receiver<protocol::service::command::Result<radicle::node::FetchResult>>,
    ) {
        use crate::test::peer::Peer as TestPeer;

        let storage = arbitrary::nonempty_storage(1);
        let rid = *storage.repos.keys().next().unwrap();
        let mut alice = TestPeer::with_storage("alice", 7, storage);
        let bob = TestPeer::bob();
        alice.connect_to(&bob);
        let (fetch, fetched) = protocol::service::Command::fetch(
            rid,
            *bob.nid(),
            radicle::node::DEFAULT_TIMEOUT,
            None,
        );
        alice.command(fetch);
        assert!(alice.fetcher().active_fetches().contains_key(&rid));

        let mut wire = Wire::new(
            alice.into_service(),
            worker,
            crypto::SigningKey::mock(100),
            Arc::new(radicle::node::dial::Open),
            resolver::Resolvers::closed(),
            Stopped::default(),
            reactor::ShutdownFlag::default(),
        );
        let addr = NetAddr {
            host: HostName::Ip(net::IpAddr::from([8, 8, 4, 4])),
            port: node::DEFAULT_PORT,
        };
        wire.peers
            .insert(Token(1), Peer::connected(*bob.nid(), addr, Link::Outbound));
        wire.outboxes.insert(Token(1), Outbox::default());

        (wire, rid, fetched)
    }

    // Review of heartwood #36, round 3 (from before this PR, and upstream's
    // too): a fetch the worker pool doesn't take, its queue full or its
    // workers gone, has no stream left open and sends no `Open`; it fails, so
    // that the service clears it and its caller hears so.
    #[test]
    fn a_fetch_the_workers_refuse_fails_without_an_open() {
        // A queue of none, with no worker waiting: full.
        let (full, _workers) = chan::bounded::<Task>(0);
        // A queue whose workers are gone.
        let (gone, workers) = chan::bounded::<Task>(1);
        drop(workers);

        for (case, worker) in [("full", full), ("disconnected", gone)] {
            let (mut wire, rid, fetched) = fetch_with(worker);

            let actions = std::iter::from_fn(|| wire.next()).collect::<Vec<_>>();

            assert!(
                actions.is_empty(),
                "{case}: actions handed back: {}",
                actions
                    .iter()
                    .map(|a| a.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            assert!(
                streams_of(&mut wire, Token(1)).streams.is_empty(),
                "{case}: a stream is left open"
            );
            assert!(
                matches!(
                    fetched.try_recv(),
                    Ok(Ok(radicle::node::FetchResult::Failed { .. }))
                ),
                "{case}: the fetch's caller wasn't told it failed"
            );
            assert!(
                !wire.service.fetcher().active_fetches().contains_key(&rid),
                "{case}: the fetch is still active"
            );
        }
    }
}
