mod controller;
mod listener;
mod session;
pub(crate) mod socks5;
mod timer;
mod token;
mod transport;

use std::collections::HashMap;
use std::fmt::{Debug, Display, Formatter};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use std::{io, thread};

use crossbeam_channel::{Receiver, TryRecvError, unbounded};
use mio::event::{Event, Source};
use mio::{Events, Interest, Poll, Waker};
use thiserror::Error;

use timer::Timer;
use token::WAKER;

use crate::wire;

pub(crate) use self::controller::{ControlMessage, Controller, ShutdownFlag};
pub(crate) use listener::Listener;
pub(crate) use session::{NoiseSession, ProtocolArtifact, Socks5Session};
pub(crate) use token::{Token, Tokens};
pub(crate) use transport::{SessionEvent, Transport};

const SECONDS_IN_AN_HOUR: u64 = 60 * 60;

/// Maximum amount of time to wait for I/O.
const WAIT_TIMEOUT: Duration = Duration::from_secs(SECONDS_IN_AN_HOUR);

/// Maximum duration to accept the service to spend handling events (and errors,
/// ticking, etc.) without warning. Set to log whenever the service becomes so
/// is so slow to respond that it would not be able to handle at least 10
/// "requests" per second, i.e. `1s / 10 = 100ms`.
const LAG_TIMEOUT: Duration = Duration::from_millis(100);

/// A resource which can be managed by the reactor.
pub trait EventHandler {
    /// The type of reactions which this resource may generate upon receiving
    /// I/O from the reactor via [`EventHandler::handle`]. These events are
    /// passed to the reactor [`crate::reactor::ReactionHandler`].
    type Reaction;

    /// Method informing the reactor which types of events this resource is subscribed for.
    fn interests(&self) -> Option<Interest>;

    /// Method called by the reactor when an I/O readiness event
    /// is received for this resource.
    fn handle(&mut self, event: &Event) -> Vec<Self::Reaction>;
}

/// Like [`io::Write`] this is a trait for objects which are byte-oriented sinks.
/// However, this trait is intended to be used in a non-blocking context, where
/// the object carries an internal write buffer like [`io::BufWriter`].
/// The difference to [`io::BufWriter`] is that this trait gives the object
/// more freedom in handling its internal buffer, e.g., allows it to wait for
/// a write readiness notification, and supports special handling of errors
/// like [`io::ErrorKind::WouldBlock`] which is common in the non-blocking
/// context, which [`io::BufWriter`] does not do.
pub trait BufferWrite {
    /// Copies bytes from `buf` into the internal write buffer.
    fn buffer_write(&mut self, buf: &[u8]);
}

/// Reactor errors
#[derive(Error)]
pub enum Error<L: EventHandler, T: EventHandler> {
    #[error("listener {0:?} got disconnected during poll operation")]
    ListenerDisconnect(Token, L),

    #[error("transport {0:?} got disconnected during poll operation")]
    TransportDisconnect(Token, T),

    #[error("registration of a resource has failed: {0}")]
    Poll(io::Error),

    #[error("registration of a resource has failed: {0}")]
    Registration(io::Error),
}

impl<L: EventHandler, T: EventHandler> Debug for Error<L, T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        Display::fmt(self, f)
    }
}

/// Actions which can be provided to the [`Reactor`] by the [`ReactionHandler`].
///
/// Reactor reads actions on each event loop using [`ReactionHandler`] iterator interface.
pub enum Action<L, T> {
    /// Register a new listener resource for the reactor poll.
    ///
    /// Reactor can't instantiate the resource, like bind a network listener.
    /// Reactor only can register already active resource for polling in the event loop.
    RegisterListener(Token, L),

    /// Register a new transport resource for the reactor poll.
    ///
    /// Reactor can't instantiate the resource, like open a file or establish network connection.
    /// Reactor only can register already active resource for polling in the event loop.
    RegisterTransport(Token, T),

    /// Unregister listener resource from the reactor poll and handover it to the [`ReactionHandler`] via
    /// [`ReactionHandler::handover_listener`].
    ///
    /// When the resource is unregistered no action is performed, i.e. the file descriptor is not
    /// closed, listener is not unbound, connections are not closed etc. All these actions must be
    /// handled by the handler upon the handover event.
    #[allow(dead_code)] // For future use
    UnregisterListener(Token),

    /// Unregister transport resource from the reactor poll and handover it to the [`ReactionHandler`] via
    /// [`ReactionHandler::handover_transport`].
    ///
    /// When the resource is unregistered no action is performed, i.e. the file descriptor is not
    /// closed, listener is not unbound, connections are not closed etc. All these actions must be
    /// handled by the handler upon the handover event.
    UnregisterTransport(Token),

    /// Write the data to one of the transport resources using [`io::Write`].
    Send(Token, Vec<u8>),

    /// Set a new timer for a given duration from this moment.
    ///
    /// When the timer elapses, the reactor will timeout from poll and call
    /// [`ReactionHandler::timer_reacted`].
    SetTimer(Duration),
}

impl<L: EventHandler, T: EventHandler> Display for Action<L, T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Action::RegisterListener(token, _listener) => f
                .debug_struct("RegisterListener")
                .field("token", token)
                .field("listener", &"<omitted>")
                .finish(),
            Action::RegisterTransport(token, _transport) => f
                .debug_struct("RegisterTransport")
                .field("token", token)
                .field("transport", &"<omitted>")
                .finish(),
            Action::UnregisterListener(token) => f
                .debug_struct("UnregisterListener")
                .field("token", token)
                .finish(),
            Action::UnregisterTransport(token) => f
                .debug_struct("UnregisterTransport")
                .field("token", token)
                .finish(),
            Action::Send(token, _data) => f
                .debug_struct("Send")
                .field("token", token)
                .field("data", &"<omitted>")
                .finish(),
            Action::SetTimer(duration) => f
                .debug_struct("SetTimer")
                .field("duration", duration)
                .finish(),
        }
    }
}

/// A service which handles reactions to the events generated in the [`Reactor`].
pub trait ReactionHandler: Send + Iterator<Item = Action<Self::Listener, Self::Transport>> {
    /// Type for a listener resource.
    ///
    /// Listener resources are resources which may spawn more resources and can't be written to. A
    /// typical example of a listener resource is a [`std::net::TcpListener`], however this may also
    /// be a special form of a peripheral device or something else.
    type Listener: EventHandler + Source + Send + Debug;

    /// Type for a transport resource.
    ///
    /// Transport is a "full" resource which can be read from - and written to. Usual files, network
    /// connections, database connections etc are all fall into this category.
    type Transport: EventHandler + Source + Send + Debug + BufferWrite;

    /// Method called by the reactor on the start of each event loop once the poll has returned.
    fn tick(&mut self);

    /// Whether the handler has stopped, so that the reactor must end at once: asked after
    /// every call into the handler, before any further event, controller message or action
    /// is handed to it. The reactor then ends as a shutdown through its controller does,
    /// which it reads at the same points ([`Controller::shutdown`]).
    fn stopped(&mut self) -> bool {
        false
    }

    /// Whether the actions the handler has yet to hand over come of work it has already
    /// taken on, which must be applied whole: once the reactor must end, it still takes the
    /// handler's actions while this holds, and takes none after. A handler that takes on new
    /// work as it hands over its actions doesn't take on any once a shutdown has been asked.
    fn has_committed_actions(&self) -> bool {
        false
    }

    /// Method called by the reactor when a previously set timeout is fired.
    ///
    /// Related: [`Action::SetTimer`].
    fn timer_reacted(&mut self);

    /// Method called by the reactor upon a reaction to an I/O event on a listener resource.
    ///
    /// Since listener doesn't support writing, it can be only a read event (indicating that a new
    /// resource can be spawned from the listener).
    fn listener_reacted(
        &mut self,
        token: Token,
        reaction: <Self::Listener as EventHandler>::Reaction,
        instant: Instant,
    );

    /// Method called by the reactor upon a reaction to an I/O event on a transport resource.
    fn transport_reacted(
        &mut self,
        token: Token,
        reaction: <Self::Transport as EventHandler>::Reaction,
        instant: Instant,
    );

    /// Method called by the reactor when a given resource was successfully registered
    /// for given token.
    ///
    /// The token will be used later in [`ReactionHandler::listener_reacted`]
    /// and [`ReactionHandler::handover_listener`] calls to the handler.
    fn listener_registered(&mut self, token: Token, listener: &Self::Listener);

    /// Method called by the reactor when a given resource was successfully registered
    /// for given token.
    ///
    /// The token will be used later in [`ReactionHandler::transport_reacted`],
    /// [`ReactionHandler::handover_transport`] calls to the handler.
    fn transport_registered(&mut self, token: Token, transport: &Self::Transport);

    /// Method called by the reactor when a command is received for the
    /// [`ReactionHandler`].
    ///
    /// The commands are sent via `Controller` from outside of the reactor, including other
    /// threads.
    fn handle_command(&mut self, cmd: wire::Control);

    /// Method called by the reactor on any kind of error during the event loop, including errors of
    /// the poll syscall or I/O errors returned as a part of the poll result events.
    ///
    /// See [`enum@Error`] for the details on errors which may happen.
    fn handle_error(&mut self, err: Error<Self::Listener, Self::Transport>);

    /// Method called by the reactor upon receiving [`Action::UnregisterListener`].
    ///
    /// Passes the listener resource to the [`ReactionHandler`] when it is already not a part of the reactor
    /// poll. From this point of time it is safe to send the resource to other threads (like
    /// workers) or close the resource.
    fn handover_listener(&mut self, token: Token, listener: Self::Listener);

    /// Method called by the reactor upon receiving [`Action::UnregisterTransport`].
    ///
    /// Passes the transport resource to the [`ReactionHandler`] when it is already not a part of the
    /// reactor poll. From this point of time it is safe to send the resource to other threads
    /// (like workers) or close the resource.
    fn handover_transport(&mut self, token: Token, transport: Self::Transport);
}

/// High-level reactor API wrapping reactor [`Runtime`] into a thread and providing basic thread
/// management for it.
///
/// Apps running the [`Reactor`] can interface it and a [`ReactionHandler`] via use of the `Controller`
/// API.
pub struct Reactor {
    thread: JoinHandle<()>,
    controller: Controller,
}

impl Reactor {
    /// Creates new reactor and a service exposing the [`ReactionHandler`] to
    /// the reactor.
    ///
    /// The service is sent to the newly created reactor thread which runs the
    /// reactor [`Runtime`].
    #[cfg(test)]
    pub fn new<H>(service: H, thread_name: String) -> Result<Self, io::Error>
    where
        H: 'static + ReactionHandler,
    {
        Self::with(|_| Ok(service), thread_name)
    }

    /// Creates a new reactor, for a service built with the reactor's
    /// [`Controller`] in hand: `service` makes it before the reactor's thread
    /// starts, so the service can hand the controller to threads of its own
    /// before any event reaches it.
    pub fn with<H>(
        service: impl FnOnce(Controller) -> Result<H, io::Error>,
        thread_name: String,
    ) -> Result<Self, io::Error>
    where
        H: 'static + ReactionHandler,
    {
        let builder = thread::Builder::new().name(thread_name);
        let (sender, receiver) = unbounded();
        let poll = Poll::new()?;
        let controller = Controller::new(sender, Arc::new(Waker::new(poll.registry(), WAKER)?));
        let shutdown = controller.shutdown_flag();
        let service = service(controller.clone())?;

        log::debug!(target: "reactor-controller", "Initializing reactor thread…");
        let thread = builder.spawn(move || {
            let runtime = Runtime {
                service,
                poll,
                receiver,
                shutdown,
                listeners: HashMap::new(),
                transports: HashMap::new(),
                timeouts: Timer::new(),
            };

            log::info!(target: "reactor", "Entering reactor event loop");

            runtime.run();
        })?;

        // Waking up to consume actions which were provided by the service on launch
        controller.wake()?;

        Ok(Self { thread, controller })
    }

    /// Provides a `Controller` that can be used to send events to
    /// [`ReactionHandler`] via self.
    pub fn controller(&self) -> Controller {
        self.controller.clone()
    }

    /// Joins the reactor thread.
    pub fn join(self) -> thread::Result<()> {
        self.thread.join()
    }
}

/// Internal [`Reactor`] runtime which is run in a dedicated thread.
///
/// This runtime structure *does not* spawn a thread and is *blocking*.
/// It implements the actual reactor event loop.
pub struct Runtime<H: ReactionHandler> {
    service: H,
    poll: Poll,
    receiver: Receiver<ControlMessage>,
    /// Set by the controller's shutdown, which the reactor doesn't wait to read
    /// from `receiver`.
    shutdown: ShutdownFlag,
    listeners: HashMap<Token, H::Listener>,
    transports: HashMap<Token, H::Transport>,
    timeouts: Timer,
}

impl<H: ReactionHandler> Runtime<H> {
    fn register_interests(&mut self) -> io::Result<()> {
        let registry = self.poll.registry();
        for (id, res) in self.listeners.iter_mut() {
            match res.interests() {
                None => registry.deregister(res)?,
                Some(interests) => registry.reregister(res, *id, interests)?,
            };
        }
        for (id, res) in self.transports.iter_mut() {
            match res.interests() {
                None => registry.deregister(res)?,
                Some(interests) => registry.reregister(res, *id, interests)?,
            };
        }
        Ok(())
    }

    /// Whether the reactor must end now: its handler has stopped, or a shutdown has been
    /// asked through its controller. It is asked after every call into the handler, between
    /// events and before every control message, so that a shutdown doesn't wait for the rest
    /// of the turn it arrives in, nor for the commands queued before it: those are dropped
    /// with the reactor.
    fn ending(&mut self) -> bool {
        // The handler first: a handler that has stopped records why as it is asked.
        self.service.stopped() || self.shutdown.is_set()
    }

    fn run(mut self) {
        loop {
            let timeout = self
                .timeouts
                .next_expiring_from(Instant::now())
                .unwrap_or(WAIT_TIMEOUT);

            self.register_interests()
                .expect("registering interests must work to ensure correct operation");

            log::trace!(target: "reactor", "Polling with timeout {timeout:?}");

            let mut events = Events::with_capacity(1024);

            // Block and wait for I/O events, wake by other threads, or timeout.
            let res = self.poll.poll(&mut events, Some(timeout));

            // This instant allows to measure the time spent by the service
            // to handle the result of polling.
            let tick = Instant::now();

            // Inform the service that time has advanced.
            self.service.tick();
            if self.ending() {
                return self.handle_shutdown();
            }

            // Inform the service about errors during polling.
            if let Err(err) = res {
                log::warn!(target: "reactor", "Failure during polling: {err}");
                self.service.handle_error(Error::Poll(err));
                if self.ending() {
                    return self.handle_shutdown();
                }
            }

            // Inform the service that some timers have reacted.
            // The way this is currently used basically ignores which
            // timers have expired. As long as *something* timed out,
            // the service is informed.
            let timers_fired = self.timeouts.remove_expired_by(tick);
            if timers_fired > 0 {
                log::trace!(target: "reactor", "Timer has fired");
                self.service.timer_reacted();
                if self.ending() {
                    return self.handle_shutdown();
                }
            }

            let Some(awoken) = self.handle_events(tick, events) else {
                return self.handle_shutdown();
            };
            if awoken {
                // If a wake event was emitted, eagerly consume all control messages.
                loop {
                    use ControlMessage::*;
                    use TryRecvError::*;

                    // Asked before every command: a shutdown goes ahead of the commands
                    // queued before it, and a handler that has stopped is handed no more.
                    if self.ending() {
                        return self.handle_shutdown();
                    }
                    match self.receiver.try_recv() {
                        Ok(Command(cmd)) => self.service.handle_command(*cmd),
                        Ok(Shutdown) => return self.handle_shutdown(),
                        Err(Empty) => break,
                        Err(Disconnected) => panic!("control channel disconnected unexpectedly"),
                    }
                }
            }

            let duration = Instant::now().duration_since(tick);
            if duration > LAG_TIMEOUT {
                log::debug!(target: "reactor", "Service was busy {:?} which exceeds the timeout of {:?}", duration, LAG_TIMEOUT);
            }

            self.handle_actions(tick);
            if self.ending() {
                return self.handle_shutdown();
            }
        }
    }

    /// # Returns
    ///
    /// Whether one of the events was originated from the waker, or `None` once the handler
    /// has stopped, or a shutdown has been asked: the events after it aren't handed to it.
    fn handle_events(&mut self, instant: Instant, events: Events) -> Option<bool> {
        log::trace!(target: "reactor", "Handling events");
        let mut awoken = false;
        let mut deregistered = Vec::new();

        for event in events.into_iter() {
            if self.ending() {
                return None;
            }
            let token = event.token();

            if token == WAKER {
                log::trace!(target: "reactor", "Awoken by the controller");
                awoken = true;
            } else if self.listeners.contains_key(&token) {
                log::trace!(target: "reactor", token=token.0; "Event from listener with token {}: {:?}", token.0, event);
                if !event.is_error() {
                    let listener = self
                        .listeners
                        .get_mut(&token)
                        .expect("resource disappeared");
                    for service_event in listener.handle(event) {
                        self.service.listener_reacted(token, service_event, instant);
                        if self.ending() {
                            return None;
                        }
                    }
                } else {
                    let listener = self.deregister_listener(token).unwrap_or_else(|| {
                        panic!("listener with token {} has disappeared", token.0)
                    });
                    self.service
                        .handle_error(Error::ListenerDisconnect(token, listener));
                    if self.ending() {
                        return None;
                    }
                    deregistered.push(token);
                }
            } else if self.transports.contains_key(&token) {
                log::trace!(target: "reactor", token=token.0; "Event from transport with token {}: {:?}", token.0, event);
                if !event.is_error() {
                    let transport = self
                        .transports
                        .get_mut(&token)
                        .expect("resource disappeared");
                    for service_event in transport.handle(event) {
                        self.service
                            .transport_reacted(token, service_event, instant);
                        if self.ending() {
                            return None;
                        }
                    }
                } else {
                    let transport = self.deregister_transport(token).unwrap_or_else(|| {
                        panic!("transport with token {} has disappeared", token.0)
                    });
                    self.service
                        .handle_error(Error::TransportDisconnect(token, transport));
                    if self.ending() {
                        return None;
                    }
                    deregistered.push(token);
                }
            } else if !deregistered.contains(&token) {
                log::debug!(target: "reactor", token=token.0; "Event from unknown token {}: {:?}", token.0, event);
            }
        }

        Some(awoken)
    }

    /// Applies the handler's actions, one at a time, until it has none left. Once the reactor
    /// must end ([`Runtime::ending`]), it takes only the actions the handler has committed
    /// to ([`ReactionHandler::has_committed_actions`]), so that the work an action belongs
    /// to is applied whole, and none after them.
    fn handle_actions(&mut self, instant: Instant) {
        loop {
            if self.ending() && !self.service.has_committed_actions() {
                break;
            }
            let Some(action) = self.service.next() else {
                break;
            };
            log::trace!(target: "reactor", "Handling action {action} from the service");

            // Deadlock may happen here if the service will generate events over and over
            // in the handle_* calls we may never get out of this loop
            if let Err(err) = self.handle_action(action, instant) {
                log::warn!(target: "reactor", "Failure: {err}");
                self.service.handle_error(err);
            }
        }
    }

    fn handle_action(
        &mut self,
        action: Action<H::Listener, H::Transport>,
        instant: Instant,
    ) -> Result<(), Error<H::Listener, H::Transport>> {
        match action {
            Action::RegisterListener(token, mut listener) => {
                log::trace!(target: "reactor", token=token.0; "Registering listener {:?} with token {}", listener, token.0);

                self.poll
                    .registry()
                    .register(&mut listener, token, Interest::READABLE)
                    .map_err(Error::Registration)?;
                self.listeners.insert(token, listener);
                self.service
                    .listener_registered(token, &self.listeners[&token]);
            }
            Action::RegisterTransport(token, mut transport) => {
                log::debug!(target: "reactor", token=token.0; "Registering transport");

                self.poll
                    .registry()
                    .register(&mut transport, token, Interest::READABLE)
                    .map_err(Error::Registration)?;
                self.transports.insert(token, transport);
                self.service
                    .transport_registered(token, &self.transports[&token]);
            }
            Action::UnregisterListener(token) => {
                let Some(listener) = self.deregister_listener(token) else {
                    return Ok(());
                };

                log::debug!(target: "reactor", token=token.0; "Handing over listener {listener:?} with token {}", token.0);
                self.service.handover_listener(token, listener);
            }
            Action::UnregisterTransport(token) => {
                let Some(transport) = self.deregister_transport(token) else {
                    return Ok(());
                };

                log::debug!(target: "reactor", token=token.0; "Handing over transport {transport:?} with token {}", token.0);
                self.service.handover_transport(token, transport);
            }
            Action::Send(token, data) => {
                log::trace!(target: "reactor", token=token.0; "Sending {} bytes to {token:?}", data.len());

                if let Some(transport) = self.transports.get_mut(&token) {
                    transport.buffer_write(&data);
                } else {
                    log::debug!(target: "reactor", token=token.0; "No transport with token {token:?} is known!");
                }
            }
            Action::SetTimer(duration) => {
                log::trace!(target: "reactor", "Adding timer {duration:?} from now");

                self.timeouts.set_timeout(duration, instant);
            }
        }
        Ok(())
    }

    fn handle_shutdown(self) {
        log::info!(target: "reactor", "Shutdown");
    }

    fn deregister_listener(&mut self, token: Token) -> Option<H::Listener> {
        let Some(mut source) = self.listeners.remove(&token) else {
            log::debug!(target: "reactor", token=token.0; "Deregistering non-registered listener with token {}", token.0);
            return None;
        };

        if let Err(err) = self.poll.registry().deregister(&mut source) {
            log::debug!(target: "reactor", token=token.0; "Failed to deregister listener with token {} from mio: {err}", token.0);
        }

        Some(source)
    }

    fn deregister_transport(&mut self, token: Token) -> Option<H::Transport> {
        let Some(mut source) = self.transports.remove(&token) else {
            log::debug!(target: "reactor", token=token.0; "Deregistering non-registered transport with token {}", token.0);
            return None;
        };

        if let Err(err) = self.poll.registry().deregister(&mut source) {
            log::debug!(target: "reactor", token=token.0; "Failed to deregister transport with token {} from mio: {err}", token.0);
        }

        Some(source)
    }
}

#[cfg(test)]
mod test {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};

    use crossbeam_channel as chan;

    use super::*;

    type TestTransport = Transport<crate::wire::WireSession>;

    /// A handler whose first tick waits at `barrier`, then stops.
    struct Stopping {
        barrier: Arc<Barrier>,
        stopped: bool,
        commands: Arc<AtomicBool>,
    }

    impl Iterator for Stopping {
        type Item = Action<Listener, TestTransport>;

        fn next(&mut self) -> Option<Self::Item> {
            None
        }
    }

    impl ReactionHandler for Stopping {
        type Listener = Listener;
        type Transport = TestTransport;

        fn tick(&mut self) {
            if !self.stopped {
                self.barrier.wait();
                self.stopped = true;
            }
        }

        fn stopped(&mut self) -> bool {
            self.stopped
        }

        fn timer_reacted(&mut self) {}

        fn listener_reacted(
            &mut self,
            _: Token,
            _: <Listener as EventHandler>::Reaction,
            _: Instant,
        ) {
        }

        fn transport_reacted(
            &mut self,
            _: Token,
            _: <TestTransport as EventHandler>::Reaction,
            _: Instant,
        ) {
        }

        fn listener_registered(&mut self, _: Token, _: &Listener) {}

        fn transport_registered(&mut self, _: Token, _: &TestTransport) {}

        fn handle_command(&mut self, _: wire::Control) {
            self.commands.store(true, Ordering::SeqCst);
        }

        fn handle_error(&mut self, _: Error<Listener, TestTransport>) {}

        fn handover_listener(&mut self, _: Token, _: Listener) {}

        fn handover_transport(&mut self, _: Token, _: TestTransport) {}
    }

    // heartwood#12, review round 1: once the handler has stopped, the reactor
    // hands it nothing more, a command queued before it stopped included,
    // and a shutdown queued behind that command doesn't take the stop's
    // place.
    #[test]
    fn a_stopped_handler_gets_no_queued_command() {
        for shutdown in [false, true] {
            let barrier = Arc::new(Barrier::new(2));
            let commands = Arc::new(AtomicBool::new(false));
            let reactor = Reactor::new(
                Stopping {
                    barrier: barrier.clone(),
                    stopped: false,
                    commands: commands.clone(),
                },
                "test".to_owned(),
            )
            .unwrap();
            let controller = reactor.controller();
            controller
                .cmd(wire::Control::User(
                    protocol::service::Command::AnnounceInventory,
                ))
                .unwrap();
            if shutdown {
                controller.clone().shutdown().ok();
            }
            // The first tick goes on, and the handler stops.
            barrier.wait();
            reactor.join().unwrap();
            assert!(
                !commands.load(Ordering::SeqCst),
                "a queued command ran after the handler had stopped (shutdown queued: {shutdown})"
            );
        }
    }

    /// How long each of [`Slow`]'s listener reactions and commands takes, as
    /// a busy node's announcements do.
    const DELAY: Duration = Duration::from_millis(50);

    /// Where [`Slow`] waits for the test, which asks a shutdown meanwhile.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Pause {
        /// At its n-th listener reaction, from 1.
        Reaction(usize),
        /// At its n-th command, from 1.
        Command(usize),
        /// At its n-th listener registered, from 1.
        Registered(usize),
    }

    /// A handler each of whose listener reactions and commands takes
    /// [`DELAY`], but for the one at `pause`, which waits for the test
    /// instead. It registers `listeners` on launch, the first `committed` of
    /// them as committed actions. It counts the reactions, commands and
    /// registrations it is handed, and every call into it once `asked` is set.
    struct Slow {
        listeners: Vec<Listener>,
        committed: usize,
        handed_out: usize,
        pause: Pause,
        paused: chan::Sender<()>,
        resume: chan::Receiver<()>,
        asked: Arc<AtomicBool>,
        reactions: Arc<AtomicUsize>,
        commands: Arc<AtomicUsize>,
        registered: Arc<AtomicUsize>,
        after: Arc<AtomicUsize>,
    }

    impl Slow {
        /// Counts a call made into the handler after the shutdown was asked.
        fn handed(&self) {
            if self.asked.load(Ordering::SeqCst) {
                self.after.fetch_add(1, Ordering::SeqCst);
            }
        }

        /// One reaction, command or registration: at the pause, waits for
        /// the test; otherwise a reaction or a command takes [`DELAY`].
        fn work(&self, at: Pause) {
            if at == self.pause {
                self.paused.send(()).unwrap();
                self.resume.recv().unwrap();
            } else if !matches!(at, Pause::Registered(_)) {
                thread::sleep(DELAY);
            }
        }
    }

    impl Iterator for Slow {
        type Item = Action<Listener, TestTransport>;

        fn next(&mut self) -> Option<Self::Item> {
            self.handed();
            let listener = self.listeners.pop()?;
            self.handed_out += 1;
            Some(Action::RegisterListener(
                Token(self.listeners.len() + 1),
                listener,
            ))
        }
    }

    impl ReactionHandler for Slow {
        type Listener = Listener;
        type Transport = TestTransport;

        fn tick(&mut self) {
            self.handed();
        }

        fn has_committed_actions(&self) -> bool {
            self.handed_out < self.committed && !self.listeners.is_empty()
        }

        fn timer_reacted(&mut self) {
            self.handed();
        }

        fn listener_reacted(
            &mut self,
            _: Token,
            _: <Listener as EventHandler>::Reaction,
            _: Instant,
        ) {
            self.handed();
            let n = self.reactions.fetch_add(1, Ordering::SeqCst) + 1;
            self.work(Pause::Reaction(n));
        }

        fn transport_reacted(
            &mut self,
            _: Token,
            _: <TestTransport as EventHandler>::Reaction,
            _: Instant,
        ) {
            self.handed();
        }

        fn listener_registered(&mut self, _: Token, _: &Listener) {
            self.handed();
            let n = self.registered.fetch_add(1, Ordering::SeqCst) + 1;
            self.work(Pause::Registered(n));
        }

        fn transport_registered(&mut self, _: Token, _: &TestTransport) {
            self.handed();
        }

        fn handle_command(&mut self, _: wire::Control) {
            self.handed();
            let n = self.commands.fetch_add(1, Ordering::SeqCst) + 1;
            self.work(Pause::Command(n));
        }

        fn handle_error(&mut self, _: Error<Listener, TestTransport>) {
            self.handed();
        }

        fn handover_listener(&mut self, _: Token, _: Listener) {
            self.handed();
        }

        fn handover_transport(&mut self, _: Token, _: TestTransport) {
            self.handed();
        }
    }

    /// What [`stop_at`] saw.
    struct Stop {
        /// The listener reactions handed to the handler.
        reactions: usize,
        /// The commands handed to it.
        commands: usize,
        /// The listeners registered.
        registered: usize,
        /// The calls into it after the shutdown was asked.
        after: usize,
        /// From the paused call's return to the reactor thread's end.
        joined: Duration,
    }

    /// Runs a [`Slow`] handler over `listeners`, the first `committed` of
    /// them registered as committed actions, and sends it `commands` commands. While it is paused at `pause`, the shutdown is asked through
    /// the reactor's controller; then the handler goes on, and the reactor's
    /// thread is joined.
    fn stop_at(listeners: Vec<Listener>, committed: usize, commands: usize, pause: Pause) -> Stop {
        let (paused, at_pause) = chan::bounded(1);
        let (go_on, resume) = chan::bounded(1);
        let asked = Arc::new(AtomicBool::new(false));
        let (reactions, handled, after) = (Arc::default(), Arc::default(), Arc::default());
        let registered = Arc::default();
        let reactor = Reactor::new(
            Slow {
                listeners,
                committed,
                handed_out: 0,
                pause,
                paused,
                resume,
                asked: asked.clone(),
                reactions: Arc::clone(&reactions),
                commands: Arc::clone(&handled),
                registered: Arc::clone(&registered),
                after: Arc::clone(&after),
            },
            "test".to_owned(),
        )
        .unwrap();
        let controller = reactor.controller();
        for _ in 0..commands {
            controller
                .cmd(wire::Control::User(
                    protocol::service::Command::AnnounceInventory,
                ))
                .unwrap();
        }
        at_pause
            .recv_timeout(Duration::from_secs(60))
            .expect("the handler reaches its pause");
        asked.store(true, Ordering::SeqCst);
        controller.shutdown().ok();
        let resumed = Instant::now();
        go_on.send(()).unwrap();
        reactor.join().unwrap();
        Stop {
            reactions: reactions.load(Ordering::SeqCst),
            commands: handled.load(Ordering::SeqCst),
            registered: registered.load(Ordering::SeqCst),
            after: after.load(Ordering::SeqCst),
            joined: resumed.elapsed(),
        }
    }

    // freedom-core #612: a shutdown doesn't wait for the rest of the turn it
    // arrives in. Every one of 32 listeners has a connection waiting when the
    // reactor starts, and each reaction takes 50 ms; the shutdown is asked
    // while the third is handled. The reactor hands the handler nothing more,
    // and its thread ends at once, not after the 1.45 s the other 29 take.
    #[test]
    fn a_shutdown_preempts_the_events_of_its_turn() {
        const LISTENERS: usize = 32;
        const PAUSE: usize = 3;

        let mut listeners = Vec::new();
        let mut clients = Vec::new();
        for _ in 0..LISTENERS {
            let listener = Listener::bind(([127, 0, 0, 1], 0).into()).unwrap();
            clients.push(std::net::TcpStream::connect(listener.local_addr()).unwrap());
            listeners.push(listener);
        }
        let stop = stop_at(listeners, 0, 0, Pause::Reaction(PAUSE));

        assert_eq!(stop.after, 0, "the handler was called after the shutdown");
        assert_eq!(stop.reactions, PAUSE);
        let rest = DELAY * (LISTENERS - PAUSE) as u32;
        assert!(
            stop.joined < rest / 2,
            "the reactor ended {:?} after the stop; the events after it take {rest:?}",
            stop.joined
        );
    }

    // freedom-core #612: a shutdown goes ahead of the commands queued before
    // it. 32 commands of 50 ms each are queued, and the shutdown is asked
    // while the first is handled: the other 31 are dropped with the reactor.
    #[test]
    fn a_shutdown_goes_ahead_of_queued_commands() {
        const COMMANDS: usize = 32;

        let stop = stop_at(Vec::new(), 0, COMMANDS, Pause::Command(1));

        assert_eq!(stop.after, 0, "the handler was called after the shutdown");
        assert_eq!(stop.commands, 1);
        let rest = DELAY * (COMMANDS - 1) as u32;
        assert!(
            stop.joined < rest / 2,
            "the reactor ended {:?} after the stop; the commands after it take {rest:?}",
            stop.joined
        );
    }

    // Review of heartwood #36, round 1: a shutdown stops the drain of the
    // handler's actions. The handler has 32 listeners to register on launch;
    // the shutdown is asked while the third registration is handed over. No
    // action is taken from the handler after it, and none is applied.
    #[test]
    fn a_shutdown_stops_the_action_drain() {
        const LISTENERS: usize = 32;
        const PAUSE: usize = 3;

        let listeners = (0..LISTENERS)
            .map(|_| Listener::bind(([127, 0, 0, 1], 0).into()).unwrap())
            .collect();
        let stop = stop_at(listeners, 0, 0, Pause::Registered(PAUSE));

        assert_eq!(stop.after, 0, "the handler was called after the shutdown");
        assert_eq!(stop.registered, PAUSE);
    }

    // Review of heartwood #36, round 2: the actions a handler has committed
    // to are still applied once the reactor must end, and none after them.
    // The first 5 of 32 registrations are committed; the shutdown is asked
    // during the third. The 4th and 5th are taken and applied, then nothing.
    #[test]
    fn a_shutdown_still_applies_committed_actions() {
        const LISTENERS: usize = 32;
        const COMMITTED: usize = 5;
        const PAUSE: usize = 3;

        let listeners = (0..LISTENERS)
            .map(|_| Listener::bind(([127, 0, 0, 1], 0).into()).unwrap())
            .collect();
        let stop = stop_at(listeners, COMMITTED, 0, Pause::Registered(PAUSE));

        assert_eq!(stop.registered, COMMITTED);
        // Taking each of the two, and its registration.
        assert_eq!(stop.after, 2 * (COMMITTED - PAUSE));
    }
}
