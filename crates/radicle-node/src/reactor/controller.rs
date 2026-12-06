use crossbeam_channel::Sender;
use mio::Waker;
use std::io;
use std::io::ErrorKind;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::wire;

/// A command which may be sent to the [`super::ReactionHandler`] from outside of the [`super::Reactor`],
/// including other threads.
///
/// The handler object is owned by the reactor runtime and executes always in the context of the
/// reactor runtime thread. Thus, if other (micro)services within the app needs to communicate
/// to the handler they have to use this data type, which usually is an enumeration for a set of
/// commands supported by the handler.
pub enum ControlMessage {
    Command(Box<wire::Control>),
    Shutdown,
}

/// Set once a shutdown has been asked of the reactor, through any clone of its
/// [`Controller`]. The reactor reads it between events, after every call into
/// its handler and before every control message, and the wire between the
/// frames of a peer's inbox, so that a shutdown doesn't wait for the rest of
/// the turn it arrives in.
#[derive(Clone, Debug, Default)]
pub struct ShutdownFlag(Arc<AtomicBool>);

impl ShutdownFlag {
    /// Whether a shutdown has been asked.
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    fn set(&self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Used by the [`crate::reactor::Reactor`] to inform the
/// [`crate::reactor::ReactionHandler`] about
/// incoming commands, sent via this [`Controller`].
#[derive(Clone)]
pub struct Controller {
    sender: Sender<ControlMessage>,
    waker: Arc<Waker>,
    shutdown: ShutdownFlag,
}

impl Controller {
    pub fn new(sender: Sender<ControlMessage>, waker: Arc<Waker>) -> Self {
        Self {
            sender,
            waker,
            shutdown: ShutdownFlag::default(),
        }
    }

    /// The flag [`Controller::shutdown`] sets, shared by every clone of this
    /// controller.
    pub fn shutdown_flag(&self) -> ShutdownFlag {
        self.shutdown.clone()
    }

    pub fn wake(&self) -> io::Result<()> {
        log::trace!(target: "reactor::controller", "Wakening the reactor");
        self.waker.wake()
    }

    pub fn cmd(&self, command: wire::Control) -> io::Result<()> {
        log::trace!(target: "reactor::controller", "Sending command {command:?} to the reactor");
        self.sender
            .send(ControlMessage::Command(Box::new(command)))
            .map_err(|_| ErrorKind::BrokenPipe)?;
        self.wake()
    }

    /// Asks the reactor to end. It ends as soon as what it is doing returns: the
    /// event, frame or control message it is handling, or the poll it waits in.
    /// It doesn't wait for the rest of its turn, nor for the commands queued
    /// before this call. Those are dropped with the reactor, and their callers
    /// see their reply channel closed; once the reactor has ended, sending a
    /// command fails.
    pub fn shutdown(self) -> Result<(), Self> {
        log::info!(target: "reactor::controller", "Initiating reactor shutdown…");
        self.shutdown.set();
        let res1 = self.sender.send(ControlMessage::Shutdown);
        let res2 = self.wake();
        res1.or(res2).map_err(|_| self)
    }
}
