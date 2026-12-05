//! The reconciliation driver: design 0008's repairs, run as units in order,
//! each recorded in progress before it starts.
//!
//! [`run`] reconciles a storage at a start, before a node runs on it: its
//! temporary clones and its repositories' ref lock files, always; and, when
//! the dirty marker was present, the namespaces it names, in every
//! repository, and every COB cache. [`Repair`] is the repair of one
//! repository, one unit a step: [`run`] runs one for each repository, and
//! the host runs one online after an uncertain write ([`Repair::online`]).
//!
//! - **A unit** is recorded in progress before it starts ([`State::start`]),
//!   and its record cleared once it returns. The host's [`Watch`] is told of
//!   each, for its watchdog. The deadline and the cancel token ([`Stop`]) are
//!   checked between units, and within a COB's materialization, between its
//!   changes; only a cut off batch's commit runs after either. A COB stopped
//!   within is not staged, and runs again.
//! - **The cache rebuild** takes each COB's tips from its remotes' verified
//!   signed refs alone, scanned into a worklist first, and loads it
//!   strictly, within [`cache::LIMITS`]: a COB the store fails to read
//!   quarantines its repository's cache, and so does one past the limits.
//!   What heartwood's own load leaves out as the history's (a commit that
//!   doesn't load as a change, a change whose signature doesn't verify or
//!   whose actions don't apply, a COB whose root is so) is left out as
//!   heartwood leaves it out, and reported ([`Did::left_out`],
//!   [`Report::left_out`]): it is the history's, the same on every node that
//!   holds it, not a failure of the repository's data.
//! - **The escape.** A unit a process ended during
//!   ([`State::interrupted`]) runs again in its smallest form: one ref at a
//!   time for the refs that namespace unit held, one remote and one COB tip
//!   at a time for what that scan unit held, and one COB a batch for the
//!   COBs that batch held. Each unit keeps its history of starts until it
//!   completes, whatever other units run or processes end in between: a
//!   unit in progress when two processes ended quarantines its repository
//!   instead of running a third time. A unit that fails with an error
//!   quarantines it at once.
//! - **Failures outside any one repository,** of the storage directory, the
//!   progress state or the quarantine record, are an [`Error`]: nothing is
//!   deleted to make the start succeed.
//! - **Reports** give counts and repository IDs, never paths inside a
//!   repository.

use std::collections::{BTreeSet, VecDeque};
use std::ffi::OsString;
use std::io;
use std::str::FromStr as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use localtime::LocalTime;
use thiserror::Error;

use crate::cob::ObjectId;
use crate::crypto;
use crate::git::Oid;
use crate::prelude::{NodeId, RepoId};
use crate::storage::git::{Repository, Storage};
use crate::storage::{ReadRepository as _, ReadStorage as _};

use super::cache;
use super::namespace::{self, Authority, Check, Checkpoint, Complete, Signed};
use super::quarantine::{self, Quarantine, Record};
use super::state::{self, Publication, State, Step, Unit};

/// The quarantine records a report gives at most.
pub const REPORTED: usize = 16;

/// How many processes have started a unit when it quarantines its
/// repository instead of running: two before this one ended during it.
const POISON: u32 = 3;

/// The kinds of unit, as their in-progress records name them.
pub mod kind {
    /// Removing one temporary clone. Its position is the clone's name.
    pub const CLONE: &str = "clone";
    /// Opening a repository and reading its version.
    pub const BEGIN: &str = "begin";
    /// Removing one repository's ref lock files.
    pub const REF_LOCKS: &str = "ref-locks";
    /// Reading a namespace's version and loading its signed refs, to begin its
    /// check. Its position is the namespace.
    pub const NAMESPACE_BEGIN: &str = "namespace-begin";
    /// Checking a namespace's next refs, from a checkpoint. Its position is
    /// the namespace and the last ref checked before it, `<namespace>:<ref>`.
    pub const NAMESPACE: &str = "namespace";
    /// Re-signing the running identity's namespace. Its position is the
    /// namespace.
    pub const RESIGN: &str = "resign";
    /// Scanning the next remotes' verified signed refs into the cache
    /// rebuild's worklist, a page of their COB tips. Its position is where
    /// the scan stood before it, `<after>[:<remote>:<ref>]`: the last remote
    /// scanned whole, then the remote in progress and its last ref recorded.
    pub const CACHE_SCAN: &str = "cache-scan";
    /// Listing a cache batch's COBs from the worklist. Its position is the
    /// checkpoint it lists from, `<kind>:<id>`.
    pub const CACHE_LIST: &str = "cache-list";
    /// Materializing one COB, and staging its row. Its position is the COB,
    /// `<kind>:<id>`.
    pub const CACHE: &str = "cache";
    /// Recording a batch's checkpoint, its rows staged. Its position is the
    /// checkpoint.
    pub const CACHE_COMMIT: &str = "cache-commit";
    /// Publishing a rebuilt cache.
    pub const PUBLISH: &str = "publish";
}

/// The step a quarantine names when a repository doesn't open.
const BEGIN_STEP: &str = "begin";

/// What the host's environment must give every repository before a repair
/// opens one: libgit2's configuration outside any repository (its system,
/// XDG and global files), which every open reads. One that doesn't load, a
/// system file the process may not read for one, would fail every
/// repository alike: it is the host's failure, an [`Error`], and no
/// repository is quarantined for it.
fn host_preconditions() -> Result<(), Error> {
    #[cfg(test)]
    if tests::HOST_FAILS.get() {
        return Err(Error::Host(crate::git::raw::Error::from_str(
            "the host's configuration doesn't load (test)",
        )));
    }
    crate::git::raw::Config::open_default()
        .map(drop)
        .map_err(Error::Host)
}

/// When a run stops between units: once its token is set, or its cutoff
/// passed. No unit starts after either, but a cut off batch's commit, and a
/// COB being materialized stops between its changes.
#[derive(Clone, Debug, Default)]
pub struct Stop {
    pub cancel: Arc<AtomicBool>,
    pub cutoff: Option<Instant>,
}

impl Stop {
    /// Why no unit may start now, if one may not.
    fn now(&self) -> Option<Ending> {
        if self.cancel.load(Ordering::Acquire) {
            Some(Ending::Cancelled)
        } else if self.cutoff.is_some_and(|cutoff| Instant::now() >= cutoff) {
            Some(Ending::Deadline)
        } else {
            None
        }
    }
}

/// What the host's watchdog is told: each unit as it starts, and its end.
/// A unit that doesn't return can't be interrupted from inside the process,
/// so its time limit is the host's to enforce.
pub trait Watch {
    /// `unit` is about to start.
    fn started(&self, _unit: &Unit) {}
    /// The unit that started last has returned.
    fn ended(&self) {}
}

impl Watch for () {}

/// How a run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    /// Every repair is done, or its repository quarantined. The progress
    /// state is cleared.
    Done,
    /// The cutoff passed. The progress state is kept, for the next run.
    Deadline,
    /// The token was set. The progress state is kept.
    Cancelled,
}

/// What a run did: counts, and repository IDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub ending: Ending,
    /// Whether the dirty marker was present.
    pub dirty: bool,
    /// Temporary clones removed.
    pub clones: usize,
    /// Entries in the storage with an extension that were left alone.
    pub left: usize,
    /// Ref lock files removed.
    pub locks: usize,
    /// Namespace checks finished: clean, or stale and re-signed.
    pub namespaces: usize,
    /// The repositories whose own namespace was re-signed: each is to be
    /// announced once the node runs.
    pub resigned: Vec<RepoId>,
    /// COB caches rebuilt and published.
    pub caches: usize,
    /// How many COBs the cache rebuilds left out of their rows this run,
    /// whole or in part, as invalid, as heartwood's own load leaves them out
    /// ([`cache::LeftOut`]). Their repositories aren't quarantined for them.
    pub left_out: usize,
    /// The first of them, with their repositories, at most [`REPORTED`].
    pub left_out_first: Vec<(RepoId, cache::LeftOut)>,
    /// The repositories this run quarantined.
    pub newly_quarantined: Vec<RepoId>,
    /// How many repositories are quarantined, in all.
    pub quarantined: usize,
    /// The first of them, in the order of their IDs, at most [`REPORTED`].
    pub first: Vec<Record>,
}

/// A failure outside any one repository: reconciliation can't go on.
#[derive(Debug, Error)]
pub enum Error {
    #[error("the storage: {0}")]
    Io(#[from] io::Error),
    #[error("the reconcile state: {0}")]
    State(#[from] state::Error),
    #[error("the quarantine record: {0}")]
    Quarantine(#[from] quarantine::Error),
    #[error(transparent)]
    Fsync(#[from] super::FsyncError),
    #[error("the temporary clone {name:?} wasn't removed: {reason}")]
    Clone { name: OsString, reason: String },
    #[error("the {kind} unit at {position:?} was in progress when two processes ended")]
    Poison { kind: String, position: String },
    #[error("a repair's step ran before it began")]
    NotBegun,
    /// The host's environment fails every repository alike: libgit2's
    /// configuration outside any repository doesn't load, or a repository
    /// isn't the process's to open (libgit2's ownership check). No repository
    /// is quarantined for it.
    #[error("the host's environment: {0}")]
    Host(crate::git::raw::Error),
}

/// What a step of a repair did.
#[derive(Debug, PartialEq, Eq)]
pub enum Progress {
    /// It ran a unit, and more remain.
    More,
    /// The repair is done.
    Done,
    /// Its repository is quarantined, by this record: the repair is over.
    Quarantined(Record),
    /// No unit may start now.
    Stopped(Ending),
}

/// What a repair works with.
pub struct Context<'a, S> {
    pub storage: &'a Storage,
    /// The progress, in `cobs/cache.db`, beside the cache it rebuilds.
    pub state: &'a mut State,
    pub quarantine: &'a mut Quarantine,
    /// The running identity's key: it re-signs its own namespace, and no
    /// other. A throwaway key owns no namespace, so it signs nothing.
    pub signer: Option<&'a S>,
    pub stop: &'a Stop,
    pub watch: &'a dyn Watch,
}

/// What running a unit gave.
enum Ran<T> {
    Done(T),
    /// It failed, or was in progress when two processes ended.
    Failed(Failed),
    /// No unit may start now.
    Stopped(Ending),
}

/// Why a unit didn't finish.
enum Failed {
    /// It returned an error: the evidence.
    Error(String),
    /// It was in progress when two processes ended.
    Poison,
}

impl Failed {
    fn evidence(self) -> String {
        match self {
            Self::Error(evidence) => evidence,
            Self::Poison => "in progress when two processes ended".to_owned(),
        }
    }
}

/// A unit's work: its result, an error within the repository as its
/// evidence, or a failure outside it.
type Work<T> = Result<Result<T, String>, Error>;

impl<S> Context<'_, S> {
    /// Runs `work` as one unit, unless a unit may not start now.
    fn unit<T>(
        &mut self,
        unit: &Unit,
        work: impl FnOnce(&mut State) -> Work<T>,
    ) -> Result<Ran<T>, Error> {
        if let Some(ending) = self.stop.now() {
            return Ok(Ran::Stopped(ending));
        }
        self.run_unit(unit, work)
    }

    /// Runs `work` as one unit, whatever the stop says: recorded in progress
    /// first, and the record cleared once it returns. A unit started a third
    /// time doesn't run, and its record stays.
    fn run_unit<T>(
        &mut self,
        unit: &Unit,
        work: impl FnOnce(&mut State) -> Work<T>,
    ) -> Result<Ran<T>, Error> {
        if self.state.start(unit)? >= POISON {
            return Ok(Ran::Failed(Failed::Poison));
        }
        self.watch.started(unit);
        let result = work(&mut *self.state);
        self.watch.ended();
        // A failure outside the repository ends the unit too: only a
        // process's end counts as an attempt.
        let ended = self.state.end();
        let result = result?;
        ended?;
        Ok(match result {
            Ok(value) => Ran::Done(value),
            Err(evidence) => Ran::Failed(Failed::Error(evidence)),
        })
    }

    /// Quarantines `rid`, for `unit` of `step`, which didn't finish.
    fn quarantined(
        &mut self,
        rid: RepoId,
        kind: quarantine::Kind,
        step: &str,
        unit: &Unit,
        failed: Failed,
    ) -> Result<Progress, Error> {
        let record = self.quarantine.quarantine(
            rid,
            kind,
            step,
            Some(&format!("{}@{}", unit.kind, unit.position)),
            &failed.evidence(),
            LocalTime::now(),
        )?;
        Ok(Progress::Quarantined(record))
    }
}

/// A namespace check in progress.
struct Pass {
    namespace: NodeId,
    version: Oid,
    authority: Authority,
    signed: Signed,
    from: Checkpoint,
    /// The check's proof, once it ended stale: the next unit re-signs.
    complete: Option<Complete>,
}

/// Where a COB cache rebuild stands.
enum Rebuild {
    /// The remotes are to be scanned into the worklist, unless they have
    /// been at this version.
    Scan,
    /// The next batch is to be listed.
    List,
    /// A batch's COBs are being materialized.
    Batch(Batch),
    /// Every COB is staged: the cache is to be published.
    Publish,
}

/// A batch in progress: its COBs left to materialize, and where it stands.
/// Each COB's row is staged as it is materialized.
struct Batch {
    ids: VecDeque<ObjectId>,
    /// Whether COBs of its kind remain after it.
    more: bool,
    at: cache::Checkpoint,
    /// How many of its COBs have been materialized.
    taken: usize,
}

/// The step of a repair that runs in its smallest form, because a process
/// ended during one of its units, and for how many more pieces: as many as
/// that unit held in its usual form.
enum Small {
    /// The check of this namespace, one ref a unit.
    Namespace { namespace: NodeId, left: usize },
    /// The cache rebuild's scan, one remote and one tip a unit.
    Scan { left: usize },
    /// The cache rebuild, one COB a batch.
    Cache { left: usize },
}

/// What a repair knows once it has begun.
struct Begun {
    repo: Repository,
    version: Oid,
    done: BTreeSet<Step>,
    /// The steps that run in their smallest form: one for each of its
    /// units a process ended during, that hasn't completed since.
    small: Vec<Small>,
}

/// What a repair did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Did {
    /// Ref lock files removed.
    pub locks: usize,
    /// Namespace checks finished.
    pub namespaces: usize,
    /// Whether it re-signed the running identity's namespace.
    pub resigned: bool,
    /// Whether it published a rebuilt cache.
    pub cache: bool,
    /// How many COBs its cache rebuild left out of their rows, whole or in
    /// part, as invalid ([`cache::LeftOut`]).
    pub left_out: usize,
    /// The first of them, at most [`REPORTED`].
    pub left_out_first: Vec<cache::LeftOut>,
}

impl Did {
    /// Counts `left_out`, and keeps it among the first.
    fn left_out(&mut self, left_out: cache::LeftOut) {
        self.left_out += 1;
        if self.left_out_first.len() < REPORTED {
            self.left_out_first.push(left_out);
        }
    }
}

/// The repair of one repository, one unit a [`step`](Self::step): its ref
/// lock files, if asked; the namespaces it is given; and its COB cache, if
/// asked. Each unit's work is recorded, so a repair cut off resumes where it
/// stopped, in a new `Repair` of the same repository.
pub struct Repair {
    rid: RepoId,
    locks: bool,
    namespaces: VecDeque<NodeId>,
    cache: bool,
    publication: Publication,
    begun: Option<Begun>,
    pass: Option<Pass>,
    rebuild: Rebuild,
    did: Did,
}

impl Repair {
    /// The repair of `rid` at a start: its ref lock files; and, when the dirty
    /// marker was present and names `dirty`, those namespaces and its COB
    /// cache.
    pub fn start(rid: RepoId, dirty: Option<&BTreeSet<NodeId>>) -> Self {
        Self {
            rid,
            locks: true,
            namespaces: dirty.into_iter().flatten().copied().collect(),
            cache: dirty.is_some(),
            publication: Publication::Start,
            begun: None,
            pass: None,
            rebuild: Rebuild::Scan,
            did: Did::default(),
        }
    }

    /// The repair of `rid` online, while the node runs, after an uncertain
    /// write by `own`, the running identity: its namespace, then its COB
    /// cache, whose publication deletes the repository's progress. The host
    /// runs it with the repository gated, and the dirty marker present.
    pub fn online(rid: RepoId, own: NodeId) -> Self {
        Self {
            rid,
            locks: false,
            namespaces: [own].into(),
            cache: true,
            publication: Publication::Online,
            begun: None,
            pass: None,
            rebuild: Rebuild::Scan,
            did: Did::default(),
        }
    }

    /// The repository it repairs.
    pub fn rid(&self) -> RepoId {
        self.rid
    }

    /// What it has done so far.
    pub fn did(&self) -> &Did {
        &self.did
    }

    /// Runs the repair's next unit.
    pub fn step<S: crypto::Signer>(&mut self, cx: &mut Context<'_, S>) -> Result<Progress, Error> {
        let Some(begun) = &mut self.begun else {
            return self.begin(cx);
        };
        if self.locks && !begun.done.contains(&Step::RefLocks) {
            return self.ref_locks(cx);
        }
        if !begun.done.contains(&Step::Namespaces) {
            if self.pass.is_some() || !self.namespaces.is_empty() {
                return self.namespace(cx);
            }
            // An online repair records no step: its namespace is the running
            // identity's alone, and a start's marker may name more.
            if self.publication == Publication::Start {
                cx.state.finish(&self.rid, Step::Namespaces)?;
            }
            begun.done.insert(Step::Namespaces);
        }
        if self.cache && !begun.done.contains(&Step::Cache) {
            return self.rebuild(cx);
        }
        Ok(Progress::Done)
    }

    /// Opens the repository and begins, or resumes, its repair at its
    /// version, as a unit.
    fn begin<S>(&mut self, cx: &mut Context<'_, S>) -> Result<Progress, Error> {
        super::enable_fsync()?;
        host_preconditions()?;
        let rid = self.rid;
        // The units of this repository processes ended during, as this one
        // opened the state.
        let small = cx
            .state
            .interrupted()
            .iter()
            .filter(|interrupted| interrupted.unit.rid == rid)
            .filter_map(|interrupted| small(&interrupted.unit))
            .collect::<Vec<_>>();
        let unit = Unit {
            rid,
            kind: kind::BEGIN.to_owned(),
            position: String::new(),
        };
        let storage = cx.storage;
        let ran = cx.unit(&unit, |state| {
            let repo = match storage.repository(rid) {
                Ok(repo) => repo,
                // Not the process's to open: the host's, not the repository's.
                Err(crate::storage::RepositoryError::Git(e))
                    if e.code() == crate::git::raw::ErrorCode::Owner =>
                {
                    return Err(Error::Host(e));
                }
                Err(e) => return Ok(Err(e.to_string())),
            };
            let version = match state::version(&repo) {
                Ok(version) => version,
                Err(e) => return Ok(Err(e.to_string())),
            };
            let done = state.begin(&rid, version)?;
            Ok(Ok(Begun {
                repo,
                version,
                done,
                small,
            }))
        })?;
        match ran {
            Ran::Done(begun) => {
                self.begun = Some(begun);
                Ok(Progress::More)
            }
            Ran::Failed(failed) => {
                cx.quarantined(rid, quarantine::Kind::Namespace, BEGIN_STEP, &unit, failed)
            }
            Ran::Stopped(ending) => Ok(Progress::Stopped(ending)),
        }
    }

    /// Removes the repository's ref lock files, as a unit.
    fn ref_locks<S>(&mut self, cx: &mut Context<'_, S>) -> Result<Progress, Error> {
        let rid = self.rid;
        let begun = self.begun.as_mut().ok_or(Error::NotBegun)?;
        let unit = Unit {
            rid,
            kind: kind::REF_LOCKS.to_owned(),
            position: String::new(),
        };
        let path = begun.repo.path().to_path_buf();
        let ran = cx.unit(&unit, |state| {
            let removed = match super::remove_ref_locks(&path) {
                Ok(removed) => removed,
                Err(e) => return Ok(Err(e.to_string())),
            };
            state.finish(&rid, Step::RefLocks)?;
            Ok(Ok(removed))
        })?;
        match ran {
            Ran::Done(removed) => {
                begun.done.insert(Step::RefLocks);
                self.did.locks += removed;
                Ok(Progress::More)
            }
            Ran::Failed(failed) => cx.quarantined(
                rid,
                quarantine::Kind::Namespace,
                Step::RefLocks.as_str(),
                &unit,
                failed,
            ),
            Ran::Stopped(ending) => Ok(Progress::Stopped(ending)),
        }
    }

    /// The next unit of the namespace checks.
    fn namespace<S: crypto::Signer>(&mut self, cx: &mut Context<'_, S>) -> Result<Progress, Error> {
        let rid = self.rid;
        let begun = self.begun.as_mut().ok_or(Error::NotBegun)?;
        let signer = cx.signer;
        let step = Step::Namespaces.as_str();

        // Begin the next namespace's check: its version, its authority, its
        // checkpoint, and its signed refs, loaded once for the pass.
        let Some(pass) = &mut self.pass else {
            let Some(&namespace) = self.namespaces.front() else {
                return Ok(Progress::More);
            };
            let unit = Unit {
                rid,
                kind: kind::NAMESPACE_BEGIN.to_owned(),
                position: namespace.to_string(),
            };
            let authority = Authority::of(&namespace, signer.map(|signer| signer.public_key()));
            let repo = &begun.repo;
            let ran = cx.unit(&unit, |state| {
                let version = match namespace::version(repo, &namespace) {
                    Ok(version) => version,
                    Err(e) => return Ok(Err(e.to_string())),
                };
                let from = state
                    .checkpoint(&rid, &namespace, version, authority)?
                    .unwrap_or_default();
                Ok(Signed::load(repo, &namespace)
                    .map(|signed| (version, from, signed))
                    .map_err(|e| e.to_string()))
            })?;
            return match ran {
                Ran::Done((version, from, signed)) => {
                    self.namespaces.pop_front();
                    self.pass = Some(Pass {
                        namespace,
                        version,
                        authority,
                        signed,
                        from,
                        complete: None,
                    });
                    Ok(Progress::More)
                }
                Ran::Failed(failed) => {
                    cx.quarantined(rid, quarantine::Kind::Namespace, step, &unit, failed)
                }
                Ran::Stopped(ending) => Ok(Progress::Stopped(ending)),
            };
        };

        // The check found the namespace stale: re-sign it, with its own key.
        if pass.complete.is_some() {
            if let Some(ending) = cx.stop.now() {
                return Ok(Progress::Stopped(ending));
            }
            let Some(complete) = pass.complete.take() else {
                return Ok(Progress::More);
            };
            let unit = Unit {
                rid,
                kind: kind::RESIGN.to_owned(),
                position: pass.namespace.to_string(),
            };
            let storage = cx.storage;
            let done = &begun.done;
            let ran = cx.run_unit(&unit, |state| {
                let Some(signer) = signer else {
                    return Ok(Err("no key to re-sign with".to_owned()));
                };
                if let Err(e) = namespace::resign(storage, rid, complete, signer) {
                    return Ok(Err(e.to_string()));
                }
                // The refs changed, and with them the repository's version:
                // its repair goes on at the new one, with what it finished
                // before recorded again.
                let version = match storage
                    .repository(rid)
                    .map_err(|e| e.to_string())
                    .and_then(|repo| state::version(&repo).map_err(|e| e.to_string()))
                {
                    Ok(version) => version,
                    Err(e) => return Ok(Err(e)),
                };
                state.begin(&rid, version)?;
                if done.contains(&Step::RefLocks) {
                    state.finish(&rid, Step::RefLocks)?;
                }
                Ok(Ok(version))
            })?;
            return match ran {
                Ran::Done(version) => {
                    begun.version = version;
                    self.did.namespaces += 1;
                    self.did.resigned = true;
                    self.pass = None;
                    Ok(Progress::More)
                }
                Ran::Failed(failed) => {
                    cx.quarantined(rid, quarantine::Kind::Namespace, step, &unit, failed)
                }
                Ran::Stopped(ending) => Ok(Progress::Stopped(ending)),
            };
        }

        // The check's next refs, from its checkpoint.
        let limit = match begun.small.iter_mut().find_map(|small| match small {
            Small::Namespace { namespace, left } if *namespace == pass.namespace && *left > 0 => {
                Some(left)
            }
            _ => None,
        }) {
            Some(left) => {
                *left -= 1;
                1
            }
            None => namespace::UNIT_REFS,
        };
        let unit = Unit {
            rid,
            kind: kind::NAMESPACE.to_owned(),
            position: format!(
                "{}:{}",
                pass.namespace,
                pass.from.after.as_ref().map_or("", |after| after.as_str())
            ),
        };
        let repo = &begun.repo;
        let (namespace, version, authority) = (pass.namespace, pass.version, pass.authority);
        let (signed, from) = (&pass.signed, &pass.from);
        let ran = cx.unit(&unit, |state| {
            let check = match namespace::check(repo, signed, authority, from, limit) {
                Ok(check) => check,
                Err(e) => return Ok(Err(e.to_string())),
            };
            if let Check::Continue(next) = &check {
                state.save_checkpoint(&rid, &namespace, version, authority, next)?;
            }
            Ok(Ok(check))
        })?;
        match ran {
            Ran::Done(Check::Continue(next)) => {
                pass.from = next;
                Ok(Progress::More)
            }
            Ran::Done(Check::Clean) => {
                self.did.namespaces += 1;
                self.pass = None;
                Ok(Progress::More)
            }
            Ran::Done(Check::Stale(complete)) => {
                pass.complete = Some(complete);
                Ok(Progress::More)
            }
            Ran::Done(Check::Quarantine(problem)) => cx.quarantined(
                rid,
                quarantine::Kind::Namespace,
                step,
                &unit,
                Failed::Error(format!("{problem:?}")),
            ),
            Ran::Failed(failed) => {
                cx.quarantined(rid, quarantine::Kind::Namespace, step, &unit, failed)
            }
            Ran::Stopped(ending) => Ok(Progress::Stopped(ending)),
        }
    }

    /// The next unit of the COB cache rebuild.
    fn rebuild<S>(&mut self, cx: &mut Context<'_, S>) -> Result<Progress, Error> {
        let rid = self.rid;
        let begun = self.begun.as_mut().ok_or(Error::NotBegun)?;
        let publication = self.publication;
        let version = begun.version;
        let step = Step::Cache.as_str();

        if let Rebuild::Scan = self.rebuild {
            // A scan finished at this version, by an earlier process, holds.
            let at = cx.state.scan(&rid, version)?.unwrap_or_default();
            if at.complete {
                self.rebuild = Rebuild::List;
            } else {
                let (remotes, tips) = match begun.small.iter_mut().find_map(|small| match small {
                    Small::Scan { left } if *left > 0 => Some(left),
                    _ => None,
                }) {
                    Some(left) => {
                        *left -= 1;
                        (1, 1)
                    }
                    None => (cache::SCAN_REMOTES, cache::SCAN_TIPS),
                };
                let unit = Unit {
                    rid,
                    kind: kind::CACHE_SCAN.to_owned(),
                    position: scan_position(&at),
                };
                let repo = &begun.repo;
                let ran = cx.unit(&unit, |state| {
                    cached(cache::scan(repo, state, version, remotes, tips))
                })?;
                return match ran {
                    Ran::Done(Cached::Done(complete)) => {
                        if complete {
                            self.rebuild = Rebuild::List;
                        }
                        Ok(Progress::More)
                    }
                    // A scan doesn't stop within.
                    Ran::Done(Cached::Stopped) => Ok(Progress::More),
                    Ran::Failed(failed) => {
                        cx.quarantined(rid, quarantine::Kind::Cache, step, &unit, failed)
                    }
                    Ran::Stopped(ending) => Ok(Progress::Stopped(ending)),
                };
            }
        }

        match &mut self.rebuild {
            Rebuild::Scan => Ok(Progress::More),
            Rebuild::List => {
                let at = cx
                    .state
                    .cache_checkpoint(&rid, version)?
                    .unwrap_or_default();
                let limit = match begun.small.iter_mut().find_map(|small| match small {
                    Small::Cache { left } if *left > 0 => Some(left),
                    _ => None,
                }) {
                    Some(left) => {
                        *left -= 1;
                        1
                    }
                    None => cache::BATCH_COBS,
                };
                let unit = Unit {
                    rid,
                    kind: kind::CACHE_LIST.to_owned(),
                    position: cache_position(at.kind, at.after.as_ref()),
                };
                match cx.unit(&unit, |state| list(state, rid, at, limit).map(Ok))? {
                    Ran::Done(Some(batch)) => self.rebuild = Rebuild::Batch(batch),
                    Ran::Done(None) => self.rebuild = Rebuild::Publish,
                    Ran::Failed(failed) => {
                        return cx.quarantined(rid, quarantine::Kind::Cache, step, &unit, failed);
                    }
                    Ran::Stopped(ending) => return Ok(Progress::Stopped(ending)),
                }
                Ok(Progress::More)
            }
            Rebuild::Batch(batch) => {
                // The batch's next COB, materialized from its tips in the
                // worklist, and its row staged.
                if let Some(&id) = batch.ids.front() {
                    let kind = batch.at.kind;
                    let unit = Unit {
                        rid,
                        kind: kind::CACHE.to_owned(),
                        position: cache_position(kind, Some(&id)),
                    };
                    let repo = &begun.repo;
                    let stop = cx.stop;
                    let ran = cx.unit(&unit, |state| {
                        let stopped = || stop.now().is_some();
                        let materialized =
                            match cached(cache::materialize(repo, state, kind, id, &stopped))? {
                                Ok(Cached::Done(materialized)) => materialized,
                                Ok(Cached::Stopped) => return Ok(Ok(Cached::Stopped)),
                                Err(evidence) => return Ok(Err(evidence)),
                            };
                        if let Some(row) = &materialized.row {
                            state.stage_row(&rid, row)?;
                        }
                        Ok(Ok(Cached::Done(materialized.left_out)))
                    })?;
                    let ending = match ran {
                        Ran::Done(Cached::Done(left_out)) => {
                            if let Some(left_out) = left_out {
                                self.did.left_out(left_out);
                            }
                            batch.ids.pop_front();
                            batch.at.after = Some(id);
                            batch.taken += 1;
                            return Ok(Progress::More);
                        }
                        Ran::Failed(failed) => {
                            return cx.quarantined(
                                rid,
                                quarantine::Kind::Cache,
                                step,
                                &unit,
                                failed,
                            );
                        }
                        // Stopped within: the COB isn't staged.
                        Ran::Done(Cached::Stopped) => cx.stop.now().unwrap_or(Ending::Cancelled),
                        Ran::Stopped(ending) => ending,
                    };
                    // Cut off: the COBs the batch staged are recorded with its
                    // checkpoint, in the time kept for it.
                    if batch.taken > 0 {
                        let at = batch.at.clone();
                        if let Some(progress) = commit(cx, rid, version, at)? {
                            return Ok(progress);
                        }
                    }
                    self.rebuild = Rebuild::List;
                    return Ok(Progress::Stopped(ending));
                }
                // The batch is done: record the next checkpoint.
                let next = match (batch.more, batch.at.kind.next()) {
                    (false, Some(kind)) => cache::Checkpoint { kind, after: None },
                    _ => batch.at.clone(),
                };
                if let Some(progress) = commit(cx, rid, version, next)? {
                    return Ok(progress);
                }
                self.rebuild = Rebuild::List;
                Ok(Progress::More)
            }
            Rebuild::Publish => {
                let unit = Unit {
                    rid,
                    kind: kind::PUBLISH.to_owned(),
                    position: String::new(),
                };
                let ran = cx.unit(&unit, |state| {
                    state.publish(&rid, publication)?;
                    Ok(Ok(()))
                })?;
                match ran {
                    Ran::Done(()) => {
                        begun.done.insert(Step::Cache);
                        self.did.cache = true;
                        Ok(Progress::Done)
                    }
                    Ran::Failed(failed) => {
                        cx.quarantined(rid, quarantine::Kind::Cache, step, &unit, failed)
                    }
                    Ran::Stopped(ending) => Ok(Progress::Stopped(ending)),
                }
            }
        }
    }
}

/// What a cache unit gave: its result, or a stop within it.
enum Cached<T> {
    Done(T),
    Stopped,
}

/// A cache unit's work from what [`cache`] returned: an error of the
/// progress state is outside the repository, a stop is no failure, and any
/// other error is the unit's evidence.
fn cached<T>(result: Result<T, cache::Error>) -> Work<Cached<T>> {
    match result {
        Ok(value) => Ok(Ok(Cached::Done(value))),
        Err(cache::Error::Stopped) => Ok(Ok(Cached::Stopped)),
        Err(cache::Error::State(e)) => Err(Error::State(e)),
        Err(e) => Ok(Err(e.to_string())),
    }
}

/// Records `next` as the rebuild's checkpoint, the batch's rows staged
/// before it, as a unit that runs whatever the stop says: the work it
/// records is done. `Some` if it quarantined the repository instead.
fn commit<S>(
    cx: &mut Context<'_, S>,
    rid: RepoId,
    version: Oid,
    next: cache::Checkpoint,
) -> Result<Option<Progress>, Error> {
    let unit = Unit {
        rid,
        kind: kind::CACHE_COMMIT.to_owned(),
        position: cache_position(next.kind, next.after.as_ref()),
    };
    let ran = cx.run_unit(&unit, |state| {
        state.save_cache_checkpoint(&rid, version, &next)?;
        Ok(Ok(()))
    })?;
    match ran {
        Ran::Done(()) => Ok(None),
        Ran::Failed(failed) => cx
            .quarantined(
                rid,
                quarantine::Kind::Cache,
                Step::Cache.as_str(),
                &unit,
                failed,
            )
            .map(Some),
        Ran::Stopped(ending) => Ok(Some(Progress::Stopped(ending))),
    }
}

/// The next batch of COBs in `rid`'s worklist after `at`, at most `limit`,
/// of its kind or a later one: `None` once none remains.
fn list(
    state: &State,
    rid: RepoId,
    mut at: cache::Checkpoint,
    limit: usize,
) -> Result<Option<Batch>, Error> {
    loop {
        let (ids, more) = state.worklist(&rid, at.kind, at.after.as_ref(), limit)?;
        if !ids.is_empty() {
            return Ok(Some(Batch {
                ids: ids.into(),
                more,
                at,
                taken: 0,
            }));
        }
        match at.kind.next() {
            Some(kind) => at = cache::Checkpoint { kind, after: None },
            None => return Ok(None),
        }
    }
}

/// Where a scan stands, as its unit's position: the last remote scanned
/// whole, then the remote in progress and its last ref recorded, if any,
/// `<after>[:<remote>:<ref>]`.
fn scan_position(at: &cache::Scan) -> String {
    let after = at.after.map(|after| after.to_string()).unwrap_or_default();
    match &at.within {
        Some((remote, name)) => format!("{after}:{remote}:{name}"),
        None => after,
    }
}

fn cache_position(kind: cache::Kind, after: Option<&ObjectId>) -> String {
    format!(
        "{kind}:{}",
        after.map(ToString::to_string).unwrap_or_default()
    )
}

/// The step that runs in its smallest form after `unit` was cut off, if
/// any: a namespace's check, the cache rebuild's scan, or its batches.
/// Every other unit is already one piece.
fn small(unit: &Unit) -> Option<Small> {
    match unit.kind.as_str() {
        kind::NAMESPACE => {
            let (namespace, _) = unit.position.split_once(':')?;
            Some(Small::Namespace {
                namespace: NodeId::from_str(namespace).ok()?,
                left: namespace::UNIT_REFS,
            })
        }
        kind::CACHE_SCAN => Some(Small::Scan {
            left: cache::SCAN_TIPS,
        }),
        kind::CACHE_LIST | kind::CACHE | kind::CACHE_COMMIT => Some(Small::Cache {
            left: cache::BATCH_COBS,
        }),
        _ => None,
    }
}

/// Reconciles `storage` at a start, before a node runs on it: its temporary
/// clones and its repositories' ref lock files; and, when the dirty marker
/// was present and names `dirty`, those namespaces in every repository, and
/// every COB cache. A repository already quarantined is left as it is.
///
/// It turns libgit2's fsync on first ([`super::enable_fsync`]). Once every
/// repair is done, or its repository quarantined, it clears the progress
/// state, before it returns. Stopped by `cx.stop`, it keeps it, and the next
/// run resumes.
pub fn run<S: crypto::Signer>(
    cx: &mut Context<'_, S>,
    dirty: Option<&BTreeSet<NodeId>>,
) -> Result<Report, Error> {
    super::enable_fsync()?;
    let mut report = Report {
        ending: Ending::Done,
        dirty: dirty.is_some(),
        clones: 0,
        left: 0,
        locks: 0,
        namespaces: 0,
        resigned: Vec::new(),
        caches: 0,
        left_out: 0,
        left_out_first: Vec::new(),
        newly_quarantined: Vec::new(),
        quarantined: 0,
        first: Vec::new(),
    };
    report.ending = run_units(cx, dirty, &mut report)?;
    if report.ending == Ending::Done {
        cx.state.clear()?;
    }
    report.quarantined = cx.quarantine.count()?;
    report.first = cx.quarantine.page(0, REPORTED)?;
    Ok(report)
}

fn run_units<S: crypto::Signer>(
    cx: &mut Context<'_, S>,
    dirty: Option<&BTreeSet<NodeId>>,
    report: &mut Report,
) -> Result<Ending, Error> {
    let path = cx.storage.path().to_path_buf();
    let (clones, left) = super::temporary_clones(&path)?;
    report.left = left;
    for (rid, name) in clones {
        let unit = Unit {
            rid,
            kind: kind::CLONE.to_owned(),
            position: name.to_string_lossy().into_owned(),
        };
        let ran = cx.unit(&unit, |_| {
            Ok(super::remove_temporary_clone(&path, &name).map_err(|e| e.to_string()))
        })?;
        match ran {
            Ran::Done(true) => report.clones += 1,
            Ran::Done(false) => report.left += 1,
            // A temporary clone isn't its repository: what can't remove it
            // is outside any one repository.
            Ran::Failed(Failed::Error(reason)) => return Err(Error::Clone { name, reason }),
            Ran::Failed(Failed::Poison) => {
                return Err(Error::Poison {
                    kind: unit.kind,
                    position: unit.position,
                });
            }
            Ran::Stopped(ending) => return Ok(ending),
        }
    }

    for rid in super::repositories(&path)? {
        if cx.quarantine.get(&rid)?.is_some() {
            continue;
        }
        let mut repair = Repair::start(rid, dirty);
        let ending = loop {
            match repair.step(cx)? {
                Progress::More => {}
                Progress::Done => break None,
                Progress::Quarantined(_) => {
                    report.newly_quarantined.push(rid);
                    break None;
                }
                Progress::Stopped(ending) => break Some(ending),
            }
        };
        let did = repair.did();
        report.locks += did.locks;
        report.namespaces += did.namespaces;
        if did.resigned {
            report.resigned.push(rid);
        }
        report.caches += usize::from(did.cache);
        report.left_out += did.left_out;
        for left_out in &did.left_out_first {
            if report.left_out_first.len() < REPORTED {
                report.left_out_first.push((rid, left_out.clone()));
            }
        }
        if let Some(ending) = ending {
            return Ok(ending);
        }
    }
    Ok(Ending::Done)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::fs;
    use std::ops::ControlFlow;
    use std::path::PathBuf;

    use super::*;
    use crate::cob::migrate;

    thread_local! {
        /// Whether [`host_preconditions`] fails, on this test's thread.
        pub(super) static HOST_FAILS: Cell<bool> = const { Cell::new(false) };
    }
    use crate::cob::patch::MergeTarget;
    use crate::crypto::{Signer as _, SigningKey};
    use crate::git;
    use crate::storage::git::reconcile::cache::Kind as Cob;
    use crate::test::fixtures;
    use crate::{cob, issue, patch, test};

    /// What the watch saw: every unit that started, in order, and how many
    /// ended. It sets its token as the `n`th unit of a kind starts, if asked,
    /// so that the run stops after that unit.
    #[derive(Default)]
    struct Log {
        units: RefCell<Vec<Unit>>,
        ended: Cell<usize>,
        cancel: Option<(&'static str, usize, Arc<AtomicBool>)>,
    }

    impl Watch for Log {
        fn started(&self, unit: &Unit) {
            let mut units = self.units.borrow_mut();
            units.push(unit.clone());
            if let Some((kind, n, token)) = &self.cancel
                && units.iter().filter(|u| u.kind == *kind).count() == *n
            {
                token.store(true, Ordering::Release);
            }
        }

        fn ended(&self) {
            self.ended.set(self.ended.get() + 1);
        }
    }

    impl Log {
        /// A log that sets `stop`'s token as the `n`th unit of `kind` starts.
        fn cancelling(stop: &Stop, kind: &'static str, n: usize) -> Self {
            Self {
                cancel: Some((kind, n, stop.cancel.clone())),
                ..Self::default()
            }
        }

        fn len(&self) -> usize {
            self.units.borrow().len()
        }

        fn kinds(&self) -> Vec<String> {
            self.units.borrow().iter().map(|u| u.kind.clone()).collect()
        }

        /// The positions of the units of `kind`, in order.
        fn positions(&self, kind: &str) -> Vec<String> {
            self.units
                .borrow()
                .iter()
                .filter(|u| u.kind == kind)
                .map(|u| u.position.clone())
                .collect()
        }

        /// How many units of any of `kinds` started.
        fn count(&self, kinds: &[&str]) -> usize {
            self.units
                .borrow()
                .iter()
                .filter(|u| kinds.contains(&u.kind.as_str()))
                .count()
        }
    }

    struct Fixture {
        alice: test::setup::NodeWithRepo,
        cache: cob::cache::StoreWriter,
        /// The cache database, with the progress in it.
        db: PathBuf,
        /// The quarantine record.
        record: PathBuf,
    }

    /// Alice's repository, with three issues and two patches, and an empty
    /// cache.
    fn fixture() -> Fixture {
        let alice = test::setup::NodeWithRepo::default();
        issues(&alice.repo, &alice.signer, ["First", "Second", "Third"]);
        {
            let checkout = alice.repo.checkout();
            let mut patches = patch::Cache::no_cache(&*alice.repo, &alice.signer).unwrap();
            for (title, file) in [("A patch", "a.txt"), ("Another", "b.txt")] {
                let branch = checkout.branch_with([(file, b"Hello".as_slice())]);
                patches
                    .create(
                        cob::Title::new(title).unwrap(),
                        "Its description.",
                        MergeTarget::Delegates,
                        branch.base,
                        branch.oid,
                        &[],
                    )
                    .unwrap();
            }
        }
        let db = alice.root.join(cob::cache::COBS_DB_FILE);
        let cache = cob::cache::StoreWriter::open(&db)
            .unwrap()
            .with_migrations(migrate::ignore)
            .unwrap();
        let record = alice.root.join(quarantine::QUARANTINE_DB_FILE);
        Fixture {
            alice,
            cache,
            db,
            record,
        }
    }

    fn issues<'a>(
        repo: &Repository,
        signer: &SigningKey,
        titles: impl IntoIterator<Item = &'a str>,
    ) {
        let mut issues = issue::Cache::no_cache(repo, signer).unwrap();
        for title in titles {
            issues
                .create(
                    cob::Title::new(title).unwrap(),
                    "Its description.",
                    &[],
                    &[],
                    [],
                )
                .unwrap();
        }
    }

    impl Fixture {
        fn rid(&self) -> RepoId {
            self.alice.repo.id
        }

        fn nid(&self) -> NodeId {
            *self.alice.signer.public_key()
        }

        fn storage(&self) -> &Storage {
            &self.alice.storage
        }

        fn repo(&self) -> Repository {
            self.storage().repository(self.rid()).unwrap()
        }

        /// A run, as a new process starts it, with `signer`'s key, and with
        /// the dirty marker present and naming `dirty` if it is `Some`.
        fn try_run(
            &self,
            dirty: Option<&[NodeId]>,
            signer: &SigningKey,
            stop: &Stop,
            log: &Log,
        ) -> Result<Report, Error> {
            let mut state = State::open(&self.db).unwrap();
            let mut quarantine = Quarantine::open(&self.record).unwrap();
            let dirty = dirty.map(|dirty| dirty.iter().copied().collect::<BTreeSet<_>>());
            let mut cx = Context {
                storage: self.storage(),
                state: &mut state,
                quarantine: &mut quarantine,
                signer: Some(signer),
                stop,
                watch: log,
            };
            run(&mut cx, dirty.as_ref())
        }

        fn run(
            &self,
            dirty: Option<&[NodeId]>,
            signer: &SigningKey,
            stop: &Stop,
            log: &Log,
        ) -> Report {
            self.try_run(dirty, signer, stop, log).unwrap()
        }

        /// A run with Alice's key, the marker naming her, and no stop.
        fn run_as_alice(&self, log: &Log) -> Report {
            self.run(
                Some(&[self.nid()]),
                &self.alice.signer,
                &Stop::default(),
                log,
            )
        }

        /// A ref of `namespace`, set without signing it.
        fn unsigned(&self, namespace: &NodeId) {
            let repo = self.repo();
            let head = repo
                .backend
                .refname_to_id(&format!("refs/namespaces/{}/refs/heads/master", self.nid()))
                .unwrap();
            repo.backend
                .reference(
                    &format!("refs/namespaces/{namespace}/refs/heads/unsigned"),
                    head,
                    true,
                    "test",
                )
                .unwrap();
        }

        fn sigrefs(&self, namespace: &NodeId) -> Option<git::raw::Oid> {
            self.repo()
                .backend
                .refname_to_id(&format!("refs/namespaces/{namespace}/refs/rad/sigrefs"))
                .ok()
        }

        /// The check of `namespace`, run to its end.
        fn check(&self, namespace: &NodeId, authority: Authority) -> Check {
            let repo = self.repo();
            let signed = Signed::load(&repo, namespace).unwrap();
            let mut from = Checkpoint::default();
            loop {
                match namespace::check(&repo, &signed, authority, &from, namespace::UNIT_REFS)
                    .unwrap()
                {
                    Check::Continue(next) => from = next,
                    end => return end,
                }
            }
        }

        /// The repository's COBs of `kind`, in order.
        fn ids(&self, kind: Cob) -> Vec<ObjectId> {
            let mut ids = Vec::new();
            let infix = format!("/refs/cobs/{}/", kind.typename());
            for r in self.repo().backend.references().unwrap() {
                let r = r.unwrap();
                let Some(name) = r.name().ok().filter(|name| name.contains(&infix)) else {
                    continue;
                };
                ids.push(name.rsplit('/').next().unwrap().parse().unwrap());
            }
            ids.sort();
            ids.dedup();
            ids
        }

        fn live(&self, rid: RepoId) -> BTreeMap<(Cob, String), String> {
            rows(&self.cache, rid)
        }

        /// A ref lock file a killed update left in the repository.
        fn lock(&self) -> PathBuf {
            let lock = self.repo().path().join(format!(
                "refs/namespaces/{}/refs/heads/master.lock",
                self.nid()
            ));
            fs::create_dir_all(lock.parent().unwrap()).unwrap();
            fs::write(&lock, b"").unwrap();
            lock
        }

        /// A temporary clone a killed clone left.
        fn clone(&self) -> PathBuf {
            let clone = self
                .storage()
                .path()
                .join(format!("{}.tmp", self.rid().canonical()));
            fs::create_dir_all(clone.join("objects")).unwrap();
            fs::write(clone.join("objects/x"), b"").unwrap();
            clone
        }

        /// `unit` recorded in progress by `processes` that each ended during
        /// it.
        fn cut_off(&self, unit: &Unit, processes: u32) {
            for _ in 0..processes {
                State::open(&self.db).unwrap().start(unit).unwrap();
            }
        }

        fn version(&self) -> Oid {
            state::version(&self.repo()).unwrap()
        }
    }

    fn rows(cache: &cob::cache::StoreWriter, rid: RepoId) -> BTreeMap<(Cob, String), String> {
        let mut rows = BTreeMap::new();
        for kind in Cob::ALL {
            let (table, column) = kind.table();
            cache
                .raw_query(|db| {
                    let mut stmt =
                        db.prepare(format!("SELECT id, {column} FROM {table} WHERE repo = ?1"))?;
                    stmt.bind((1, &rid))?;
                    for row in stmt.into_iter() {
                        let row = row?;
                        rows.insert(
                            (kind, row.read::<&str, _>("id").to_owned()),
                            row.read::<&str, _>(column).to_owned(),
                        );
                    }
                    Ok::<_, sqlite::Error>(())
                })
                .unwrap();
        }
        rows
    }

    /// The rows heartwood's own `write_all` writes for `repo`.
    fn written_all(repo: &Repository) -> BTreeMap<(Cob, String), String> {
        let cache = cob::cache::StoreWriter::memory()
            .unwrap()
            .with_migrations(migrate::ignore)
            .unwrap();
        {
            let store = issue::Issues::open(repo, cob::store::access::ReadOnly).unwrap();
            let mut issues = issue::Cache::new(store, cache.clone());
            issues.write_all(|_, _| ControlFlow::Continue(())).unwrap();
        }
        {
            let store = patch::Patches::open(repo, cob::store::access::ReadOnly).unwrap();
            let mut patches = patch::Cache::new(store, cache.clone());
            patches.write_all(|_, _| ControlFlow::Continue(())).unwrap();
        }
        rows(&cache, repo.id)
    }

    fn position(kind: Cob, id: &ObjectId) -> String {
        format!("{kind}:{id}")
    }

    /// How many rows `rid`'s rebuild has staged, in the database `db`.
    fn staged(db: &std::path::Path, rid: RepoId) -> i64 {
        let db = sqlite::open(db).unwrap();
        let mut stmt = db
            .prepare("SELECT COUNT(*) AS n FROM rebuild_staging WHERE rid = ?1")
            .unwrap();
        stmt.bind((1, &rid)).unwrap();
        assert_eq!(stmt.next().unwrap(), sqlite::State::Row);
        stmt.read::<i64, _>("n").unwrap()
    }

    #[test]
    // A failure of the host's environment, libgit2's configuration outside
    // any repository, fails every repository alike: the run is an error, as
    // a failure outside any one repository is, and quarantines nothing. Its
    // progress stays for the next run, which repairs once the host is fixed.
    fn a_host_failure_quarantines_nothing_and_the_next_run_repairs() {
        let f = fixture();
        let nid = f.nid();
        f.unsigned(&nid);
        let signed = f.sigrefs(&nid);

        HOST_FAILS.set(true);
        let failed = f.try_run(
            Some(&[nid]),
            &f.alice.signer,
            &Stop::default(),
            &Log::default(),
        );
        HOST_FAILS.set(false);
        assert!(matches!(failed, Err(Error::Host(_))), "{failed:?}");
        let quarantine = Quarantine::open(&f.record).unwrap();
        assert_eq!(quarantine.count().unwrap(), 0);
        // Nothing was signed, and no unit was left in progress.
        assert_eq!(f.sigrefs(&nid), signed);
        assert_eq!(State::open(&f.db).unwrap().in_progress().unwrap(), None);

        let report = f.run_as_alice(&Log::default());
        assert_eq!(report.ending, Ending::Done);
        assert_eq!(report.resigned, vec![f.rid()]);
        assert_eq!(report.quarantined, 0);
    }

    #[test]
    fn a_dirty_start_repairs_each_step_and_clears_its_progress() {
        let f = fixture();
        let (rid, nid) = (f.rid(), f.nid());
        let (clone, lock) = (f.clone(), f.lock());
        // Not a clone's name: left alone.
        fs::write(f.storage().path().join("notes.txt"), b"").unwrap();
        // Alice was killed between a ref and its signing.
        f.unsigned(&nid);
        let signed = f.sigrefs(&nid);

        let log = Log::default();
        let report = f.run_as_alice(&log);
        assert_eq!(
            report,
            Report {
                ending: Ending::Done,
                dirty: true,
                clones: 1,
                left: 1,
                locks: 1,
                namespaces: 1,
                resigned: vec![rid],
                caches: 1,
                left_out: 0,
                left_out_first: vec![],
                newly_quarantined: vec![],
                quarantined: 0,
                first: vec![],
            }
        );
        assert!(!clone.exists());
        assert!(!lock.exists());
        assert!(f.storage().path().join("notes.txt").exists());
        // Re-signed over its current refs.
        assert_ne!(f.sigrefs(&nid), signed);
        assert_eq!(f.check(&nid, Authority::Owner), Check::Clean);
        // The cache is what heartwood's own rebuild writes.
        let live = f.live(rid);
        assert_eq!(live.len(), 5);
        assert_eq!(live, written_all(&f.repo()));
        // Every unit ended, and the progress is cleared.
        assert_eq!(log.ended.get(), log.len());
        let mut state = State::open(&f.db).unwrap();
        assert_eq!(state.in_progress().unwrap(), None);
        assert!(state.begin(&rid, f.version()).unwrap().is_empty());
    }

    #[test]
    fn a_clean_start_removes_clones_and_ref_locks_only() {
        let f = fixture();
        let (rid, nid) = (f.rid(), f.nid());
        let (clone, lock) = (f.clone(), f.lock());
        f.unsigned(&nid);

        let log = Log::default();
        let report = f.run(None, &f.alice.signer, &Stop::default(), &log);
        assert_eq!(report.ending, Ending::Done);
        assert!(!report.dirty);
        assert_eq!((report.clones, report.locks), (1, 1));
        assert_eq!((report.namespaces, report.caches), (0, 0));
        assert!(!clone.exists());
        assert!(!lock.exists());
        // Neither its namespace nor its cache is touched.
        assert!(matches!(f.check(&nid, Authority::Owner), Check::Stale(_)));
        assert!(f.live(rid).is_empty());
        assert_eq!(log.kinds(), [kind::CLONE, kind::BEGIN, kind::REF_LOCKS]);
    }

    #[test]
    fn an_earlier_identity_s_refs_its_key_didn_t_sign_quarantine_its_repository() {
        let f = fixture();
        let (rid, alice) = (f.rid(), f.nid());
        f.unsigned(&alice);
        let signed = f.sigrefs(&alice);
        // Alice's vault is gone: the start runs with a throwaway key, which
        // owns no namespace.
        let throwaway = SigningKey::mock(0x42);

        let report = f.run(
            Some(&[alice, *throwaway.public_key()]),
            &throwaway,
            &Stop::default(),
            &Log::default(),
        );
        assert_eq!(report.ending, Ending::Done);
        assert_eq!(report.newly_quarantined, [rid]);
        assert_eq!((report.quarantined, report.first.len()), (1, 1));
        let record = &report.first[0];
        assert_eq!(record.rid, rid);
        assert_eq!(record.kind, quarantine::Kind::Namespace);
        assert_eq!(record.step, "namespaces");
        assert_eq!(record.unit, Some(format!("namespace@{alice}:")));
        assert!(record.evidence.contains("Unsigned"), "{}", record.evidence);
        // Nothing was signed, and its cache wasn't rebuilt.
        assert!(report.resigned.is_empty());
        assert_eq!(f.sigrefs(&alice), signed);
        assert_eq!(report.caches, 0);
        assert!(f.live(rid).is_empty());

        // From then on it is left as it is, whatever the key.
        let lock = f.lock();
        let log = Log::default();
        let report = f.run_as_alice(&log);
        assert!(report.newly_quarantined.is_empty());
        assert_eq!(report.quarantined, 1);
        assert!(lock.exists());
        assert_eq!(log.len(), 0);
    }

    #[test]
    fn a_run_past_its_cutoff_starts_no_unit() {
        let f = fixture();
        let clone = f.clone();
        let stop = Stop {
            cutoff: Some(Instant::now()),
            ..Stop::default()
        };
        let log = Log::default();
        let report = f.run(Some(&[f.nid()]), &f.alice.signer, &stop, &log);
        assert_eq!(report.ending, Ending::Deadline);
        assert_eq!(log.len(), 0);
        assert!(clone.exists());
    }

    #[test]
    fn a_stopped_run_commits_its_batch_and_the_next_resumes() {
        let f = fixture();
        let rid = f.rid();
        let (issues, patches) = (f.ids(Cob::Issue), f.ids(Cob::Patch));
        assert_eq!((issues.len(), patches.len()), (3, 2));
        let stop = Stop::default();
        // Shutdown arrives as the third COB starts: it stops within, before
        // its first change.
        let log = Log::cancelling(&stop, kind::CACHE, 3);
        let report = f.run(Some(&[f.nid()]), &f.alice.signer, &stop, &log);
        assert_eq!(report.ending, Ending::Cancelled);
        assert_eq!((report.namespaces, report.caches), (1, 0));
        // The third COB wasn't staged. The two before it were, and the batch
        // so far was committed with its checkpoint; then nothing more.
        let kinds = log.kinds();
        assert_eq!(
            kinds[kinds.len() - 4..],
            [kind::CACHE, kind::CACHE, kind::CACHE, kind::CACHE_COMMIT]
        );
        assert_eq!(
            log.positions(kind::CACHE_COMMIT),
            [position(Cob::Issue, &issues[1])]
        );
        assert_eq!(staged(&f.db, rid), 2);
        assert!(f.live(rid).is_empty(), "published before it was done");
        assert_eq!(
            State::open(&f.db)
                .unwrap()
                .cache_checkpoint(&rid, f.version())
                .unwrap(),
            Some(cache::Checkpoint {
                kind: Cob::Issue,
                after: Some(issues[1]),
            })
        );

        // The next run resumes there, its scan done.
        let log = Log::default();
        let report = f.run_as_alice(&log);
        assert_eq!(report.ending, Ending::Done);
        assert_eq!((report.locks, report.namespaces, report.caches), (0, 0, 1));
        assert_eq!(
            log.count(&[
                kind::REF_LOCKS,
                kind::NAMESPACE_BEGIN,
                kind::NAMESPACE,
                kind::CACHE_SCAN
            ]),
            0
        );
        assert_eq!(
            log.positions(kind::CACHE_LIST)[0],
            position(Cob::Issue, &issues[1])
        );
        assert_eq!(
            log.positions(kind::CACHE),
            [
                position(Cob::Issue, &issues[2]),
                position(Cob::Patch, &patches[0]),
                position(Cob::Patch, &patches[1]),
            ]
        );
        assert_eq!(f.live(rid), written_all(&f.repo()));
    }

    #[test]
    fn a_re_signed_repository_s_progress_holds_at_its_new_version() {
        let f = fixture();
        let (rid, nid) = (f.rid(), f.nid());
        f.unsigned(&nid);
        let issues = f.ids(Cob::Issue);
        let stop = Stop::default();
        let log = Log::cancelling(&stop, kind::CACHE, 2);
        let report = f.run(Some(&[nid]), &f.alice.signer, &stop, &log);
        assert_eq!(report.ending, Ending::Cancelled);
        assert_eq!(report.resigned, [rid]);

        // Re-signing changed the repository's version; what its repair
        // finished holds at the new one.
        let log = Log::default();
        let report = f.run_as_alice(&log);
        assert_eq!(report.ending, Ending::Done);
        assert!(report.resigned.is_empty());
        assert_eq!(report.caches, 1);
        assert_eq!(
            log.count(&[
                kind::REF_LOCKS,
                kind::NAMESPACE_BEGIN,
                kind::NAMESPACE,
                kind::RESIGN,
                kind::CACHE_SCAN
            ]),
            0
        );
        assert_eq!(
            log.positions(kind::CACHE_LIST)[0],
            position(Cob::Issue, &issues[0])
        );
        assert_eq!(f.check(&nid, Authority::Owner), Check::Clean);
        assert_eq!(f.live(rid), written_all(&f.repo()));
    }

    #[test]
    fn a_unit_cut_off_runs_again_in_its_smallest_form() {
        let f = fixture();
        let (rid, nid) = (f.rid(), f.nid());
        let names = f.repo().references_of(&nid).unwrap().len() - 1;
        assert!(names > 2, "{names}");

        // In the usual form, one unit checks the namespace, and two batches
        // and a last listing rebuild the cache.
        let log = Log::default();
        f.run_as_alice(&log);
        assert_eq!(log.positions(kind::NAMESPACE), [format!("{nid}:")]);
        assert_eq!(log.positions(kind::CACHE_LIST).len(), 3);

        // The last process ended during the namespace's first unit: one ref a
        // unit, for the refs it held.
        let unit = Unit {
            rid,
            kind: kind::NAMESPACE.to_owned(),
            position: format!("{nid}:"),
        };
        f.cut_off(&unit, 1);
        let log = Log::default();
        let report = f.run_as_alice(&log);
        assert!(report.newly_quarantined.is_empty());
        let units = log.positions(kind::NAMESPACE);
        assert_eq!(units.len(), names);
        assert_eq!(units[0], format!("{nid}:"));
        // The cache isn't in its smallest form.
        assert_eq!(log.positions(kind::CACHE_LIST).len(), 3);

        // The last process ended during a COB: one COB a batch.
        let issues = f.ids(Cob::Issue);
        let unit = Unit {
            rid,
            kind: kind::CACHE.to_owned(),
            position: position(Cob::Issue, &issues[0]),
        };
        f.cut_off(&unit, 1);
        let log = Log::default();
        let report = f.run_as_alice(&log);
        assert!(report.newly_quarantined.is_empty());
        assert_eq!(log.positions(kind::NAMESPACE).len(), 1);
        assert_eq!(log.positions(kind::CACHE_LIST).len(), 5 + 1);
        assert_eq!(f.live(rid), written_all(&f.repo()));

        // Review of heartwood #23, round 1: processes ended during both, the
        // namespace's unit and a COB, one after the other. Both run in their
        // smallest form.
        f.cut_off(
            &Unit {
                rid,
                kind: kind::NAMESPACE.to_owned(),
                position: format!("{nid}:"),
            },
            1,
        );
        f.cut_off(&unit, 1);
        let log = Log::default();
        let report = f.run_as_alice(&log);
        assert!(report.newly_quarantined.is_empty());
        assert_eq!(log.positions(kind::NAMESPACE).len(), names);
        assert_eq!(log.positions(kind::CACHE_LIST).len(), 5 + 1);
    }

    #[test]
    // The cache rebuild's scan, cut off, runs again one remote and one COB tip
    // a unit.
    fn a_scan_cut_off_runs_again_one_tip_a_unit() {
        let f = fixture();
        let rid = f.rid();
        // Bob comments on the first issue: a second remote, with signed refs.
        let bob = SigningKey::mock(80);
        {
            let repo = f.repo();
            let mut issues = issue::Cache::no_cache(&repo, &bob).unwrap();
            let mut issue = issues.get_mut(&f.ids(Cob::Issue)[0]).unwrap();
            let root = *issue.root().0;
            issue.comment("Bob's comment", root, []).unwrap();
        }
        let mut remotes = [f.nid(), *bob.public_key()];
        remotes.sort();

        // In the usual form, one unit scans both remotes.
        let log = Log::default();
        f.run_as_alice(&log);
        assert_eq!(log.positions(kind::CACHE_SCAN), [""]);

        let unit = Unit {
            rid,
            kind: kind::CACHE_SCAN.to_owned(),
            position: String::new(),
        };
        f.cut_off(&unit, 1);
        let log = Log::default();
        let report = f.run_as_alice(&log);
        assert!(report.newly_quarantined.is_empty());
        // Alice's five tips and Bob's one, a unit each, each from where the
        // one before stopped: a remote scanned whole, or one part-way through
        // and the last ref recorded.
        let positions = log.positions(kind::CACHE_SCAN);
        assert_eq!(positions.len(), 6, "{positions:?}");
        assert_eq!(positions[0], "");
        for position in &positions[1..] {
            assert!(
                remotes.iter().any(|remote| position == &remote.to_string())
                    || position.contains(":refs/cobs/"),
                "{position}"
            );
        }
        // Bob's comment is in the rebuilt issue, as heartwood writes it.
        assert_eq!(f.live(rid), written_all(&f.repo()));
    }

    #[test]
    // A remote whose signed refs don't verify fails the scan, and quarantines
    // the repository's cache: none of its tips is read.
    fn a_remote_whose_signed_refs_don_t_verify_quarantines_its_repository() {
        let f = fixture();
        let rid = f.rid();
        let eve = SigningKey::mock(82);
        let repo = f.repo();
        repo.backend
            .reference(
                &format!("refs/namespaces/{}/refs/rad/sigrefs", eve.public_key()),
                f.sigrefs(&f.nid()).unwrap(),
                true,
                "test",
            )
            .unwrap();

        let report = f.run_as_alice(&Log::default());
        assert_eq!(report.ending, Ending::Done);
        assert_eq!(report.newly_quarantined, [rid]);
        let record = &report.first[0];
        assert_eq!(record.kind, quarantine::Kind::Cache);
        assert_eq!(record.step, "cache");
        assert_eq!(record.unit.as_deref(), Some("cache-scan@"));
        assert!(
            record.evidence.contains(&eve.public_key().to_string()),
            "{}",
            record.evidence
        );
        assert_eq!(report.caches, 0);
        assert!(f.live(rid).is_empty());
    }

    #[test]
    fn a_namespace_check_stopped_between_units_resumes_from_its_checkpoint() {
        let f = fixture();
        let (rid, nid) = (f.rid(), f.nid());
        // In its smallest form, one ref a unit, the check takes several units;
        // shutdown arrives during the second.
        let unit = Unit {
            rid,
            kind: kind::NAMESPACE.to_owned(),
            position: format!("{nid}:"),
        };
        f.cut_off(&unit, 1);
        let stop = Stop::default();
        let log = Log::cancelling(&stop, kind::NAMESPACE, 2);
        let report = f.run(Some(&[nid]), &f.alice.signer, &stop, &log);
        assert_eq!(report.ending, Ending::Cancelled);
        let checked = log.positions(kind::NAMESPACE);
        assert_eq!(checked.len(), 2);

        // The next process resumes after the two refs checked, not from the
        // start.
        let log = Log::default();
        let report = f.run_as_alice(&log);
        assert_eq!(report.ending, Ending::Done);
        let resumed = log.positions(kind::NAMESPACE);
        assert!(!resumed.is_empty());
        assert!(
            !checked.contains(&resumed[0]),
            "{resumed:?} after {checked:?}"
        );
        assert_ne!(resumed[0], format!("{nid}:"));
    }

    #[test]
    fn a_unit_in_progress_when_two_processes_ended_quarantines_its_repository() {
        let f = fixture();
        let rid = f.rid();
        let unit = Unit {
            rid,
            kind: kind::CACHE_LIST.to_owned(),
            position: "issue:".to_owned(),
        };
        f.cut_off(&unit, 2);
        let log = Log::default();
        let report = f.run_as_alice(&log);
        assert_eq!(report.ending, Ending::Done);
        assert_eq!(report.newly_quarantined, [rid]);
        let record = &report.first[0];
        assert_eq!(record.kind, quarantine::Kind::Cache);
        assert_eq!(record.step, "cache");
        assert_eq!(record.unit.as_deref(), Some("cache-list@issue:"));
        assert_eq!(record.evidence, "in progress when two processes ended");
        // It didn't run a third time; the namespace before it was checked.
        assert_eq!(log.positions(kind::CACHE_LIST).len(), 0);
        assert_eq!(report.namespaces, 1);
        assert!(f.live(rid).is_empty());
    }

    #[test]
    // Review of heartwood #23, round 1: processes that end in turn during
    // two units of a repository, a cache listing and the earlier ref-locks
    // unit, can't keep resetting the listing's count. The listing was
    // started by two processes that ended during it: its third start is
    // refused, and the repository quarantined.
    fn crashes_alternating_between_two_units_still_quarantine_the_third_start() {
        let f = fixture();
        let rid = f.rid();
        let listing = Unit {
            rid,
            kind: kind::CACHE_LIST.to_owned(),
            position: "issue:".to_owned(),
        };
        let locks = Unit {
            rid,
            kind: kind::REF_LOCKS.to_owned(),
            position: String::new(),
        };
        f.cut_off(&listing, 1);
        f.cut_off(&locks, 1);
        f.cut_off(&listing, 1);
        let log = Log::default();
        let report = f.run_as_alice(&log);
        assert_eq!(report.newly_quarantined, [rid]);
        let record = &report.first[0];
        assert_eq!(record.kind, quarantine::Kind::Cache);
        assert_eq!(record.unit.as_deref(), Some("cache-list@issue:"));
        assert_eq!(record.evidence, "in progress when two processes ended");
        // The ref-locks unit ran again, its second start, and completed.
        assert_eq!(log.positions(kind::REF_LOCKS).len(), 1);
        assert_eq!(log.positions(kind::CACHE_LIST).len(), 0);
    }

    #[test]
    fn a_temporary_clone_in_progress_when_two_processes_ended_fails_the_run() {
        let f = fixture();
        let clone = f.clone();
        let unit = Unit {
            rid: f.rid(),
            kind: kind::CLONE.to_owned(),
            position: format!("{}.tmp", f.rid().canonical()),
        };
        f.cut_off(&unit, 2);
        for _ in 0..2 {
            let result = f.try_run(
                Some(&[f.nid()]),
                &f.alice.signer,
                &Stop::default(),
                &Log::default(),
            );
            assert!(
                matches!(&result, Err(Error::Poison { kind, .. }) if kind == kind::CLONE),
                "{result:?}"
            );
            assert!(clone.exists());
        }
    }

    #[test]
    fn a_unit_that_fails_quarantines_its_repository_and_the_run_goes_on() {
        let f = fixture();
        let rid = f.rid();
        let other = {
            crate::storage::git::transport::local::register(f.storage().clone());
            let (working, _) = fixtures::repository(f.alice.root.join("other"));
            crate::rad::init(
                &working,
                "other".try_into().unwrap(),
                "",
                git::fmt::refname!("master"),
                crate::identity::Visibility::default(),
                &f.alice.signer,
                f.storage(),
            )
            .unwrap()
            .0
        };
        issues(
            &f.storage().repository(other).unwrap(),
            &f.alice.signer,
            ["Elsewhere"],
        );
        // The first issue's root no longer matches its hash, as a disk that
        // corrupted it would leave it: the store fails to read it.
        let issues = f.ids(Cob::Issue);
        let repo = f.repo();
        let objects = repo.backend.path().join("objects");
        let loose = |oid: String| objects.join(&oid[..2]).join(&oid[2..]);
        let root = loose(issues[0].to_string());
        assert!(root.exists(), "the issue's root is a loose object");
        let blob = repo.backend.blob(b"not the issue").unwrap();
        let bytes = fs::read(loose(blob.to_string())).unwrap();
        let mut permissions = fs::metadata(&root).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        fs::set_permissions(&root, permissions).unwrap();
        fs::write(&root, bytes).unwrap();

        let report = f.run_as_alice(&Log::default());
        assert_eq!(report.ending, Ending::Done);
        assert_eq!(report.newly_quarantined, [rid]);
        let record = &report.first[0];
        assert_eq!(record.kind, quarantine::Kind::Cache);
        assert_eq!(record.step, "cache");
        assert_eq!(
            record.unit,
            Some(format!("cache@{}", position(Cob::Issue, &issues[0])))
        );
        assert!(
            record.evidence.contains("doesn't load"),
            "{}",
            record.evidence
        );
        assert!(f.live(rid).is_empty());
        // The other repository was repaired.
        assert_eq!(report.caches, 1);
        let live = f.live(other);
        assert_eq!(live.len(), 1);
        assert_eq!(live, written_all(&f.storage().repository(other).unwrap()));
    }

    /// A change of the issue `id` by `signer`, under its namespace, after
    /// `tips`, taking `actions`, or its root, if `tips` is empty: past the
    /// typed API, which refuses an action that doesn't apply. Its namespace is
    /// signed. The change's ID.
    fn issue_change(
        repo: &Repository,
        signer: &SigningKey,
        id: Option<ObjectId>,
        tips: Vec<Oid>,
        actions: &[issue::Action],
    ) -> Oid {
        use crate::cob::change::Storage as _;
        use crate::cob::object::Storage as _;
        use crate::storage::SignRepository as _;

        let contents = actions
            .iter()
            .map(|action| serde_json::to_vec(action).unwrap())
            .collect::<Vec<_>>();
        let entry = repo
            .store(
                Some(repo.identity_head().unwrap()),
                vec![],
                signer,
                cob::change::Template {
                    type_name: issue::TYPENAME.clone(),
                    tips,
                    message: "A change".to_owned(),
                    embeds: vec![],
                    contents: nonempty::NonEmpty::from_vec(contents).unwrap(),
                },
            )
            .unwrap();
        let id = id.unwrap_or_else(|| ObjectId::from(entry.id));
        repo.update(signer.public_key(), &issue::TYPENAME, &id, &entry.id)
            .unwrap();
        repo.sign_refs(signer).unwrap();
        entry.id
    }

    #[test]
    // A dirty start over a repository whose COB history heartwood's own load
    // judges invalid, as heartwood's own repository's is: an issue whose root
    // change carries a label its author, no delegate, may not give, and a
    // label the same author gives another issue. heartwood leaves out the
    // first issue, and the second's label; the rebuild publishes the cache
    // heartwood writes, reports both, and quarantines nothing.
    fn a_history_heartwood_leaves_out_is_reported_and_quarantines_nothing() {
        let f = fixture();
        let rid = f.rid();
        let repo = f.repo();
        let bob = SigningKey::mock(84);
        let label = issue::Action::Label {
            labels: [cob::Label::new("bug").unwrap()].into(),
        };
        let description = issue::Action::Comment {
            body: "Bob's issue".to_owned(),
            reply_to: None,
            embeds: vec![],
        };
        let bobs = ObjectId::from(issue_change(
            &repo,
            &bob,
            None,
            vec![],
            &[description, label.clone()],
        ));
        let alices = f.ids(Cob::Issue)[0];
        let tip = repo
            .backend
            .refname_to_id(&format!(
                "refs/namespaces/{}/refs/cobs/{}/{alices}",
                f.nid(),
                issue::TYPENAME.as_str()
            ))
            .unwrap();
        let labelled = issue_change(&repo, &bob, Some(alices), vec![tip.into()], &[label]);
        let expected = written_all(&repo);
        assert!(!expected.contains_key(&(Cob::Issue, bobs.to_string())));
        assert!(!expected[&(Cob::Issue, alices.to_string())].contains("bug"));

        let report = f.run_as_alice(&Log::default());
        assert_eq!(report.ending, Ending::Done);
        assert!(report.newly_quarantined.is_empty());
        assert_eq!((report.quarantined, report.caches), (0, 1));
        assert_eq!(f.live(rid), expected);
        assert_eq!(report.left_out, 2);
        let mut left_out = report
            .left_out_first
            .iter()
            .map(|(r, l)| (*r, l.id, l.whole, l.first))
            .collect::<Vec<_>>();
        left_out.sort();
        let mut want = vec![(rid, bobs, true, *bobs), (rid, alices, false, labelled)];
        want.sort();
        assert_eq!(left_out, want);
        // Nothing of it stays for the next start: the next dirty one
        // reports it again, and quarantines nothing either.
        let report = f.run_as_alice(&Log::default());
        assert_eq!((report.left_out, report.quarantined), (2, 0));
    }

    #[test]
    fn an_online_repair_runs_one_unit_a_step_and_deletes_its_progress() {
        let f = fixture();
        let (rid, nid) = (f.rid(), f.nid());
        f.unsigned(&nid);
        let mut state = State::open(&f.db).unwrap();
        let mut quarantine = Quarantine::open(&f.record).unwrap();
        let (stop, log) = (Stop::default(), Log::default());
        let mut cx = Context {
            storage: f.storage(),
            state: &mut state,
            quarantine: &mut quarantine,
            signer: Some(&f.alice.signer),
            stop: &stop,
            watch: &log,
        };
        let mut repair = Repair::online(rid, nid);
        for steps in 1.. {
            assert!(steps < 64, "a repair of five COBs ran on");
            let before = log.len();
            let progress = repair.step(&mut cx).unwrap();
            assert_eq!(
                log.len(),
                before + 1,
                "a step ran {} units",
                log.len() - before
            );
            if log.kinds().last().map(String::as_str) == Some(kind::CACHE_LIST) {
                // An online repair records no step.
                let steps = State::open(&f.db)
                    .unwrap()
                    .begin(&rid, f.version())
                    .unwrap();
                assert!(!steps.contains(&Step::Namespaces), "{steps:?}");
            }
            match progress {
                Progress::More => {}
                Progress::Done => break,
                other => panic!("{other:?}"),
            }
        }
        assert!(repair.did().resigned);
        assert!(repair.did().cache);
        assert_eq!(log.count(&[kind::BEGIN, kind::REF_LOCKS, kind::PUBLISH]), 2);
        assert_eq!(f.check(&nid, Authority::Owner), Check::Clean);
        assert_eq!(f.live(rid), written_all(&f.repo()));
        // Its progress was deleted with its publication.
        assert!(state.begin(&rid, f.version()).unwrap().is_empty());
    }
}
