//! The COB cache's rebuild: in bounded batches that resume where they
//! stopped, published at once.
//!
//! heartwood's own `write_all` clears a repository's cache rows and writes
//! them again in place, so a reader can see the cache half-built. Here:
//!
//! 1. **A scan** reads each remote's signed refs, verified, and records
//!    every COB tip they sign in a worklist bound to the repository's version
//!    ([`scan`]), a page of at most [`SCAN_TIPS`] at a time. A tip no
//!    verified signed refs name is never read, and signed refs larger than
//!    [`MAX_SIGNED_REFS`] fail the scan before they are.
//! 2. **Batches** page the worklist by kind and ID. Each COB is loaded
//!    strictly from its tips, within [`LIMITS`] ([`materialize`]): a commit
//!    its tips reach that the store fails to read fails it (I/O, an object
//!    that is missing or whose hash doesn't match, memory), and so does a
//!    history past the limits, a read that fails while its actions apply, or
//!    an object they read that the store doesn't hold though the change's
//!    parents reach it, rather than leaving a partial row.
//!
//!    Otherwise the row is heartwood's own, from the same tips: what
//!    heartwood's load leaves out, as the history's, on a fetch, in
//!    `write_all` and in its listings, the rebuild leaves out too, never a
//!    failure:
//!    - a commit that isn't a change (a revision's commit, which an older
//!      change names as a parent with no trailer), or a change that doesn't
//!      parse, with the commits it names as parents;
//!    - a change whose signature doesn't verify, or whose actions don't
//!      apply (one its author isn't authorized for among them, or a read of
//!      an object it names past its parents that the store doesn't hold),
//!      with its branch;
//!    - a whole COB whose root is so, or isn't among the changes its tips
//!      reach: it has no row.
//!
//!    Each but a commit that isn't a change is reported ([`LeftOut`]), with
//!    the first and why.
//!
//!    Each row is staged as it is made, and the batch's checkpoint after
//!    them ([`batch`]).
//! 3. **Publication** swaps the repository's live rows for the staged ones
//!    in one transaction, once every COB is staged
//!    ([`super::state::State::publish`]). Readers see the old cache, then the
//!    new one.

use std::fmt;
use std::io;
use std::str::FromStr;

use thiserror::Error;

use crate::cob;
use crate::cob::{ObjectId, TypeName};
use crate::git;
use crate::issue;
use crate::patch;
use crate::prelude::NodeId;
use crate::storage::git::Repository;
use crate::storage::refs::SignedRefs;
use crate::storage::refs::sigrefs::SignedRefsReader;
use crate::storage::refs::sigrefs::read::{Budget, Tip as SigrefsTip};

/// COBs a batch stages at most, in its usual form, whatever it is asked
/// for. Its smallest form stages one.
pub const BATCH_COBS: usize = 64;

/// Remotes a scan unit reads at most, in its usual form. Its smallest form
/// reads one.
pub const SCAN_REMOTES: usize = 16;

/// COB tips a scan unit records at most, in its usual form, whatever the
/// remotes it reads sign: a remote with more is recorded a page at a time,
/// each page with the scan's checkpoint. Its smallest form records one.
pub const SCAN_TIPS: usize = 1_024;

/// Bytes a remote's signed refs may take, at most: its `refs` blob, which
/// names every ref it signs, a line each. Past it, the remote fails the
/// scan before its refs are read, rather than every unit reading them all.
/// At some 100 bytes a ref, this is some 80,000 refs.
pub const MAX_SIGNED_REFS: u64 = 8 * 1024 * 1024;

/// Bytes a remote's signed refs commit, or its tree, may take, at most.
const MAX_SIGNED_REFS_OBJECT: u64 = 64 * 1024;

/// Bytes a remote's `signature` blob takes: an Ed25519 signature's.
const SIGNATURE_BYTES: u64 = 64;

/// What one COB may take to materialize. One past any of these doesn't
/// load: it is a cache error, never an exhausted process.
/// - **Changes:** evaluating a history costs time on the order of the
///   square of its length, so this also bounds a unit's time.
/// - **Bytes:** what its changes' objects take, measured before each is
///   read.
pub const LIMITS: cob::Limits = cob::Limits {
    changes: 8_192,
    operations: 65_536,
    bytes: 64 * 1024 * 1024,
};

/// A row's JSON, at most.
pub const MAX_ROW: usize = 16 * 1024 * 1024;

/// The kinds of COB the cache holds, in the order a rebuild takes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    Issue,
    Patch,
}

impl Kind {
    /// The kinds, in the order a rebuild takes them.
    pub const ALL: [Kind; 2] = [Kind::Issue, Kind::Patch];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Issue => "issue",
            Self::Patch => "patch",
        }
    }

    /// Its COBs' type.
    pub fn typename(&self) -> &'static TypeName {
        match self {
            Self::Issue => &issue::TYPENAME,
            Self::Patch => &patch::TYPENAME,
        }
    }

    /// The cache table of its rows, and the column of their JSON.
    pub(super) fn table(&self) -> (&'static str, &'static str) {
        match self {
            Self::Issue => ("issues", "issue"),
            Self::Patch => ("patches", "patch"),
        }
    }

    /// The kind a rebuild takes after it, if any.
    pub fn next(&self) -> Option<Self> {
        match self {
            Self::Issue => Some(Self::Patch),
            Self::Patch => None,
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Kind {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "issue" => Ok(Self::Issue),
            "patch" => Ok(Self::Patch),
            other => Err(Error::Invalid(format!("unknown kind {other:?}"))),
        }
    }
}

/// Where a rebuild stands between batches: the kind it is at, and the last
/// COB of that kind it staged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub kind: Kind,
    pub after: Option<ObjectId>,
}

impl Default for Checkpoint {
    fn default() -> Self {
        Self {
            kind: Kind::Issue,
            after: None,
        }
    }
}

/// Where a rebuild's scan of its remotes stands: the last remote whose tips
/// are all recorded, the remote after it whose tips are partly recorded and
/// the last of its COB refs recorded, if any, and whether every remote has
/// been read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scan {
    pub after: Option<NodeId>,
    pub within: Option<(NodeId, git::fmt::RefString)>,
    pub complete: bool,
}

/// A COB's tip, as a remote's verified signed refs give it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tip {
    pub kind: Kind,
    pub id: ObjectId,
    pub oid: git::Oid,
}

/// A COB as the cache holds it: its kind, its ID, and its JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub kind: Kind,
    pub id: ObjectId,
    pub json: String,
}

/// What the rebuild left out of a COB whose history is invalid, as
/// heartwood's own load leaves it out. Its repository's data is intact, and
/// nothing is quarantined for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeftOut {
    pub kind: Kind,
    pub id: ObjectId,
    /// Whether the COB has no row: its root change is invalid, and heartwood
    /// loads none. Otherwise its row lacks the changes left out, and the
    /// changes after each on its branch.
    pub whole: bool,
    /// The changes left out, each with the changes after it: one, the root,
    /// when the whole COB is.
    pub changes: usize,
    /// The first change left out.
    pub first: git::Oid,
    /// Why it was.
    pub why: Why,
    /// The error its actions gave, or that its signature doesn't verify. It
    /// may hold what the change's author wrote, a ref name among it.
    pub reason: String,
}

/// Why a change was left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// Its signature doesn't verify.
    Signature,
    /// Its actions don't apply, under the COB's rules.
    Actions,
    /// It doesn't parse as a change: its manifest, signature, trailers or
    /// contents are malformed.
    Malformed,
    /// The COB's history has no root among the changes its tips reach:
    /// heartwood's own load finds none, and gives no object.
    Root,
}

impl Why {
    /// Its name, for a log.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Signature => "signature",
            Self::Actions => "actions",
            Self::Malformed => "malformed",
            Self::Root => "root",
        }
    }
}

/// A COB, materialized: its row, unless it has no tips or its root is
/// invalid, and what was left out of it, if anything.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Materialized {
    pub row: Option<Row>,
    pub left_out: Option<LeftOut>,
}

/// What [`batch`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Batch {
    /// It staged a batch: the next runs from this checkpoint.
    Continue(Checkpoint),
    /// Every COB is staged: the rebuild is ready to publish.
    Staged,
}

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Git(#[from] git::raw::Error),
    #[error("COB {kind} {id} doesn't load: {reason}")]
    Cob {
        kind: Kind,
        id: ObjectId,
        reason: String,
    },
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    State(#[from] super::state::Error),
    #[error("the signed refs of {remote} don't verify: {reason}")]
    Sigrefs { remote: NodeId, reason: String },
    #[error("the rebuild was stopped")]
    Stopped,
    #[error("invalid cache rebuild: {0}")]
    Invalid(String),
}

/// One unit of the scan of `repo`'s remotes, at its input `version`: in the
/// order of their IDs, from where the scan stands, up to `remotes` remotes,
/// and up to `tips` COB tips, at least one of each. A remote's tips are
/// recorded in the order of their ref names, a page at a time, each page
/// with the scan's checkpoint in one durable transaction, so a remote with
/// more tips than a unit takes is resumed after the last one recorded.
///
/// A remote's signed refs are verified as they are read: ones that don't
/// verify, or that take more than [`MAX_SIGNED_REFS`] bytes, fail the scan,
/// and so does one whose history takes more than the reader's default
/// [`Budget`] to read (Security R-21). It returns whether every remote has
/// been scanned.
pub fn scan(
    repo: &Repository,
    state: &mut super::state::State,
    version: git::Oid,
    remotes: usize,
    tips: usize,
) -> Result<bool, Error> {
    scan_within(repo, state, version, remotes, tips, Budget::DEFAULT)
}

/// [`scan`], reading each remote's signed refs within `budget`.
pub fn scan_within(
    repo: &Repository,
    state: &mut super::state::State,
    version: git::Oid,
    remotes: usize,
    tips: usize,
    budget: Budget,
) -> Result<bool, Error> {
    let at = state.scan(&repo.id, version)?.unwrap_or_default();
    if at.complete {
        return Ok(true);
    }
    let mut pending = Vec::new();
    for remote in repo.remote_ids()? {
        let remote = remote.map_err(|e| Error::Invalid(e.to_string()))?;
        if at.after.is_none_or(|after| remote > after) {
            pending.push(remote);
        }
    }
    pending.sort();
    pending.dedup();
    let (mut after, mut within) = (at.after, at.within);
    if pending.is_empty() {
        let next = Scan {
            after,
            within: None,
            complete: true,
        };
        state.scanned(&repo.id, version, None, &[], &next)?;
        return Ok(true);
    }
    let count = pending.len();
    let mut left = tips.max(1);
    for (i, remote) in pending.into_iter().take(remotes.max(1)).enumerate() {
        let from = within
            .take()
            .filter(|(partly, _)| *partly == remote)
            .map(|(_, name)| name);
        let refs = signed_refs(repo, &remote, budget)?;
        let mut page = Vec::new();
        let mut last = None;
        let mut more = false;
        for (name, oid) in refs.iter() {
            if from.as_ref().is_some_and(|from| name <= from) {
                continue;
            }
            let Some((typename, id)) = cob::object::parse_refstr(name) else {
                continue;
            };
            let Some(kind) = Kind::ALL
                .into_iter()
                .find(|kind| kind.typename() == &typename)
            else {
                continue;
            };
            if page.len() == left {
                more = true;
                break;
            }
            page.push(Tip {
                kind,
                id,
                oid: *oid,
            });
            last = Some(name.clone());
        }
        left -= page.len();
        if let (true, Some(last)) = (more, last) {
            let next = Scan {
                after,
                within: Some((remote, last)),
                complete: false,
            };
            state.scanned(&repo.id, version, Some(&remote), &page, &next)?;
            return Ok(false);
        }
        let complete = i + 1 == count;
        after = Some(remote);
        let next = Scan {
            after,
            within: None,
            complete,
        };
        state.scanned(&repo.id, version, Some(&remote), &page, &next)?;
        if complete {
            return Ok(true);
        }
        if left == 0 {
            return Ok(false);
        }
    }
    Ok(false)
}

/// `remote`'s signed refs in `repo`, verified: its `rad/sigrefs` commit,
/// whose objects are measured before they are read, its `refs` blob within
/// [`MAX_SIGNED_REFS`] and its `signature` blob a signature's size, then
/// read within `budget`, as its history may need walking.
fn signed_refs(repo: &Repository, remote: &NodeId, budget: Budget) -> Result<SignedRefs, Error> {
    let failed = |reason: String| Error::Sigrefs {
        remote: *remote,
        reason,
    };
    let backend = &repo.backend;
    let odb = backend.odb()?;
    let size = |oid: git::raw::Oid| {
        odb.read_header(oid)
            .map(|(size, _)| size as u64)
            .map_err(|e| failed(e.to_string()))
    };
    let too_large = |what: &str, size: u64, max: u64| {
        failed(format!("its {what} takes {size} bytes, more than {max}"))
    };
    let head = backend
        .refname_to_id(&format!("refs/namespaces/{remote}/refs/rad/sigrefs"))
        .map_err(|e| failed(e.to_string()))?;
    let commit_size = size(head)?;
    if commit_size > MAX_SIGNED_REFS_OBJECT {
        return Err(too_large("commit", commit_size, MAX_SIGNED_REFS_OBJECT));
    }
    let commit = backend
        .find_commit(head)
        .map_err(|e| failed(e.to_string()))?;
    let tree_size = size(commit.tree_id())?;
    if tree_size > MAX_SIGNED_REFS_OBJECT {
        return Err(too_large("tree", tree_size, MAX_SIGNED_REFS_OBJECT));
    }
    let tree = commit.tree().map_err(|e| failed(e.to_string()))?;
    if let Some(entry) = tree.get_name(crate::storage::refs::REFS_BLOB_PATH) {
        let refs_size = size(entry.id())?;
        if refs_size > MAX_SIGNED_REFS {
            return Err(too_large("refs blob", refs_size, MAX_SIGNED_REFS));
        }
    }
    if let Some(entry) = tree.get_name(crate::storage::refs::SIGNATURE_BLOB_PATH) {
        let signature_size = size(entry.id())?;
        if signature_size != SIGNATURE_BYTES {
            return Err(failed(format!(
                "its signature blob takes {signature_size} bytes, where a signature takes \
                 {SIGNATURE_BYTES}"
            )));
        }
    }
    let verifier =
        crate::crypto::VerifyingKey::try_from(remote).map_err(|e| failed(e.to_string()))?;
    SignedRefsReader::new(repo.id, SigrefsTip::Commit(head.into()), repo, &verifier)
        .with_budget(budget)
        .read()
        .map(|verified| verified.into_sigrefs_at(*remote))
        .map_err(|e| failed(e.to_string()))
}

/// Materializes the COB `id` of `kind` from its tips in `state`'s worklist,
/// strictly, within [`LIMITS`] and [`MAX_ROW`]: its row, with its JSON as the
/// cache writes it, and what of its history was left out as invalid. No row
/// if it has no tips, or its root is invalid. `stop` is asked between its
/// changes. One unit of a rebuild.
pub fn materialize(
    repo: &Repository,
    state: &super::state::State,
    kind: Kind,
    id: ObjectId,
    stop: &dyn Fn() -> bool,
) -> Result<Materialized, Error> {
    let tips = state.tips(&repo.id, kind, &id)?;
    materialize_within(repo, kind, id, &tips, &LIMITS, MAX_ROW, stop)
}

/// [`materialize`] from `tips`, within `limits` and a row of `max_row`
/// bytes.
pub fn materialize_within(
    repo: &Repository,
    kind: Kind,
    id: ObjectId,
    tips: &[git::Oid],
    limits: &cob::Limits,
    max_row: usize,
    stop: &dyn Fn() -> bool,
) -> Result<Materialized, Error> {
    let loaded = match kind {
        Kind::Issue => {
            cob::get_strict::<issue::Issue, _>(repo, &id, tips, limits, stop).map(|cob| {
                cob.map(|cob| {
                    let json = capped(&cob.object.object, max_row);
                    (json, cob.discarded, cob.skipped)
                })
            })
        }
        Kind::Patch => {
            cob::get_strict::<patch::Patch, _>(repo, &id, tips, limits, stop).map(|cob| {
                cob.map(|cob| {
                    let json = capped(&cob.object.object, max_row);
                    (json, cob.discarded, cob.skipped)
                })
            })
        }
    };
    let failed = |reason: String| Error::Cob { kind, id, reason };
    // The whole COB, left out: heartwood loads no object for it.
    let whole = |first: git::Oid, why: Why, reason: String| {
        Ok(Materialized {
            row: None,
            left_out: Some(LeftOut {
                kind,
                id,
                whole: true,
                changes: 1,
                first,
                why,
                reason,
            }),
        })
    };
    let (json, discarded, skipped) = match loaded {
        Ok(Some(loaded)) => loaded,
        Ok(None) => return Ok(Materialized::default()),
        Err(cob::StrictError::Stopped) => return Err(Error::Stopped),
        // The root isn't among the changes the tips reach, or its signature
        // doesn't verify, or it doesn't initialize the object for a reason
        // of its own.
        Err(cob::StrictError::Evaluate(cob::EvaluateError::MissingRoot(root))) => {
            return whole(
                root,
                Why::Root,
                "its history has no root among the changes its tips reach".to_owned(),
            );
        }
        Err(cob::StrictError::Evaluate(cob::EvaluateError::Signature(root))) => {
            return whole(root, Why::Signature, cob::Discard::Signature.to_string());
        }
        Err(cob::StrictError::Evaluate(cob::EvaluateError::Init(e)))
            if left_out(repo, kind, *id, &*e) =>
        {
            return whole(*id, Why::Actions, format!("its actions don't apply: {e}"));
        }
        Err(e) => return Err(failed(e.to_string())),
    };
    // A change left out for a read that failed, or an object missing that
    // its parents reach, not for its history: the row would lack what the
    // store should hold, so the COB doesn't load.
    if let Some(unread) = discarded.iter().find(|d| match &d.why {
        cob::Discard::Signature => false,
        cob::Discard::Apply(e) => !left_out(repo, kind, d.id, &**e),
    }) {
        return Err(failed(format!(
            "change {} doesn't apply: {}",
            unread.id, unread.why
        )));
    }
    let json = json.map_err(|e| failed(e.to_string()))?;
    // What was left out of the row, in the order it was met: a commit that
    // isn't a change isn't of the history, and isn't reported.
    let mut left = discarded
        .iter()
        .map(|d| {
            let why = match d.why {
                cob::Discard::Signature => Why::Signature,
                cob::Discard::Apply(_) => Why::Actions,
            };
            (d.id, why, d.why.to_string())
        })
        .chain(
            skipped
                .iter()
                .filter(|s| s.unloaded == cob::change::Unloaded::Malformed)
                .map(|s| (s.id, Why::Malformed, s.reason.clone())),
        );
    let left_out = left.next().map(|(first, why, reason)| LeftOut {
        kind,
        id,
        whole: false,
        changes: 1 + left.count(),
        first,
        why,
        reason,
    });
    Ok(Materialized {
        row: Some(Row { kind, id, json }),
        left_out,
    })
}

/// Whose the error a COB's change gave as its actions applied is ([`fault`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    /// Its history's: the change is invalid as heartwood's own load judges
    /// it, and heartwood leaves it out on every node that holds it. An action
    /// its author isn't authorized for, one that doesn't validate or decode,
    /// or a path its identity revision doesn't hold as a blob: in a tree the
    /// store holds, it is absent or of another type (`GIT_ENOTFOUND` in
    /// `GIT_ERROR_TREE`, or heartwood's own, in `GIT_ERROR_NONE`), or its
    /// object is of another type than the one named (`GIT_ENOTFOUND` in
    /// `GIT_ERROR_INVALID`).
    History,
    /// The store's: a read of what it holds that failed (I/O, an object that
    /// doesn't inflate or whose hash doesn't match, memory), the COB store's
    /// own errors, and any error of a type or class this doesn't know.
    Store,
    /// An object the store doesn't hold (`GIT_ERROR_ODB`): the one libgit2's
    /// error names, if it gives its whole ID ([`missing_oid`]). git's
    /// connectivity guarantees every object a commit's parents reach, so
    /// this is the store's, but for that very object when the change names
    /// it past its parents and the store doesn't hold it
    /// ([`absent_past_parents`]).
    Missing(Option<git::Oid>),
}

/// Whose `error`, the error a COB's change gave as its actions applied, is.
fn fault(error: &(dyn std::error::Error + 'static)) -> Fault {
    if let Some(e) = error.downcast_ref::<issue::Error>() {
        return fault_issue(e);
    }
    if let Some(e) = error.downcast_ref::<patch::Error>() {
        return fault_patch(e);
    }
    Fault::Store
}

/// [`fault`], for an issue's. Every variant is named, so a new one is
/// decided here.
fn fault_issue(e: &issue::Error) -> Fault {
    use issue::Error as E;
    match e {
        E::Doc(e) => fault_doc(e),
        E::Thread(e) => fault_thread(e),
        E::Op(e) => fault_op(e),
        E::TitleError(_)
        | E::NotAuthorized(..)
        | E::NotAllowed(_)
        | E::InvalidTitle(_)
        | E::MissingIdentity
        | E::Init(_) => Fault::History,
        E::Store(_) | E::CacheUpdate { .. } | E::CacheRemove { .. } | E::CacheRemoveAll { .. } => {
            Fault::Store
        }
    }
}

/// [`fault`], for a patch's. Every variant is named, so a new one is
/// decided here.
fn fault_patch(e: &patch::Error) -> Fault {
    use patch::Error as E;
    match e {
        E::Doc(e) => fault_doc(e),
        E::Thread(e) => fault_thread(e),
        E::Op(e) => fault_op(e),
        E::Git(e) => fault_git(e),
        // The identity document's payloads, as its author wrote them.
        E::DefaultBranch(_) | E::TargetBranch(_) | E::Payload(_) => Fault::History,
        E::Missing(_)
        | E::MissingIdentity
        | E::EmptyReview
        | E::DuplicateReview(..)
        | E::NotAuthorized(..)
        | E::NotAllowed(_)
        | E::RevisionNotFound(_)
        | E::Init(_) => Fault::History,
        E::Store(_) | E::CacheUpdate { .. } | E::CacheRemove { .. } | E::CacheRemoveAll { .. } => {
            Fault::Store
        }
    }
}

/// [`fault`], for the identity document a change names.
fn fault_doc(e: &crate::identity::DocError) -> Fault {
    use crate::identity::DocError as E;
    match e {
        E::Git(e) => fault_git(e),
        E::Json(_) | E::Delegates(_) | E::Threshold(_) | E::Missing => Fault::History,
    }
}

/// [`fault`], for a COB thread's.
fn fault_thread(e: &cob::thread::Error) -> Fault {
    use cob::thread::Error as E;
    match e {
        E::Op(e) => fault_op(e),
        E::Missing(_) | E::MissingIdentity | E::Comment(_) | E::Edit(_) | E::Init(_) => {
            Fault::History
        }
    }
}

/// [`fault`], for a change's op that doesn't decode.
fn fault_op(e: &cob::op::OpEncodingError) -> Fault {
    use cob::op::OpEncodingError as E;
    match e {
        E::Encoding(_) => Fault::History,
        E::Git(e) => fault_git(e),
    }
}

/// [`fault`], for libgit2's `e`. Only a `GIT_ENOTFOUND` about an object the
/// store holds may be the history's. One the store doesn't hold gives
/// `GIT_ERROR_ODB`, whatever names it: a ref, a commit's parent or tree, a
/// tree's entry ([`Fault::Missing`]). Its code is `GIT_ENOTFOUND`, but
/// libgit2's revision walk, which a merge's ancestry check runs, gives a
/// commit it doesn't find as `GIT_ERROR` (-1).
fn fault_git(e: &git::raw::Error) -> Fault {
    use git::raw::{ErrorClass as C, ErrorCode};
    match (e.code(), e.class()) {
        // A path that a tree the store holds doesn't hold, or holds as no
        // tree where the path goes through one (`GIT_ERROR_TREE`); an object
        // of another type than the one named (`GIT_ERROR_INVALID`);
        // heartwood's own `blob_at`, for a path that holds no blob
        // (`GIT_ERROR_NONE`).
        (ErrorCode::NotFound, C::Tree | C::Invalid | C::None) => Fault::History,
        (ErrorCode::NotFound | ErrorCode::GenericError, C::Odb) => Fault::Missing(missing_oid(e)),
        _ => Fault::Store,
    }
}

/// The object libgit2's `e` says the store doesn't hold, by its whole ID:
/// `object not found - <what> (<id>)`, as libgit2 writes it for an object
/// it looked up by its whole ID and found in no backend. `None` for any
/// other message, or a shorter ID.
fn missing_oid(e: &git::raw::Error) -> Option<git::Oid> {
    let id = e
        .message()
        .strip_prefix("object not found - ")?
        .rsplit_once('(')?
        .1
        .strip_suffix(')')?;
    if id.len() != 40 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    git::raw::Oid::from_str(id).ok().map(git::Oid::from)
}

/// Whether a COB's change `change`, whose actions gave `error`, is left out
/// as heartwood's own load leaves it out: for its history, or because the
/// read that failed is of an object the change names past its parents,
/// which the store doesn't hold. Any other missing object, and one this
/// can't tell, is the store's.
fn left_out(
    repo: &Repository,
    kind: Kind,
    change: git::Oid,
    error: &(dyn std::error::Error + 'static),
) -> bool {
    match fault(error) {
        Fault::History => true,
        Fault::Store | Fault::Missing(None) => false,
        Fault::Missing(Some(missing)) => absent_past_parents(repo, kind, change).contains(&missing),
    }
}

/// The objects the change `change` of a COB of `kind` names past its
/// commit's parents that the store doesn't hold: an identity revision or a
/// merge's commit that isn't one of its parents, or a submodule's commit
/// where its identity revision's document should be. git's connectivity
/// doesn't guarantee the store holds such an object. heartwood writes each
/// as a parent, and a document as a blob; a change that names one otherwise
/// may name what its author never published, and heartwood's own load
/// leaves it out on every node that lacks it. Every other object its actions
/// read, its parents reach.
///
/// Only what this reads establishes them: a read that fails here is the
/// store's, as the change's own was, and none are.
fn absent_past_parents(repo: &Repository, kind: Kind, change: git::Oid) -> Vec<git::Oid> {
    let (Ok(commit), Ok(odb)) = (repo.backend.find_commit(change.into()), repo.backend.odb())
    else {
        return Vec::new();
    };
    let parents = commit.parent_ids().map(git::Oid::from).collect::<Vec<_>>();
    let absent = |oid: &git::Oid| !odb.exists((*oid).into());
    let past = |oid: &git::Oid| !parents.contains(oid) && absent(oid);
    let (identity, merges) = match kind {
        Kind::Issue => match cob::Op::<issue::Action>::load(repo, change) {
            Ok(op) => (op.identity, Vec::new()),
            Err(_) => return Vec::new(),
        },
        Kind::Patch => match cob::Op::<patch::Action>::load(repo, change) {
            Ok(op) => {
                let merges = op
                    .actions
                    .iter()
                    .filter_map(|action| match action {
                        patch::Action::Merge { commit, .. } => Some(*commit),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                (op.identity, merges)
            }
            Err(_) => return Vec::new(),
        },
    };
    let mut named = merges.into_iter().filter(past).collect::<Vec<_>>();
    let Some(identity) = identity else {
        return named;
    };
    if past(&identity) {
        named.push(identity);
        return named;
    }
    // A submodule's commit is another repository's.
    let path = std::path::Path::new("embeds").join(*crate::identity::doc::PATH);
    let submodule = repo
        .backend
        .find_commit(identity.into())
        .and_then(|revision| revision.tree())
        .and_then(|tree| tree.get_path(&path))
        .ok()
        .filter(|entry| entry.kind() == Some(git::raw::ObjectType::Commit))
        .map(|entry| git::Oid::from(entry.id()));
    named.extend(submodule.filter(past));
    named
}

/// `object`'s JSON, unless it is longer than `max` bytes: written into a
/// buffer that refuses to grow past it, rather than whole first.
fn capped(object: &impl serde::Serialize, max: usize) -> Result<String, serde_json::Error> {
    struct Capped {
        bytes: Vec<u8>,
        max: usize,
    }
    impl io::Write for Capped {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.bytes.len() + buf.len() > self.max {
                return Err(io::Error::other(format!(
                    "the row's JSON is longer than {} bytes",
                    self.max
                )));
            }
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut out = Capped {
        bytes: Vec::new(),
        max,
    };
    serde_json::to_writer(&mut out, object)?;
    String::from_utf8(out.bytes).map_err(|e| serde_json::Error::io(io::Error::other(e)))
}

/// One batch of the rebuild of `repo`'s cache, at its input `version`, once
/// its scan is complete: up to `limit` COBs after `from`, at most
/// [`BATCH_COBS`], taken from the worklist and materialized one at a time,
/// each row staged as it is made, then the next checkpoint. Kinds follow each
/// other; after the last COB of the last kind, it is [`Batch::Staged`].
pub fn batch(
    repo: &Repository,
    state: &mut super::state::State,
    version: git::Oid,
    from: &Checkpoint,
    limit: usize,
    stop: &dyn Fn() -> bool,
) -> Result<Batch, Error> {
    if !state
        .scan(&repo.id, version)?
        .is_some_and(|scan| scan.complete)
    {
        return Err(Error::Invalid(
            "the scan of the repository's remotes isn't complete".to_owned(),
        ));
    }
    let limit = limit.clamp(1, BATCH_COBS);
    let mut at = from.clone();
    let mut taken = 0;
    let end = loop {
        let (ids, more) = state.worklist(&repo.id, at.kind, at.after.as_ref(), limit - taken)?;
        for id in ids {
            if let Some(row) = materialize(repo, state, at.kind, id, stop)?.row {
                state.stage_row(&repo.id, &row)?;
            }
            at.after = Some(id);
            taken += 1;
        }
        if more {
            break false;
        }
        match at.kind.next() {
            Some(kind) => {
                at = Checkpoint { kind, after: None };
                if taken >= limit {
                    break false;
                }
            }
            None => break true,
        }
    };
    state.save_cache_checkpoint(&repo.id, version, &at)?;
    Ok(if end {
        Batch::Staged
    } else {
        Batch::Continue(at)
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::BTreeMap;
    use std::ops::ControlFlow;

    use super::*;
    use crate::cob::migrate;
    use crate::cob::patch::MergeTarget;
    use crate::crypto::Signer as _;
    use crate::storage::git::reconcile::state::{Publication, State, Step};
    use crate::storage::{ReadRepository as _, SignRepository as _};
    use crate::test;

    struct Fixture {
        _tmp: tempfile::TempDir,
        alice: test::setup::NodeWithRepo,
        path: std::path::PathBuf,
        cache: cob::cache::StoreWriter,
        state: State,
    }

    /// Alice's repository with three issues and two patches, and an empty
    /// cache beside it, and the reconcile state in the same database.
    fn fixture() -> Fixture {
        let alice = test::setup::NodeWithRepo::default();
        {
            let mut issues = issue::Cache::no_cache(&*alice.repo, &alice.signer).unwrap();
            for title in ["First", "Second", "Third"] {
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
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(cob::cache::COBS_DB_FILE);
        let cache = cob::cache::StoreWriter::open(&path)
            .unwrap()
            .with_migrations(migrate::ignore)
            .unwrap();
        let state = State::open(&path).unwrap();
        Fixture {
            _tmp: tmp,
            alice,
            path,
            cache,
            state,
        }
    }

    impl Fixture {
        fn repo(&self) -> &Repository {
            &self.alice.repo
        }

        fn version(&self) -> git::Oid {
            super::super::state::version(self.repo()).unwrap()
        }

        /// The repository's live cache rows, by kind and ID.
        fn live(&self) -> BTreeMap<(Kind, String), String> {
            rows(&self.cache, self.repo().id)
        }

        /// Scans the repository's remotes at its version, whole.
        fn scan(&mut self) {
            let version = self.version();
            while !scan(
                &self.alice.repo,
                &mut self.state,
                version,
                SCAN_REMOTES,
                SCAN_TIPS,
            )
            .unwrap()
            {}
        }

        /// Every batch of a rebuild from `from`, with `limit` COBs each, its
        /// scan first: how many batches it took. More batches than COBs, and
        /// two more, fail the test.
        fn rebuild(&mut self, mut from: Checkpoint, limit: usize) -> usize {
            self.scan();
            let version = self.version();
            for batches in 1..=5 + 2 {
                match batch(
                    &self.alice.repo,
                    &mut self.state,
                    version,
                    &from,
                    limit,
                    &|| false,
                )
                .unwrap()
                {
                    Batch::Continue(next) => from = next,
                    Batch::Staged => return batches,
                }
            }
            panic!("a rebuild of five COBs ran past seven batches")
        }

        /// The IDs of the repository's COBs of `kind`, in order.
        fn ids(&self, kind: Kind) -> Vec<ObjectId> {
            let mut ids = Vec::new();
            let name = |name: &str| name.contains(&format!("/refs/cobs/{}/", kind.typename()));
            for r in self.repo().backend.references().unwrap() {
                let r = r.unwrap();
                let Some(name) = r.name().ok().filter(|n| name(n)) else {
                    continue;
                };
                let id = name.rsplit('/').next().unwrap().parse().unwrap();
                ids.push(id);
            }
            ids.sort();
            ids.dedup();
            ids
        }

        /// Staged rows, by kind and ID.
        fn staged(&self) -> BTreeMap<(Kind, String), String> {
            let mut rows = BTreeMap::new();
            self.cache
                .raw_query(|db| {
                    let mut stmt =
                        db.prepare("SELECT kind, id, json FROM rebuild_staging WHERE rid = ?1")?;
                    stmt.bind((1, &self.repo().id))?;
                    for row in stmt.into_iter() {
                        let row = row?;
                        rows.insert(
                            (
                                row.read::<&str, _>("kind").parse().unwrap(),
                                row.read::<&str, _>("id").to_owned(),
                            ),
                            row.read::<&str, _>("json").to_owned(),
                        );
                    }
                    Ok::<_, sqlite::Error>(())
                })
                .unwrap();
            rows
        }

        /// Appends a change of `action` to the issue `id`, signed by `signer`,
        /// under `signer`'s namespace, from the issue's tip there, or from
        /// `from`: past the typed API, which refuses an action that doesn't
        /// apply.
        fn append(
            &self,
            signer: &impl crate::crypto::Signer,
            id: &ObjectId,
            from: git::Oid,
            action: &issue::Action,
        ) -> git::Oid {
            use crate::cob::change::Storage as _;
            use crate::cob::object::Storage as _;

            let resource = self.repo().identity_head().unwrap();
            let entry = self
                .repo()
                .store(
                    Some(resource),
                    vec![],
                    signer,
                    cob::change::Template {
                        type_name: issue::TYPENAME.clone(),
                        tips: vec![from],
                        message: "A change".to_owned(),
                        embeds: vec![],
                        contents: nonempty::NonEmpty::new(serde_json::to_vec(action).unwrap()),
                    },
                )
                .unwrap();
            self.repo()
                .update(signer.public_key(), &issue::TYPENAME, id, &entry.id)
                .unwrap();
            entry.id
        }

        /// The tip of the COB `id` of `kind` under alice's namespace.
        fn tip(&self, kind: Kind, id: &ObjectId) -> git::Oid {
            let name = format!(
                "refs/namespaces/{}/refs/cobs/{}/{id}",
                self.alice.signer.public_key(),
                kind.typename()
            );
            self.repo().backend.refname_to_id(&name).unwrap().into()
        }
    }

    fn rows(
        cache: &cob::cache::StoreWriter,
        rid: crate::prelude::RepoId,
    ) -> BTreeMap<(Kind, String), String> {
        let mut rows = BTreeMap::new();
        for kind in Kind::ALL {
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
    fn written_all(repo: &Repository) -> BTreeMap<(Kind, String), String> {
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

    #[test]
    fn a_rebuild_stages_in_batches_and_publishes_at_once() {
        let mut f = fixture();
        let rid = f.repo().id;
        let expected = written_all(f.repo());
        assert_eq!(expected.len(), 5);
        // The live cache is out of date: a COB that is gone, and one whose row
        // is stale.
        let gone = ObjectId::from_str("0123456789abcdef0123456789abcdef01234567").unwrap();
        let (_, id) = expected.keys().next().unwrap().clone();
        f.cache
            .raw_query(|db| {
                db.execute(format!(
                    "INSERT INTO issues (id, repo, issue) VALUES ('{gone}', '{}', '{{}}'),
                     ('{id}', '{}', '{{}}')",
                    rid.urn(),
                    rid.urn()
                ))
            })
            .unwrap();
        let before = f.live();
        assert_eq!(before.len(), 2);

        let version = f.version();
        f.state.begin(&rid, version).unwrap();
        f.scan();
        // Three batches of two, the last one patch; the cache is unchanged
        // meanwhile.
        let mut from = Checkpoint::default();
        let mut batches = 0;
        loop {
            batches += 1;
            assert!(batches <= 7);
            match batch(&f.alice.repo, &mut f.state, version, &from, 2, &|| false).unwrap() {
                Batch::Continue(next) => {
                    assert_eq!(f.live(), before, "a reader saw the rebuild half-done");
                    assert_eq!(
                        f.state.cache_checkpoint(&rid, f.version()).unwrap(),
                        Some(next.clone())
                    );
                    from = next;
                }
                Batch::Staged => break,
            }
        }
        assert_eq!(batches, 3);
        assert_eq!(f.live(), before);

        f.state.publish(&rid, Publication::Start).unwrap();
        assert_eq!(
            f.live(),
            expected,
            "the rebuilt cache isn't heartwood's own"
        );
        assert!(
            f.state
                .begin(&rid, f.version())
                .unwrap()
                .contains(&Step::Cache)
        );
        assert_eq!(f.state.cache_checkpoint(&rid, f.version()).unwrap(), None);
        assert_eq!(f.state.scan(&rid, f.version()).unwrap(), None);
        // Publication cleared the staging and the worklist.
        assert!(f.staged().is_empty(), "publication left the staging");
        for kind in Kind::ALL {
            let (ids, _) = f.state.worklist(&rid, kind, None, BATCH_COBS).unwrap();
            assert!(ids.is_empty(), "publication left the {kind} worklist");
        }
    }

    #[test]
    fn a_rebuild_resumes_where_it_stopped() {
        let mut f = fixture();
        let rid = f.repo().id;
        let version = f.version();
        f.state.begin(&rid, version).unwrap();
        f.scan();
        let Batch::Continue(at) = batch(
            &f.alice.repo,
            &mut f.state,
            version,
            &Checkpoint::default(),
            1,
            &|| false,
        )
        .unwrap() else {
            panic!("staged at once")
        };
        // The process ends; the next one resumes from the recorded checkpoint.
        drop(std::mem::replace(
            &mut f.state,
            State::open(&f.path).unwrap(),
        ));
        assert!(f.state.begin(&rid, version).unwrap().is_empty());
        let from = f.state.cache_checkpoint(&rid, version).unwrap().unwrap();
        assert_eq!(from, at);
        // In its smallest form, one COB a batch: four more, as one is staged.
        assert_eq!(f.rebuild(from, 1), 4);
        f.state.publish(&rid, Publication::Start).unwrap();
        assert_eq!(f.live(), written_all(f.repo()));
    }

    #[test]
    fn a_changed_repository_starts_its_rebuild_over() {
        let mut f = fixture();
        let rid = f.repo().id;
        let version = f.version();
        f.state.begin(&rid, version).unwrap();
        f.scan();
        batch(
            &f.alice.repo,
            &mut f.state,
            version,
            &Checkpoint::default(),
            2,
            &|| false,
        )
        .unwrap();
        assert!(f.state.cache_checkpoint(&rid, version).unwrap().is_some());

        // Another version: the scan, the staging and the checkpoint are
        // discarded.
        let other = git::Oid::from(git::raw::Oid::from_bytes(&[7; 20]).unwrap());
        f.state.begin(&rid, other).unwrap();
        assert_eq!(f.state.cache_checkpoint(&rid, version).unwrap(), None);
        assert_eq!(f.state.scan(&rid, version).unwrap(), None);
        assert!(
            f.state
                .worklist(&rid, Kind::Issue, None, 64)
                .unwrap()
                .0
                .is_empty()
        );
        f.state.publish(&rid, Publication::Start).unwrap();
        assert!(f.live().is_empty(), "a discarded staging was published");
    }

    #[test]
    fn an_online_publication_deletes_the_repair_s_progress() {
        let mut f = fixture();
        let rid = f.repo().id;
        let version = f.version();
        f.state.begin(&rid, version).unwrap();
        f.state.finish(&rid, Step::Namespaces).unwrap();
        assert_eq!(f.rebuild(Checkpoint::default(), BATCH_COBS), 1);
        f.state.publish(&rid, Publication::Online).unwrap();
        assert_eq!(f.live(), written_all(f.repo()));
        // No completion record survives into the run.
        assert!(f.state.begin(&rid, version).unwrap().is_empty());
    }

    #[test]
    fn a_batch_needs_its_scan_complete() {
        let mut f = fixture();
        let version = f.version();
        assert!(matches!(
            batch(
                &f.alice.repo,
                &mut f.state,
                version,
                &Checkpoint::default(),
                1,
                &|| false
            ),
            Err(Error::Invalid(_))
        ));
    }

    #[test]
    // A tip that isn't a change, a blob alice's signed refs name as the
    // first issue's: heartwood's own load gives no object for the issue,
    // and leaves it out. So does the rebuild: no row, reported, and the
    // batch goes on, as `write_all` does. A tip the store doesn't have still
    // fails the COB: it is the store's failure.
    fn a_tip_that_isn_t_a_change_has_no_row() {
        let mut f = fixture();
        let rid = f.repo().id;
        let ids = f.ids(Kind::Issue);
        assert_eq!(ids.len(), 3);
        let blob = f.repo().backend.blob(b"not a COB").unwrap();
        let name = format!(
            "refs/namespaces/{}/refs/cobs/{}/{}",
            f.alice.signer.public_key(),
            issue::TYPENAME.as_str(),
            ids[0]
        );
        f.repo()
            .backend
            .reference(&name, blob, true, "test")
            .unwrap();
        f.repo().sign_refs(&f.alice.signer).unwrap();
        let permissive = written_all(f.repo());
        assert!(!permissive.contains_key(&(Kind::Issue, ids[0].to_string())));
        let version = f.version();
        f.state.begin(&rid, version).unwrap();
        f.scan();
        let materialized = materialize(f.repo(), &f.state, Kind::Issue, ids[0], &|| false).unwrap();
        assert_eq!(materialized.row, None);
        let left_out = materialized.left_out.unwrap();
        assert_eq!((left_out.whole, left_out.why), (true, Why::Root));
        assert_eq!(f.rebuild(Checkpoint::default(), BATCH_COBS), 1);
        assert_eq!(f.staged(), permissive);

        let missing = git::Oid::from(git::raw::Oid::from_bytes(&[7; 20]).unwrap());
        let err = materialize_within(
            f.repo(),
            Kind::Issue,
            ids[1],
            &[f.tip(Kind::Issue, &ids[1]), missing],
            &LIMITS,
            MAX_ROW,
            &|| false,
        )
        .unwrap_err();
        assert!(
            matches!(&err, Error::Cob { reason, .. } if reason.contains("doesn't load")),
            "{err}"
        );
    }

    #[test]
    fn a_cache_checkpoint_holds_at_its_version_only() {
        let mut f = fixture();
        let rid = f.repo().id;
        let version = f.version();
        f.state.begin(&rid, version).unwrap();
        f.scan();
        let Batch::Continue(at) = batch(
            &f.alice.repo,
            &mut f.state,
            version,
            &Checkpoint::default(),
            1,
            &|| false,
        )
        .unwrap() else {
            panic!("staged at once")
        };
        let other = git::Oid::from(git::raw::Oid::from_bytes(&[7; 20]).unwrap());
        assert_eq!(f.state.cache_checkpoint(&rid, version).unwrap(), Some(at));
        assert_eq!(f.state.cache_checkpoint(&rid, other).unwrap(), None);
    }

    #[test]
    fn the_worklist_pages_cobs_in_order_after_a_checkpoint() {
        let mut f = fixture();
        let rid = f.repo().id;
        f.state.begin(&rid, f.version()).unwrap();
        f.scan();
        let all = f.ids(Kind::Issue);
        let (listed, more) = f
            .state
            .worklist(&rid, Kind::Issue, None, BATCH_COBS)
            .unwrap();
        assert!(!more);
        assert_eq!(listed, all);
        let (first, more) = f.state.worklist(&rid, Kind::Issue, None, 2).unwrap();
        assert!(more);
        assert_eq!(first, all[..2]);
        let (rest, more) = f
            .state
            .worklist(&rid, Kind::Issue, Some(&first[1]), 2)
            .unwrap();
        assert!(!more);
        assert_eq!(rest, all[2..]);
        assert_eq!(
            f.state
                .worklist(&rid, Kind::Patch, None, BATCH_COBS)
                .unwrap()
                .0,
            f.ids(Kind::Patch)
        );
    }

    #[test]
    // Review of heartwood #18, round 1: batches page the worklist the scan
    // made once; they don't look at the repository's refs again.
    fn batches_read_the_worklist_not_the_refs() {
        let mut f = fixture();
        let rid = f.repo().id;
        let version = f.version();
        f.state.begin(&rid, version).unwrap();
        f.scan();
        // Every issue and patch ref is gone; their objects stay.
        let names = f
            .repo()
            .backend
            .references()
            .unwrap()
            .map(|r| r.unwrap().name().unwrap().to_owned())
            .filter(|name| {
                Kind::ALL
                    .iter()
                    .any(|kind| name.contains(&format!("/refs/cobs/{}/", kind.typename())))
            })
            .collect::<Vec<_>>();
        assert_eq!(names.len(), 5);
        for name in names {
            f.repo()
                .backend
                .find_reference(&name)
                .unwrap()
                .delete()
                .unwrap();
        }
        assert_eq!(
            batch(
                &f.alice.repo,
                &mut f.state,
                version,
                &Checkpoint::default(),
                BATCH_COBS,
                &|| false
            )
            .unwrap(),
            Batch::Staged
        );
        assert_eq!(f.staged().len(), 5);
    }

    #[test]
    // Review of heartwood #18, round 1: the scan reads a remote at a time, and
    // resumes past the last one it recorded.
    fn a_scan_resumes_a_remote_at_a_time() {
        let mut f = fixture();
        let rid = f.repo().id;
        let id = f.ids(Kind::Issue)[0];
        // Bob comments on the first issue: a remote of his own, with signed
        // refs.
        let bob = crate::crypto::SigningKey::mock(80);
        {
            let mut issues = issue::Cache::no_cache(&*f.alice.repo, &bob).unwrap();
            let mut issue = issues.get_mut(&id).unwrap();
            let root = *issue.root().0;
            issue.comment("Bob's comment", root, []).unwrap();
        }
        let version = f.version();
        f.state.begin(&rid, version).unwrap();
        assert!(!scan(&f.alice.repo, &mut f.state, version, 1, SCAN_TIPS).unwrap());
        drop(std::mem::replace(
            &mut f.state,
            State::open(&f.path).unwrap(),
        ));
        assert!(scan(&f.alice.repo, &mut f.state, version, 1, SCAN_TIPS).unwrap());
        assert!(f.state.scan(&rid, version).unwrap().unwrap().complete);
        // The issue has a tip from each remote.
        assert_eq!(f.state.tips(&rid, Kind::Issue, &id).unwrap().len(), 2);
        // And the rebuild is the one heartwood writes, with Bob's comment.
        assert_eq!(f.rebuild(Checkpoint::default(), BATCH_COBS), 1);
        f.state.publish(&rid, Publication::Start).unwrap();
        assert_eq!(f.live(), written_all(f.repo()));
    }

    #[test]
    // Review of heartwood #18, round 2: a remote's tips are recorded a page at
    // a time, at most `tips` a unit across the remotes it reads, each page
    // with the scan's checkpoint, and a scan cut off between pages resumes
    // after the last tip recorded.
    fn a_remote_s_tips_are_scanned_a_page_at_a_time() {
        let mut f = fixture();
        let rid = f.repo().id;
        let ids = f.ids(Kind::Issue);
        // Bob comments on the first issue: a second remote, with one tip.
        let bob = crate::crypto::SigningKey::mock(80);
        {
            let mut issues = issue::Cache::no_cache(&*f.alice.repo, &bob).unwrap();
            let mut issue = issues.get_mut(&ids[0]).unwrap();
            let root = *issue.root().0;
            issue.comment("Bob's comment", root, []).unwrap();
        }
        let last = (*f.alice.signer.public_key()).max(*bob.public_key());
        let version = f.version();
        f.state.begin(&rid, version).unwrap();
        // The worklist's rows: a tip for each COB a remote signs.
        let rows = |state: &State| {
            Kind::ALL
                .into_iter()
                .flat_map(|kind| {
                    let (ids, _) = state.worklist(&rid, kind, None, BATCH_COBS).unwrap();
                    ids.into_iter().map(move |id| (kind, id))
                })
                .map(|(kind, id)| state.tips(&rid, kind, &id).unwrap().len())
                .sum::<usize>()
        };
        // Alice's five tips and Bob's one, a tip a unit, as a new process
        // takes each: six units, each recording one.
        for unit in 1..=6 {
            drop(std::mem::replace(
                &mut f.state,
                State::open(&f.path).unwrap(),
            ));
            let complete = scan(&f.alice.repo, &mut f.state, version, SCAN_REMOTES, 1).unwrap();
            assert_eq!(complete, unit == 6, "unit {unit}");
            assert_eq!(rows(&f.state), unit, "unit {unit}");
            let at = f.state.scan(&rid, version).unwrap().unwrap();
            if let Some((_, name)) = &at.within {
                assert!(name.as_str().starts_with("refs/cobs/"), "{name}");
            }
        }
        let at = f.state.scan(&rid, version).unwrap().unwrap();
        assert_eq!((at.after, at.within, at.complete), (Some(last), None, true));
        assert_eq!(f.state.tips(&rid, Kind::Issue, &ids[0]).unwrap().len(), 2);
        // The worklist is whole: the rebuild is the one heartwood writes, with
        // Bob's comment.
        assert_eq!(f.rebuild(Checkpoint::default(), BATCH_COBS), 1);
        f.state.publish(&rid, Publication::Start).unwrap();
        assert_eq!(f.live(), written_all(f.repo()));
    }

    #[test]
    // Review of heartwood #18, rounds 2 and 3: a remote whose signed refs
    // take more than `MAX_SIGNED_REFS` bytes fails the scan before they are
    // read, and so does one whose signed refs commit, or its tree, is too
    // large, or whose signature blob isn't a signature's size.
    fn signed_refs_past_their_limit_fail_the_scan() {
        let mut f = fixture();
        let rid = f.repo().id;
        let eve = crate::crypto::SigningKey::mock(83);
        let author = git::raw::Signature::now("eve", "eve@example.com").unwrap();
        // A commit of `message`, whose tree holds `entries` names for a refs
        // blob of `refs` bytes, and a signature blob of `signature` bytes.
        let commit = |message: &str, entries: usize, refs: usize, signature: usize| {
            let backend = &f.repo().backend;
            let blob = backend.blob(&vec![b'a'; refs]).unwrap();
            let mut tree = backend.treebuilder(None).unwrap();
            tree.insert(
                crate::storage::refs::REFS_BLOB_PATH,
                blob,
                git::raw::FileMode::Blob.into(),
            )
            .unwrap();
            tree.insert(
                crate::storage::refs::SIGNATURE_BLOB_PATH,
                backend.blob(&vec![b's'; signature]).unwrap(),
                git::raw::FileMode::Blob.into(),
            )
            .unwrap();
            for i in 0..entries {
                tree.insert(
                    format!("entry-{i:05}"),
                    blob,
                    git::raw::FileMode::Blob.into(),
                )
                .unwrap();
            }
            let tree = backend.find_tree(tree.write().unwrap()).unwrap();
            backend
                .commit(None, &author, &author, message, &tree, &[])
                .unwrap()
        };
        let over = MAX_SIGNED_REFS_OBJECT as usize + 1;
        let large = "more than";
        let signature = "where a signature takes 64";
        for (head, what, said) in [
            (
                commit("Signed refs", 0, MAX_SIGNED_REFS as usize + 1, 64),
                "refs blob",
                large,
            ),
            (commit("Signed refs", over / 30, 1, 64), "tree", large),
            (commit(&"a".repeat(over), 0, 1, 64), "commit", large),
            (
                commit("Signed refs", 0, 1, 32 * 1024 * 1024),
                "signature blob",
                signature,
            ),
            (commit("Signed refs", 0, 1, 63), "signature blob", signature),
        ] {
            f.repo()
                .backend
                .reference(
                    &format!("refs/namespaces/{}/refs/rad/sigrefs", eve.public_key()),
                    head,
                    true,
                    "test",
                )
                .unwrap();
            let version = f.version();
            f.state.begin(&rid, version).unwrap();
            let err = scan(
                &f.alice.repo,
                &mut f.state,
                version,
                SCAN_REMOTES,
                SCAN_TIPS,
            )
            .unwrap_err();
            assert!(
                matches!(
                    &err,
                    Error::Sigrefs { remote, reason }
                        if remote == eve.public_key()
                            && reason.contains(what)
                            && reason.contains(said)
                ),
                "{what}: {err}"
            );
        }
    }

    #[test]
    // Review of heartwood #18, round 3, and Security R-21: a remote whose
    // signed refs head has the old format, whose history every reader walks,
    // fails the scan once that history takes more than the reader's budget,
    // rather than being walked whole. Within the budget it scans.
    fn an_old_format_history_past_the_budget_fails_the_scan() {
        use crate::crypto::signature::Signer as _;

        let mut f = fixture();
        let rid = f.repo().id;
        let eve = crate::crypto::SigningKey::mock(84);
        let author = git::raw::Signature::now("eve", "eve@example.com").unwrap();
        // 65 commits, oldest first, each signing a refs blob of the old
        // format: neither `refs/rad/root` nor a parent entry.
        let head = {
            let backend = &f.repo().backend;
            let mut parent: Option<git::raw::Oid> = None;
            for i in 0..65u8 {
                let refs = format!("{} refs/heads/main\n", git::Oid::from_sha1([i + 1; 20]));
                let signature: crate::crypto::Signature = eve.sign(refs.as_bytes());
                let mut tree = backend.treebuilder(None).unwrap();
                tree.insert(
                    crate::storage::refs::REFS_BLOB_PATH,
                    backend.blob(refs.as_bytes()).unwrap(),
                    git::raw::FileMode::Blob.into(),
                )
                .unwrap();
                tree.insert(
                    crate::storage::refs::SIGNATURE_BLOB_PATH,
                    backend.blob(&signature.to_vec()).unwrap(),
                    git::raw::FileMode::Blob.into(),
                )
                .unwrap();
                let tree = backend.find_tree(tree.write().unwrap()).unwrap();
                let parents = parent.map(|p| backend.find_commit(p).unwrap());
                parent = Some(
                    backend
                        .commit(
                            None,
                            &author,
                            &author,
                            "sigrefs",
                            &tree,
                            &parents.iter().collect::<Vec<_>>(),
                        )
                        .unwrap(),
                );
            }
            parent.unwrap()
        };
        f.repo()
            .backend
            .reference(
                &format!("refs/namespaces/{}/refs/rad/sigrefs", eve.public_key()),
                head,
                true,
                "test",
            )
            .unwrap();
        let version = f.version();
        let scan_in = |f: &mut Fixture, commits: usize| {
            f.state.begin(&rid, version).unwrap();
            f.state.clear_repository(&rid).unwrap();
            f.state.begin(&rid, version).unwrap();
            scan_within(
                &f.alice.repo,
                &mut f.state,
                version,
                SCAN_REMOTES,
                SCAN_TIPS,
                Budget {
                    commits,
                    ..Budget::DEFAULT
                },
            )
        };
        // The head alone, then the walk over all 65, the head among them.
        let err = scan_in(&mut f, 65).unwrap_err();
        assert!(
            matches!(
                &err,
                Error::Sigrefs { remote, reason }
                    if remote == eve.public_key() && reason.contains("65 commits")
            ),
            "{err}"
        );
        assert!(scan_in(&mut f, 66).unwrap());
        // The default budget scans it too.
        f.state.clear_repository(&rid).unwrap();
        f.state.begin(&rid, version).unwrap();
        assert!(
            scan(
                &f.alice.repo,
                &mut f.state,
                version,
                SCAN_REMOTES,
                SCAN_TIPS
            )
            .unwrap()
        );
    }

    #[test]
    // Review of heartwood #18, round 1: a tip that no verified signed refs
    // name is never read. Eve's comment under her namespace, which has no
    // signed refs, isn't in the rebuilt issue, where heartwood's own
    // permissive load takes it.
    fn a_tip_no_signed_refs_name_is_never_read() {
        let mut f = fixture();
        let rid = f.repo().id;
        let id = f.ids(Kind::Issue)[0];
        let eve = crate::crypto::SigningKey::mock(81);
        {
            let mut issues = issue::Cache::no_cache(&*f.alice.repo, &eve).unwrap();
            let mut issue = issues.get_mut(&id).unwrap();
            let root = *issue.root().0;
            issue.comment("Eve's comment", root, []).unwrap();
        }
        // Eve's signed refs are gone; her COB ref stays.
        f.repo()
            .backend
            .find_reference(&format!(
                "refs/namespaces/{}/refs/rad/sigrefs",
                eve.public_key()
            ))
            .unwrap()
            .delete()
            .unwrap();
        let permissive = written_all(f.repo());
        let version = f.version();
        f.state.begin(&rid, version).unwrap();
        f.scan();
        assert_eq!(
            f.state.tips(&rid, Kind::Issue, &id).unwrap(),
            [f.tip(Kind::Issue, &id)]
        );
        let row = materialize(f.repo(), &f.state, Kind::Issue, id, &|| false)
            .unwrap()
            .row
            .unwrap();
        assert!(!row.json.contains("Eve's comment"));
        assert!(permissive[&(Kind::Issue, id.to_string())].contains("Eve's comment"));
    }

    #[test]
    // Review of heartwood #18, round 1: a remote whose signed refs don't
    // verify fails the scan: none of its tips is taken.
    fn a_remote_whose_signed_refs_don_t_verify_fails_the_scan() {
        let mut f = fixture();
        let rid = f.repo().id;
        let eve = crate::crypto::SigningKey::mock(82);
        // Eve's signed refs are Alice's commit: not signed by Eve.
        let alice = f
            .repo()
            .backend
            .refname_to_id(&format!(
                "refs/namespaces/{}/refs/rad/sigrefs",
                f.alice.signer.public_key()
            ))
            .unwrap();
        f.repo()
            .backend
            .reference(
                &format!("refs/namespaces/{}/refs/rad/sigrefs", eve.public_key()),
                alice,
                true,
                "test",
            )
            .unwrap();
        let version = f.version();
        f.state.begin(&rid, version).unwrap();
        let err = scan(
            &f.alice.repo,
            &mut f.state,
            version,
            SCAN_REMOTES,
            SCAN_TIPS,
        )
        .unwrap_err();
        assert!(
            matches!(&err, Error::Sigrefs { remote, .. } if remote == eve.public_key()),
            "{err}"
        );
        assert!(
            !f.state
                .scan(&rid, version)
                .unwrap()
                .is_some_and(|scan| scan.complete)
        );
    }

    #[test]
    // A change whose signature doesn't verify, under Alice's signed refs, is
    // left out with its branch, as heartwood's own load leaves it out, and
    // reported: the row is heartwood's, and nothing fails. (Review of
    // heartwood #18, round 1, made it fail the COB; that quarantined a
    // repository for its history, not its data.)
    fn a_change_whose_signature_doesn_t_verify_is_left_out_as_heartwood_does() {
        let mut f = fixture();
        let rid = f.repo().id;
        let id = f.ids(Kind::Issue)[0];
        let (first, second) = {
            let mut issues = issue::Cache::no_cache(&*f.alice.repo, &f.alice.signer).unwrap();
            let mut issue = issues.get_mut(&id).unwrap();
            let root = *issue.root().0;
            let first = issue.comment("The first comment", root, []).unwrap();
            let second = issue.comment("The second comment", root, []).unwrap();
            (first, second)
        };
        // The second comment's commit, with the first's signature: it is over
        // another revision.
        let forged = {
            let odb = f.repo().backend.odb().unwrap();
            let header = |oid: git::Oid| {
                let commit = odb.read(oid.into()).unwrap();
                String::from_utf8(commit.data().to_vec()).unwrap()
            };
            let signature = |commit: &str| {
                let start = commit.find("\ngpgsig ").unwrap() + 1;
                let end = start + commit[start..].find("\n").unwrap();
                let mut end = end;
                while commit[end + 1..].starts_with(' ') {
                    end += 1 + commit[end + 1..].find("\n").unwrap();
                }
                (start, end)
            };
            let (tampered, original) = (header(second), header(first));
            let (s, e) = signature(&tampered);
            let (os, oe) = signature(&original);
            let forged = format!("{}{}{}", &tampered[..s], &original[os..oe], &tampered[e..]);
            odb.write(git::raw::ObjectType::Commit, forged.as_bytes())
                .unwrap()
        };
        let name = format!(
            "refs/namespaces/{}/refs/cobs/{}/{id}",
            f.alice.signer.public_key(),
            issue::TYPENAME.as_str()
        );
        f.repo()
            .backend
            .reference(&name, forged, true, "test")
            .unwrap();
        f.repo().sign_refs(&f.alice.signer).unwrap();
        let permissive = written_all(f.repo());

        let version = f.version();
        f.state.begin(&rid, version).unwrap();
        f.scan();
        let materialized = materialize(f.repo(), &f.state, Kind::Issue, id, &|| false).unwrap();
        let row = materialized.row.unwrap();
        assert_eq!(row.json, permissive[&(Kind::Issue, id.to_string())]);
        assert!(row.json.contains("The first comment"));
        assert!(!row.json.contains("The second comment"));
        let left_out = materialized.left_out.unwrap();
        assert_eq!(
            (left_out.kind, left_out.id, left_out.whole, left_out.changes),
            (Kind::Issue, id, false, 1)
        );
        assert_eq!(left_out.first, forged);
        assert_eq!(left_out.why, Why::Signature);
        assert!(left_out.reason.contains("signature"), "{}", left_out.reason);
    }

    #[test]
    // A change whose action doesn't apply, a redaction of a comment that
    // doesn't exist, under Alice's signed refs, is left out with its branch,
    // as heartwood's own load leaves it out, and reported. A change after it
    // on its branch goes with it.
    fn a_change_whose_action_doesn_t_apply_is_left_out_as_heartwood_does() {
        let mut f = fixture();
        let rid = f.repo().id;
        let id = f.ids(Kind::Issue)[0];
        let nowhere = git::Oid::from(git::raw::Oid::from_bytes(&[9; 20]).unwrap());
        let tip = f.tip(Kind::Issue, &id);
        let redact = f.append(
            &f.alice.signer,
            &id,
            tip,
            &issue::Action::CommentRedact { id: nowhere },
        );
        f.append(
            &f.alice.signer,
            &id,
            redact,
            &issue::Action::Edit {
                title: cob::Title::new("After the redaction").unwrap(),
            },
        );
        f.repo().sign_refs(&f.alice.signer).unwrap();
        let permissive = written_all(f.repo());
        assert!(permissive.contains_key(&(Kind::Issue, id.to_string())));

        let version = f.version();
        f.state.begin(&rid, version).unwrap();
        f.scan();
        let materialized = materialize(f.repo(), &f.state, Kind::Issue, id, &|| false).unwrap();
        let row = materialized.row.unwrap();
        assert_eq!(row.json, permissive[&(Kind::Issue, id.to_string())]);
        assert!(!row.json.contains("After the redaction"));
        let left_out = materialized.left_out.unwrap();
        assert_eq!(
            (left_out.whole, left_out.changes, left_out.first),
            (false, 1, redact)
        );
        assert_eq!(left_out.why, Why::Actions);
        assert!(left_out.reason.contains("missing"), "{}", left_out.reason);
    }

    /// Bob's issue, under his namespace and signed refs, whose root change
    /// takes `actions` after its description: past the typed API, which
    /// refuses one that doesn't apply. Its ID.
    fn bobs_issue(
        f: &Fixture,
        bob: &crate::crypto::SigningKey,
        actions: &[issue::Action],
    ) -> ObjectId {
        use crate::cob::change::Storage as _;
        use crate::cob::object::Storage as _;

        let description = issue::Action::Comment {
            body: "Bob's issue".to_owned(),
            reply_to: None,
            embeds: vec![],
        };
        let contents = std::iter::once(&description)
            .chain(actions)
            .map(|action| serde_json::to_vec(action).unwrap())
            .collect::<Vec<_>>();
        let resource = f.repo().identity_head().unwrap();
        let entry = f
            .repo()
            .store(
                Some(resource),
                vec![],
                bob,
                cob::change::Template {
                    type_name: issue::TYPENAME.clone(),
                    tips: vec![],
                    message: "Create issue".to_owned(),
                    embeds: vec![],
                    contents: nonempty::NonEmpty::from_vec(contents).unwrap(),
                },
            )
            .unwrap();
        let id = ObjectId::from(entry.id);
        f.repo()
            .update(bob.public_key(), &issue::TYPENAME, &id, &entry.id)
            .unwrap();
        f.repo().sign_refs(bob).unwrap();
        id
    }

    #[test]
    // heartwood's own history (rad:z3gqcJUoA1n9HaHKufZs5FCSGazv5) has such an
    // issue: opened in 2023 by an author who isn't a delegate, with a label
    // in its root change, which heartwood's rules now refuse. heartwood loads
    // no object for it, and leaves it out of the cache on a fetch and of its
    // listings; the rebuild leaves it out too, and reports it, rather than
    // failing the COB and quarantining the repository.
    fn a_root_heartwood_doesn_t_authorize_has_no_row() {
        let mut f = fixture();
        let rid = f.repo().id;
        let bob = crate::crypto::SigningKey::mock(83);
        let label = issue::Action::Label {
            labels: [cob::Label::new("bug").unwrap()].into(),
        };
        let id = bobs_issue(&f, &bob, &[label]);
        // A label Bob may give, none: its root applies.
        let fine = bobs_issue(
            &f,
            &bob,
            &[issue::Action::Edit {
                title: cob::Title::new("Bob's title").unwrap(),
            }],
        );
        let permissive = written_all(f.repo());
        assert!(!permissive.contains_key(&(Kind::Issue, id.to_string())));
        assert!(permissive.contains_key(&(Kind::Issue, fine.to_string())));

        let version = f.version();
        f.state.begin(&rid, version).unwrap();
        f.scan();
        let materialized = materialize(f.repo(), &f.state, Kind::Issue, id, &|| false).unwrap();
        assert_eq!(materialized.row, None);
        let left_out = materialized.left_out.unwrap();
        assert_eq!(
            (left_out.kind, left_out.id, left_out.whole, left_out.changes),
            (Kind::Issue, id, true, 1)
        );
        assert_eq!(left_out.first, *id);
        assert_eq!(left_out.why, Why::Actions);
        assert!(
            left_out.reason.contains("not authorized to apply Label"),
            "{}",
            left_out.reason
        );
        // A whole rebuild stages heartwood's rows: Bob's other issue, and
        // not this one.
        assert_eq!(f.rebuild(Checkpoint::default(), BATCH_COBS), 1);
        assert_eq!(f.staged(), permissive);
    }

    /// Replaces the loose object `oid` of `repo` with another object's bytes,
    /// so that it no longer matches its hash, as a disk that corrupted it
    /// would.
    fn corrupt(repo: &Repository, oid: git::Oid) {
        let objects = repo.backend.path().join("objects");
        let loose = |oid: git::Oid| {
            let hex = oid.to_string();
            objects.join(&hex[..2]).join(&hex[2..])
        };
        let path = loose(oid);
        assert!(path.exists(), "{oid} is a loose object");
        let other = repo.backend.blob(b"not the object").unwrap();
        let bytes = std::fs::read(loose(other.into())).unwrap();
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(&path, permissions).unwrap();
        std::fs::write(&path, bytes).unwrap();
    }

    #[test]
    // A read of what the store holds that fails as a change applies isn't
    // the history's: the identity's revision a change names, whose bytes no
    // longer match its hash. The COB doesn't load, as before, and its
    // repository's cache is quarantined for it: for a root change, and for a
    // later one, which heartwood's own load would leave out.
    fn a_read_that_fails_as_a_change_applies_fails_its_cob() {
        use crate::cob::change::Storage as _;
        use crate::cob::object::Storage as _;

        let f = fixture();
        let [root, later] = [0, 1].map(|i| f.ids(Kind::Issue)[i]);
        // A later change of the second issue names a revision of its own: a
        // copy of the identity's, which is then corrupted.
        let revision = {
            let backend = &f.repo().backend;
            let head = backend
                .find_commit(f.repo().identity_head().unwrap().into())
                .unwrap();
            let author = git::raw::Signature::now("alice", "alice@example.com").unwrap();
            git::Oid::from(
                backend
                    .commit(
                        None,
                        &author,
                        &author,
                        "A copy",
                        &head.tree().unwrap(),
                        &[&head],
                    )
                    .unwrap(),
            )
        };
        let entry = f
            .repo()
            .store(
                Some(revision),
                vec![],
                &f.alice.signer,
                cob::change::Template {
                    type_name: issue::TYPENAME.clone(),
                    tips: vec![f.tip(Kind::Issue, &later)],
                    message: "A change".to_owned(),
                    embeds: vec![],
                    contents: nonempty::NonEmpty::new(
                        serde_json::to_vec(&issue::Action::Edit {
                            title: cob::Title::new("A later title").unwrap(),
                        })
                        .unwrap(),
                    ),
                },
            )
            .unwrap();
        f.repo()
            .update(
                f.alice.signer.public_key(),
                &issue::TYPENAME,
                &later,
                &entry.id,
            )
            .unwrap();
        let materialized = |id: ObjectId| {
            // A handle of its own: libgit2 caches what a handle has read.
            let repo = Repository::open(f.repo().path(), f.repo().id).unwrap();
            let tips = [f.tip(Kind::Issue, &id)];
            materialize_within(&repo, Kind::Issue, id, &tips, &LIMITS, MAX_ROW, &|| false)
        };
        assert!(
            materialized(later)
                .unwrap()
                .row
                .unwrap()
                .json
                .contains("A later title")
        );

        corrupt(f.repo(), revision);
        let err = materialized(later).unwrap_err();
        assert!(
            matches!(&err, Error::Cob { reason, .. } if reason.contains("hash mismatch")),
            "{err}"
        );
        // The first issue names the identity's own revision only: it loads.
        assert!(materialized(root).unwrap().row.is_some());

        corrupt(f.repo(), f.repo().identity_head().unwrap());
        let err = materialized(root).unwrap_err();
        assert!(
            matches!(&err, Error::Cob { reason, .. } if reason.contains("hash mismatch")),
            "{err}"
        );
    }

    /// Removes the loose object `oid` from `repo`, as a store that lost it
    /// would.
    fn remove(repo: &Repository, oid: git::Oid) {
        let hex = oid.to_string();
        let path = repo
            .backend
            .path()
            .join("objects")
            .join(&hex[..2])
            .join(&hex[2..]);
        assert!(path.exists(), "{oid} is a loose object");
        // libgit2 writes loose objects read-only, which Windows doesn't
        // delete.
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(&path, permissions).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    /// What of an identity revision is its own, written for it alone.
    #[derive(Clone, Copy, Debug)]
    enum Part {
        /// Its commit: the identity's head's tree, in a commit of its own.
        Commit,
        /// Its tree: the identity's head's, with a file of its own.
        Tree,
        /// Its document's blob: the identity's document, with whitespace of
        /// its own after it.
        Blob,
    }

    /// A revision of the identity, a child of its head with its document,
    /// whose `part` is its own, `n` making it unique: its commit, and the
    /// object of `part`.
    fn revision(repo: &Repository, part: Part, n: usize) -> (git::Oid, git::Oid) {
        let backend = &repo.backend;
        let head = backend
            .find_commit(repo.identity_head().unwrap().into())
            .unwrap();
        let tree = head.tree().unwrap();
        let (tree, own) = match part {
            Part::Commit => (tree, None),
            Part::Tree => {
                let mut builder = backend.treebuilder(Some(&tree)).unwrap();
                let file = backend.blob(n.to_string().as_bytes()).unwrap();
                builder.insert("own", file, 0o100644).unwrap();
                let oid = builder.write().unwrap();
                (backend.find_tree(oid).unwrap(), Some(oid))
            }
            Part::Blob => {
                let embeds = backend
                    .find_tree(tree.get_name("embeds").unwrap().id())
                    .unwrap();
                let doc = backend
                    .find_blob(embeds.get_name("radicle.json").unwrap().id())
                    .unwrap();
                let mut bytes = doc.content().to_vec();
                bytes.extend(std::iter::repeat_n(b'\n', n + 1));
                let blob = backend.blob(&bytes).unwrap();
                let mut builder = backend.treebuilder(Some(&embeds)).unwrap();
                builder.insert("radicle.json", blob, 0o100644).unwrap();
                let embeds = builder.write().unwrap();
                let mut builder = backend.treebuilder(Some(&tree)).unwrap();
                builder.insert("embeds", embeds, 0o040000).unwrap();
                (
                    backend.find_tree(builder.write().unwrap()).unwrap(),
                    Some(blob),
                )
            }
        };
        let author = git::raw::Signature::now("alice", "alice@example.com").unwrap();
        let message = format!("A revision of its own, {n}");
        let commit = backend
            .commit(None, &author, &author, &message, &tree, &[&head])
            .unwrap();
        (commit.into(), own.unwrap_or(commit).into())
    }

    /// A change of `actions` to a COB of `typename`, signed by Alice, after
    /// `tips`, naming `resource` as its identity revision and `related` as
    /// related, each a parent: past the typed API, with no ref.
    fn change<A: serde::Serialize>(
        f: &Fixture,
        typename: &TypeName,
        resource: git::Oid,
        related: Vec<git::Oid>,
        tips: Vec<git::Oid>,
        actions: &[A],
    ) -> git::Oid {
        use crate::cob::change::Storage as _;

        let contents = actions
            .iter()
            .map(|action| serde_json::to_vec(action).unwrap())
            .collect::<Vec<_>>();
        f.repo()
            .store(
                Some(resource),
                related,
                &f.alice.signer,
                cob::change::Template {
                    type_name: typename.clone(),
                    tips,
                    message: "A change".to_owned(),
                    embeds: vec![],
                    contents: nonempty::NonEmpty::from_vec(contents).unwrap(),
                },
            )
            .unwrap()
            .id
    }

    /// `commit`, written again without `parent` among its parents: its
    /// tree, trailers and signature as they were.
    fn without_parent(repo: &Repository, commit: git::Oid, parent: git::Oid) -> git::Oid {
        let odb = repo.backend.odb().unwrap();
        let text = String::from_utf8(odb.read(commit.into()).unwrap().data().to_vec()).unwrap();
        let line = format!("\nparent {parent}\n");
        assert!(text.contains(&line), "{parent} is a parent of {commit}");
        odb.write(
            git::raw::ObjectType::Commit,
            text.replacen(&line, "\n", 1).as_bytes(),
        )
        .unwrap()
        .into()
    }

    /// An issue's root actions: its description and its title.
    fn opening(title: &str) -> [issue::Action; 2] {
        [
            issue::Action::Comment {
                body: "Its description.".to_owned(),
                reply_to: None,
                embeds: vec![],
            },
            issue::Action::Edit {
                title: cob::Title::new(title).unwrap(),
            },
        ]
    }

    #[test]
    // Review of heartwood #35, round 1: an object of a change's identity
    // revision that the store doesn't hold, its commit, its tree or its
    // document's blob, was taken for the history's, and the change left out.
    // The revision is a parent of the change, so git's connectivity
    // guarantees the store holds each, as it holds the change: it is the
    // store's failure. The COB fails, at its root and at a later change,
    // and its repository's cache is quarantined for it.
    fn an_object_missing_from_a_change_s_revision_fails_its_cob() {
        let f = fixture();
        let later = f.ids(Kind::Issue)[1];
        let materialized = |id: ObjectId, tip: git::Oid| {
            // A handle of its own: libgit2 caches what a handle has read.
            let repo = Repository::open(f.repo().path(), f.repo().id).unwrap();
            materialize_within(&repo, Kind::Issue, id, &[tip], &LIMITS, MAX_ROW, &|| false)
        };
        for (n, part) in [Part::Commit, Part::Tree, Part::Blob]
            .into_iter()
            .enumerate()
        {
            let (root_revision, own) = revision(f.repo(), part, 2 * n);
            let root = change(
                &f,
                &issue::TYPENAME,
                root_revision,
                vec![],
                vec![],
                &opening("Its own revision"),
            );
            let (later_revision, later_own) = revision(f.repo(), part, 2 * n + 1);
            let after = change(
                &f,
                &issue::TYPENAME,
                later_revision,
                vec![],
                vec![f.tip(Kind::Issue, &later)],
                &[issue::Action::Edit {
                    title: cob::Title::new("A later title").unwrap(),
                }],
            );
            let id = ObjectId::from(root);
            assert!(
                materialized(id, root)
                    .unwrap()
                    .row
                    .unwrap()
                    .json
                    .contains("Its own revision")
            );
            assert!(
                materialized(later, after)
                    .unwrap()
                    .row
                    .unwrap()
                    .json
                    .contains("A later title")
            );

            remove(f.repo(), own);
            remove(f.repo(), later_own);
            for (id, tip) in [(id, root), (later, after)] {
                let err = materialized(id, tip).unwrap_err();
                assert!(
                    matches!(&err, Error::Cob { reason, .. } if reason.contains("not found")),
                    "{part:?}: {err}"
                );
            }
        }
        // A revision the change names past its parents, which the store
        // holds, whose tree is missing: what the change names is there, and
        // what is missing is the store's.
        let (revision, tree) = revision(f.repo(), Part::Tree, 6);
        let root = change(
            &f,
            &issue::TYPENAME,
            revision,
            vec![],
            vec![],
            &opening("Its own revision"),
        );
        let root = without_parent(f.repo(), root, revision);
        remove(f.repo(), tree);
        let err = materialized(ObjectId::from(root), root).unwrap_err();
        assert!(
            matches!(&err, Error::Cob { reason, .. } if reason.contains("not found")),
            "{err}"
        );
    }

    #[test]
    // Review of heartwood #35, round 1: what a change's author wrote may be
    // absent, and heartwood's own load leaves the change out for it on every
    // node: an identity revision with no document in its tree, one with a
    // submodule where its document should be, and one the change names past
    // its commit's parents, which the store doesn't hold. Each is left out,
    // at the root and at a later change, as heartwood leaves it out.
    fn what_a_change_s_author_left_absent_is_left_out_as_heartwood_does() {
        for absent in ["no document", "a submodule", "past its parents"] {
            let f = fixture();
            let later = f.ids(Kind::Issue)[1];
            let backend = &f.repo().backend;
            let head = backend
                .find_commit(f.repo().identity_head().unwrap().into())
                .unwrap();
            let author = git::raw::Signature::now("alice", "alice@example.com").unwrap();
            // A revision whose tree is `tree`, and the change of `actions`
            // naming it, after `tips`.
            let named = |tree: &git::raw::Tree, n: usize, tips, actions: &[issue::Action]| {
                let revision = git::Oid::from(
                    backend
                        .commit(None, &author, &author, &n.to_string(), tree, &[&head])
                        .unwrap(),
                );
                let change = change(&f, &issue::TYPENAME, revision, vec![], tips, actions);
                if absent == "past its parents" {
                    let change = without_parent(f.repo(), change, revision);
                    (change, Some(revision))
                } else {
                    (change, None)
                }
            };
            let tree = match absent {
                "no document" => {
                    let empty = backend.treebuilder(None).unwrap().write().unwrap();
                    backend.find_tree(empty).unwrap()
                }
                "a submodule" => {
                    let nowhere = git::raw::Oid::from_bytes(&[7; 20]).unwrap();
                    let mut embeds = backend.treebuilder(None).unwrap();
                    embeds.insert("radicle.json", nowhere, 0o160000).unwrap();
                    let embeds = embeds.write().unwrap();
                    let mut tree = backend.treebuilder(None).unwrap();
                    tree.insert("embeds", embeds, 0o040000).unwrap();
                    backend.find_tree(tree.write().unwrap()).unwrap()
                }
                _ => head.tree().unwrap(),
            };
            let (root, root_revision) = named(&tree, 0, vec![], &opening("Absent"));
            let (after, after_revision) = named(
                &tree,
                1,
                vec![f.tip(Kind::Issue, &later)],
                &[issue::Action::Edit {
                    title: cob::Title::new("A later title").unwrap(),
                }],
            );
            for revision in [root_revision, after_revision].into_iter().flatten() {
                remove(f.repo(), revision);
            }
            let alice = f.alice.signer.public_key();
            let id = ObjectId::from(root);
            {
                use crate::cob::object::Storage as _;
                f.repo()
                    .update(alice, &issue::TYPENAME, &id, &root)
                    .unwrap();
                f.repo()
                    .update(alice, &issue::TYPENAME, &later, &after)
                    .unwrap();
            }
            let permissive = written_all(f.repo());
            assert!(!permissive.contains_key(&(Kind::Issue, id.to_string())));

            let repo = Repository::open(f.repo().path(), f.repo().id).unwrap();
            let materialized = |id: ObjectId, tip: git::Oid| {
                materialize_within(&repo, Kind::Issue, id, &[tip], &LIMITS, MAX_ROW, &|| false)
                    .unwrap()
            };
            let whole = materialized(id, root);
            assert_eq!(whole.row, None, "{absent}");
            let left_out = whole.left_out.unwrap();
            assert_eq!(
                (left_out.whole, left_out.first, left_out.why),
                (true, root, Why::Actions),
                "{absent}"
            );
            let part = materialized(later, after);
            let row = part.row.unwrap();
            assert_eq!(row.json, permissive[&(Kind::Issue, later.to_string())]);
            assert!(!row.json.contains("A later title"), "{absent}");
            let left_out = part.left_out.unwrap();
            assert_eq!(
                (
                    left_out.whole,
                    left_out.changes,
                    left_out.first,
                    left_out.why
                ),
                (false, 1, after, Why::Actions),
                "{absent}"
            );
        }
    }

    #[test]
    // Review of heartwood #35, round 1: a patch's merge names its commit,
    // which heartwood writes as a parent of the change. As a parent, missing
    // from the store, it is the store's failure, and the COB fails. Named
    // past the change's parents, and absent, it is as its author wrote it,
    // and the change is left out as heartwood leaves it out.
    fn a_merge_s_commit_is_missing_or_absent_by_where_the_change_names_it() {
        let f = fixture();
        let id = f.ids(Kind::Patch)[0];
        let tip = f.tip(Kind::Patch, &id);
        let identity = f.repo().identity_head().unwrap();
        let revision = patch::RevisionId::from(*id);
        let merge = |commit| patch::Action::Merge { revision, commit };
        let materialized = |tip: git::Oid| {
            // A handle of its own: libgit2 caches what a handle has read.
            let repo = Repository::open(f.repo().path(), f.repo().id).unwrap();
            materialize_within(&repo, Kind::Patch, id, &[tip], &LIMITS, MAX_ROW, &|| false)
        };
        let commit = {
            let backend = &f.repo().backend;
            let head = backend
                .find_commit(
                    backend
                        .refname_to_id(&format!(
                            "refs/namespaces/{}/refs/heads/master",
                            f.alice.signer.public_key()
                        ))
                        .unwrap(),
                )
                .unwrap();
            let author = git::raw::Signature::now("alice", "alice@example.com").unwrap();
            git::Oid::from(
                backend
                    .commit(
                        None,
                        &author,
                        &author,
                        "Merged",
                        &head.tree().unwrap(),
                        &[&head],
                    )
                    .unwrap(),
            )
        };
        let parent = change(
            &f,
            &patch::TYPENAME,
            identity,
            vec![commit],
            vec![tip],
            &[merge(commit)],
        );
        assert_eq!(materialized(parent).unwrap().left_out, None);
        remove(f.repo(), commit);
        let err = materialized(parent).unwrap_err();
        assert!(
            matches!(&err, Error::Cob { reason, .. } if reason.contains("not found")),
            "{err}"
        );

        let nowhere = git::Oid::from(git::raw::Oid::from_bytes(&[7; 20]).unwrap());
        let past = change(
            &f,
            &patch::TYPENAME,
            identity,
            vec![],
            vec![tip],
            &[merge(nowhere)],
        );
        {
            use crate::cob::object::Storage as _;
            f.repo()
                .update(f.alice.signer.public_key(), &patch::TYPENAME, &id, &past)
                .unwrap();
        }
        let permissive = written_all(f.repo());
        let materialized = materialized(past).unwrap();
        assert_eq!(
            materialized.row.unwrap().json,
            permissive[&(Kind::Patch, id.to_string())]
        );
        let left_out = materialized.left_out.unwrap();
        assert_eq!(
            (
                left_out.whole,
                left_out.changes,
                left_out.first,
                left_out.why
            ),
            (false, 1, past, Why::Actions)
        );
        assert!(left_out.reason.contains("not found"), "{}", left_out.reason);
    }

    #[test]
    // Review of heartwood #35, round 2: a merge's commit named past the
    // change's parents, and absent, doesn't excuse another missing object.
    // A patch's identity revision, a parent of its change, whose document's
    // blob is missing, is read before the change's actions apply: that is
    // the read that fails, and it is the store's, though the change also
    // merges a commit that isn't there. The COB fails, at its root and at a
    // later change. Before the blob went, the later change was left out for
    // the merge alone.
    fn a_merge_absent_past_the_parents_doesn_t_excuse_a_missing_revision() {
        let f = fixture();
        let id = f.ids(Kind::Patch)[0];
        let tip = f.tip(Kind::Patch, &id);
        let nowhere = git::Oid::from(git::raw::Oid::from_bytes(&[7; 20]).unwrap());
        let merge = |revision| patch::Action::Merge {
            revision,
            commit: nowhere,
        };
        let materialized = |id: ObjectId, tip: git::Oid| {
            // A handle of its own: libgit2 caches what a handle has read.
            let repo = Repository::open(f.repo().path(), f.repo().id).unwrap();
            materialize_within(&repo, Kind::Patch, id, &[tip], &LIMITS, MAX_ROW, &|| false)
        };

        let (root_revision, root_blob) = revision(f.repo(), Part::Blob, 0);
        let root = change(
            &f,
            &patch::TYPENAME,
            root_revision,
            vec![],
            vec![],
            &[
                patch::Action::Revision {
                    description: "Its description.".to_owned(),
                    base: tip,
                    oid: tip,
                    resolves: Default::default(),
                },
                patch::Action::Edit {
                    title: cob::Title::new("Merged nowhere").unwrap(),
                    target: MergeTarget::Delegates,
                },
                merge(patch::RevisionId::from(*id)),
            ],
        );
        let (later_revision, later_blob) = revision(f.repo(), Part::Blob, 1);
        let later = change(
            &f,
            &patch::TYPENAME,
            later_revision,
            vec![],
            vec![tip],
            &[merge(patch::RevisionId::from(*id))],
        );
        let root_id = ObjectId::from(root);
        assert!(materialized(root_id, root).is_ok());
        let merged = materialized(id, later).unwrap();
        assert!(merged.row.is_some());
        let left_out = merged.left_out.unwrap();
        assert_eq!(
            (left_out.whole, left_out.first, left_out.why),
            (false, later, Why::Actions)
        );
        assert!(
            left_out.reason.contains(&nowhere.to_string()),
            "{}",
            left_out.reason
        );

        remove(f.repo(), root_blob);
        remove(f.repo(), later_blob);
        for (id, tip, blob) in [(root_id, root, root_blob), (id, later, later_blob)] {
            let err = materialized(id, tip).unwrap_err();
            assert!(
                matches!(&err, Error::Cob { reason, .. } if reason.contains(&blob.to_string())),
                "{err}"
            );
        }
    }

    #[test]
    // Which errors of a change's actions are its history's, which a read's
    // that failed, and which an object's the store doesn't hold. Review of
    // heartwood #35, round 1: an object the store doesn't hold
    // (`GIT_ENOTFOUND` in `GIT_ERROR_ODB`) was taken for the history's.
    fn a_fault_is_the_history_s_alone() {
        use crate::git::raw::{Error as GitError, ErrorClass, ErrorCode};
        use crate::identity::DocError;

        let git = |code, class| GitError::new(code, class, "test");
        let not_found = |class| git(ErrorCode::NotFound, class);
        let bob = *crate::crypto::SigningKey::mock(83).public_key();
        let label = issue::Action::Label {
            labels: [cob::Label::new("bug").unwrap()].into(),
        };
        assert_eq!(
            fault(&issue::Error::NotAuthorized(bob, label)),
            Fault::History
        );
        assert_eq!(
            fault(&issue::Error::Init(
                "the first action must be of type `comment`"
            )),
            Fault::History
        );
        assert_eq!(
            fault(&issue::Error::Thread(cob::thread::Error::Missing(
                git::Oid::from_sha1([1; 20])
            ))),
            Fault::History
        );
        assert_eq!(fault(&patch::Error::EmptyReview), Fault::History);
        // A path that a tree the store holds doesn't hold as a blob, and an
        // object of another type: the history's.
        for class in [ErrorClass::Tree, ErrorClass::Invalid, ErrorClass::None] {
            assert_eq!(
                fault(&issue::Error::Doc(DocError::Git(not_found(class)))),
                Fault::History,
                "{class:?}"
            );
            assert_eq!(
                fault(&patch::Error::Git(not_found(class))),
                Fault::History,
                "{class:?}"
            );
        }
        // An object the store doesn't hold: missing, for the change to say
        // whose.
        // An object the store doesn't hold: missing, with the object
        // libgit2's error names, for the change to say whose. Review of
        // heartwood #35, round 2: the object, not just any the change names.
        let id = git::Oid::from_sha1([7; 20]);
        let missing = |code| {
            GitError::new(
                code,
                ErrorClass::Odb,
                format!("object not found - no match for id ({id})"),
            )
        };
        assert_eq!(
            fault(&issue::Error::Doc(DocError::Git(missing(
                ErrorCode::NotFound
            )))),
            Fault::Missing(Some(id))
        );
        assert_eq!(
            fault(&patch::Error::Doc(DocError::Git(missing(
                ErrorCode::NotFound
            )))),
            Fault::Missing(Some(id))
        );
        assert_eq!(
            fault(&patch::Error::Git(missing(ErrorCode::NotFound))),
            Fault::Missing(Some(id))
        );
        // libgit2's revision walk, a merge's ancestry check, gives a commit it
        // doesn't find as `GIT_ERROR`.
        assert_eq!(
            fault(&patch::Error::Git(missing(ErrorCode::GenericError))),
            Fault::Missing(Some(id))
        );
        assert_eq!(
            fault(&issue::Error::Op(cob::op::OpEncodingError::Git(missing(
                ErrorCode::NotFound
            )))),
            Fault::Missing(Some(id))
        );
        // One whose object it can't tell: still missing, with none.
        let short = id.to_string()[..7].to_owned();
        for message in [
            "test".to_owned(),
            format!("object not found - no match for id ({short})"),
            format!("failed to find {id}"),
            format!("object not found - no match for id ({id}"),
        ] {
            assert_eq!(
                fault(&patch::Error::Git(GitError::new(
                    ErrorCode::NotFound,
                    ErrorClass::Odb,
                    message.as_str()
                ))),
                Fault::Missing(None),
                "{message}"
            );
        }
        // A read that failed, and a class it doesn't know: the store's.
        let unread = [
            git(ErrorCode::HashsumMismatch, ErrorClass::Odb),
            git(ErrorCode::GenericError, ErrorClass::Zlib),
            git(ErrorCode::GenericError, ErrorClass::Os),
            git(ErrorCode::GenericError, ErrorClass::NoMemory),
            not_found(ErrorClass::Reference),
            not_found(ErrorClass::Os),
        ];
        for e in unread {
            assert_eq!(
                fault(&patch::Error::Git(git(e.code(), e.class()))),
                Fault::Store,
                "{e}"
            );
            assert_eq!(
                fault(&issue::Error::Doc(DocError::Git(e))),
                Fault::Store,
                "a doc"
            );
        }
        // An error of a type it doesn't know, and the COB store's own.
        assert_eq!(fault(&io::Error::other("test")), Fault::Store);
        assert_eq!(
            fault(&issue::Error::Store(cob::store::Error::Git(not_found(
                ErrorClass::Odb
            )))),
            Fault::Store
        );
    }

    #[test]
    // Review of heartwood #18, round 1: a COB past any of its limits fails to
    // materialize, as a cache error, and a stopped load is stopped.
    fn a_cob_past_its_limits_fails() {
        let f = fixture();
        let id = f.ids(Kind::Issue)[0];
        {
            let mut issues = issue::Cache::no_cache(&*f.alice.repo, &f.alice.signer).unwrap();
            let mut issue = issues.get_mut(&id).unwrap();
            let root = *issue.root().0;
            issue.comment("A comment", root, []).unwrap();
        }
        let tips = [f.tip(Kind::Issue, &id)];
        let within = |limits: cob::Limits, max_row: usize| {
            materialize_within(f.repo(), Kind::Issue, id, &tips, &limits, max_row, &|| {
                false
            })
        };
        assert!(within(LIMITS, MAX_ROW).unwrap().row.is_some());
        for (limits, what) in [
            (
                cob::Limits {
                    changes: 1,
                    ..LIMITS
                },
                "changes",
            ),
            (
                cob::Limits {
                    operations: 1,
                    ..LIMITS
                },
                "operations",
            ),
            (
                cob::Limits {
                    bytes: 64,
                    ..LIMITS
                },
                "bytes",
            ),
        ] {
            let err = within(limits, MAX_ROW).unwrap_err();
            assert!(
                matches!(&err, Error::Cob { reason, .. } if reason.contains(what)),
                "{what}: {err}"
            );
        }
        assert!(matches!(within(LIMITS, 16), Err(Error::Cob { .. })));
        assert!(matches!(
            materialize_within(f.repo(), Kind::Issue, id, &tips, &LIMITS, MAX_ROW, &|| true),
            Err(Error::Stopped)
        ));
    }

    #[test]
    // heartwood's older patches (late 2023) name their revision's commit as a
    // parent of their root, with no trailer. That commit isn't a change, and
    // heartwood's own load finds no root in the graph, so it gives no object:
    // 149 of heartwood's own patches. The rebuild gives no row either, and
    // reports it. Here, the shape on an issue: its root's commit, the same
    // tree and signature, with the repository's head as a parent too.
    fn a_root_naming_a_commit_that_isn_t_a_change_has_no_row_as_in_heartwood() {
        let mut f = fixture();
        let rid = f.repo().id;
        let ours = f.ids(Kind::Issue)[0];
        let head = f
            .repo()
            .backend
            .refname_to_id(&format!(
                "refs/namespaces/{}/refs/heads/master",
                f.alice.signer.public_key()
            ))
            .unwrap();
        let older = {
            let odb = f.repo().backend.odb().unwrap();
            let root = odb.read((*ours).into()).unwrap();
            let text = String::from_utf8(root.data().to_vec()).unwrap();
            let (tree, rest) = text.split_once('\n').unwrap();
            let rewritten = format!("{tree}\nparent {head}\n{rest}");
            odb.write(git::raw::ObjectType::Commit, rewritten.as_bytes())
                .unwrap()
        };
        let id = ObjectId::from(git::Oid::from(older));
        f.repo()
            .backend
            .reference(
                &format!(
                    "refs/namespaces/{}/refs/cobs/{}/{id}",
                    f.alice.signer.public_key(),
                    issue::TYPENAME.as_str()
                ),
                older,
                true,
                "test",
            )
            .unwrap();
        f.repo().sign_refs(&f.alice.signer).unwrap();
        let permissive = written_all(f.repo());
        assert!(!permissive.contains_key(&(Kind::Issue, id.to_string())));
        assert!(permissive.contains_key(&(Kind::Issue, ours.to_string())));

        let version = f.version();
        f.state.begin(&rid, version).unwrap();
        f.scan();
        let materialized = materialize(f.repo(), &f.state, Kind::Issue, id, &|| false).unwrap();
        assert_eq!(materialized.row, None);
        let left_out = materialized.left_out.unwrap();
        assert_eq!((left_out.whole, left_out.why), (true, Why::Root));
        assert_eq!(f.rebuild(Checkpoint::default(), BATCH_COBS), 1);
        assert_eq!(f.staged(), permissive);
    }

    #[test]
    // A COB's tips may lead elsewhere: another issue's tip, or a patch's,
    // among them. As heartwood's own load does, the rebuild evaluates the
    // COB from its own root: another history among its tips is never
    // applied, and with none of its own, it has no row.
    fn a_tip_of_another_cob_is_never_applied() {
        let f = fixture();
        let [issue, other] = [0, 1].map(|i| f.ids(Kind::Issue)[i]);
        let patch = f.ids(Kind::Patch)[0];
        let within = |tips: &[git::Oid]| {
            materialize_within(
                f.repo(),
                Kind::Issue,
                issue,
                tips,
                &LIMITS,
                MAX_ROW,
                &|| false,
            )
            .unwrap()
        };
        let ours = f.tip(Kind::Issue, &issue);
        let own = within(&[ours]);
        assert!(own.row.is_some());
        assert_eq!(own.left_out, None);
        assert_eq!(within(&[ours, f.tip(Kind::Issue, &other)]), own);
        assert_eq!(within(&[ours, f.tip(Kind::Patch, &patch)]), own);
        let foreign = within(&[f.tip(Kind::Patch, &patch)]);
        assert_eq!(foreign.row, None);
        let left_out = foreign.left_out.unwrap();
        assert_eq!((left_out.whole, left_out.why), (true, Why::Root));
    }

    #[test]
    // A commit that isn't a change, a plain commit on the COB's tip with no
    // manifest, is left out as heartwood's own load leaves it out, with the
    // commits it names as parents: heartwood's older changes name a
    // revision's commit so. It isn't reported, as it isn't of the history.
    // A change that doesn't parse, a commit with a manifest and no
    // signature, or one whose manifest isn't JSON, is left out too, and
    // reported. A commit whose bytes no longer match its hash fails the COB:
    // it is the store's failure.
    fn a_commit_that_doesn_t_load_as_a_change_is_left_out_as_heartwood_does() {
        let f = fixture();
        let id = f.ids(Kind::Issue)[0];
        let ours = f.tip(Kind::Issue, &id);
        let commit = |tree: git::raw::Oid, message: &str| {
            let backend = &f.repo().backend;
            let tree = backend.find_tree(tree).unwrap();
            let parent = backend.find_commit(ours.into()).unwrap();
            let author = git::raw::Signature::now("alice", "alice@example.com").unwrap();
            git::Oid::from(
                backend
                    .commit(None, &author, &author, message, &tree, &[&parent])
                    .unwrap(),
            )
        };
        let plain = commit(
            f.repo().backend.treebuilder(None).unwrap().write().unwrap(),
            "Not a change",
        );
        // The tip's own tree, manifest and all, in a commit with no signature.
        let tree = f.repo().backend.find_commit(ours.into()).unwrap().tree_id();
        let unsigned = commit(tree, "Unsigned");
        // The tip's tree, with a manifest that isn't JSON. Review of heartwood
        // #35, round 1: its manifest's own error was taken for one that isn't
        // there, and the change for a commit that isn't one, unreported.
        let invalid_manifest = {
            let backend = &f.repo().backend;
            let blob = backend.blob(b"{ not a manifest").unwrap();
            let mut builder = backend
                .treebuilder(Some(&backend.find_tree(tree).unwrap()))
                .unwrap();
            builder.insert("manifest", blob, 0o100644).unwrap();
            commit(builder.write().unwrap(), "Its manifest isn't JSON")
        };
        let within = |tips: &[git::Oid]| {
            materialize_within(f.repo(), Kind::Issue, id, tips, &LIMITS, MAX_ROW, &|| false)
        };
        let own = within(&[ours]).unwrap();
        assert!(own.row.is_some());
        assert_eq!(within(&[ours, plain]).unwrap(), own);
        // Its parents aren't walked from it: alone, it reaches no change.
        let alone = within(&[plain]).unwrap();
        assert_eq!(alone.row, None);
        assert_eq!(alone.left_out.unwrap().why, Why::Root);
        let malformed = within(&[ours, unsigned]).unwrap();
        assert_eq!(malformed.row, own.row);
        let left_out = malformed.left_out.unwrap();
        assert_eq!(
            (
                left_out.whole,
                left_out.changes,
                left_out.first,
                left_out.why
            ),
            (false, 1, unsigned, Why::Malformed)
        );
        let malformed = within(&[ours, invalid_manifest]).unwrap();
        assert_eq!(malformed.row, own.row);
        let left_out = malformed.left_out.unwrap();
        assert_eq!(
            (
                left_out.whole,
                left_out.changes,
                left_out.first,
                left_out.why
            ),
            (false, 1, invalid_manifest, Why::Malformed)
        );

        corrupt(f.repo(), plain);
        // A handle of its own: libgit2 caches what a handle has read.
        let repo = Repository::open(f.repo().path(), f.repo().id).unwrap();
        let err = materialize_within(
            &repo,
            Kind::Issue,
            id,
            &[ours, plain],
            &LIMITS,
            MAX_ROW,
            &|| false,
        )
        .unwrap_err();
        assert!(
            matches!(&err, Error::Cob { reason, .. } if reason.contains("hash mismatch")),
            "{err}"
        );
    }

    #[test]
    // Review of heartwood #18, round 1: a batch takes at most [`BATCH_COBS`],
    // whatever it is asked for.
    fn a_batch_takes_at_most_its_usual_size() {
        let mut f = fixture();
        let rid = f.repo().id;
        {
            let mut issues = issue::Cache::no_cache(&*f.alice.repo, &f.alice.signer).unwrap();
            for i in 0..BATCH_COBS - 2 {
                issues
                    .create(
                        cob::Title::new(&format!("Issue {i}")).unwrap(),
                        "Its description.",
                        &[],
                        &[],
                        [],
                    )
                    .unwrap();
            }
        }
        let issues = f.ids(Kind::Issue);
        assert_eq!(issues.len(), BATCH_COBS + 1);
        let version = f.version();
        f.state.begin(&rid, version).unwrap();
        f.scan();
        let next = batch(
            &f.alice.repo,
            &mut f.state,
            version,
            &Checkpoint::default(),
            BATCH_COBS + 1,
            &|| false,
        )
        .unwrap();
        assert_eq!(
            next,
            Batch::Continue(Checkpoint {
                kind: Kind::Issue,
                after: Some(issues[BATCH_COBS - 1]),
            })
        );
        assert_eq!(f.staged().len(), BATCH_COBS);
    }

    #[test]
    // Review of heartwood #18, round 1: each row is staged as it is made, so
    // a batch holds none for long: those before a COB that fails are staged,
    // and the batch's checkpoint, after them, isn't. The last issue's root
    // no longer matches its hash, which the store fails to read.
    fn a_batch_stages_each_row_as_it_is_made() {
        let mut f = fixture();
        let rid = f.repo().id;
        let ids = f.ids(Kind::Issue);
        let last = ids[2];
        corrupt(f.repo(), *last);
        let version = f.version();
        f.state.begin(&rid, version).unwrap();
        f.scan();
        // A handle of its own: libgit2 caches what a handle has read.
        let repo = Repository::open(f.repo().path(), rid).unwrap();
        assert!(
            batch(
                &repo,
                &mut f.state,
                version,
                &Checkpoint::default(),
                BATCH_COBS,
                &|| false
            )
            .is_err()
        );
        assert_eq!(
            f.staged().keys().cloned().collect::<Vec<_>>(),
            ids[..2]
                .iter()
                .map(|id| (Kind::Issue, id.to_string()))
                .collect::<Vec<_>>()
        );
        assert_eq!(f.state.cache_checkpoint(&rid, version).unwrap(), None);
    }
}
