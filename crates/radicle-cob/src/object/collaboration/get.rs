// Copyright © 2022 The Radicle Link Contributors

use oid::Oid;

use crate::change_graph::{ChangeGraph, Limits, Strict, StrictError};
use crate::{CollaborativeObject, Evaluate, ObjectId, TypeName};

use super::error;

/// Get a [`CollaborativeObject`], if it exists.
///
/// The `storage` is the backing storage for storing
/// [`crate::Entry`]s at content-addressable locations. Please see
/// [`crate::Store`] for further information.
///
/// The `typename` is the type of object to be found, while the
/// `object_id` is the identifier for the particular object under that
/// type.
pub fn get<T, S>(
    storage: &S,
    typename: &TypeName,
    oid: &ObjectId,
) -> Result<Option<CollaborativeObject<T>>, error::Retrieve>
where
    T: Evaluate<S>,
    S: crate::object::Storage,
    S: crate::change::Storage<
            ObjectId = crate::object::Oid,
            Parent = crate::object::Oid,
            PublicKey = crypto::PublicKey,
            Signature = crypto::Signature,
        >,
{
    let tip_refs = storage
        .objects(typename, oid)
        .map_err(|err| error::Retrieve::Refs { err: Box::new(err) })?;

    ChangeGraph::load(storage, tip_refs.iter(), typename, oid)
        .map(|graph| graph.evaluate(storage).map_err(error::Retrieve::evaluate))
        .transpose()
}

/// Get a [`CollaborativeObject`] strictly, from the changes `tips` reach
/// alone, within `limits`, if it exists.
///
/// It is what [`get`] gives from the same tips, but for what the store fails
/// to read: a commit `tips` reach that the store can't read fails it, where
/// [`get`] would leave it out, so a caller never takes a partial object for
/// the whole one. What [`get`] leaves out, as the history's own, is left
/// out and reported:
/// - a commit that doesn't load as a change, though the store reads it
///   ([`Strict::skipped`]);
/// - a change whose signature is invalid or whose actions don't apply, with
///   its branch ([`Strict::discarded`]).
///
/// A root that [`get`] fails on fails it too ([`StrictError::Evaluate`]): it
/// isn't among the changes `tips` reach, or its signature doesn't verify,
/// or it doesn't initialize the object. So does a history past `limits`.
/// `stop` is asked before each change: once it says so, the load fails with
/// [`StrictError::Stopped`]. `None` if `tips` is empty.
pub fn get_strict<T, S>(
    storage: &S,
    oid: &ObjectId,
    tips: &[Oid],
    limits: &Limits,
    stop: &dyn Fn() -> bool,
) -> Result<Option<Strict<T>>, StrictError>
where
    T: Evaluate<S>,
    S: crate::change::Storage<
            ObjectId = crate::object::Oid,
            Parent = crate::object::Oid,
            PublicKey = crypto::PublicKey,
            Signature = crypto::Signature,
        >,
{
    if tips.is_empty() {
        return Ok(None);
    }
    let (graph, skipped) = ChangeGraph::load_strict(storage, tips, oid, limits, stop)?;
    graph.evaluate_strict(storage, skipped, stop).map(Some)
}
