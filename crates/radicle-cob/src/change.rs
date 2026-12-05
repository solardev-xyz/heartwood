// Copyright © 2021 The Radicle Link Contributors

use oid::Oid;

pub mod store;
pub use store::{Contents, EntryId, Storage, Template, Timestamp, Unloaded};

use crate::signatures::ExtendedSignature;

/// A single change in the change graph.
pub type Entry = store::Entry<Oid, Oid, ExtendedSignature<crypto::PublicKey>>;
