//! Versioned binary encoding of node messages and node snapshots.

use rednet_core::object::{Digest, Fragment, Manifest};
use rednet_core::placement::NodeId;
use rednet_core::record::Record;
use serde::{Deserialize, Serialize};

use crate::message::{Located, Message, PlacementRecord, QuotaId, Refusal};

const VERSION: u8 = 1;

#[derive(Serialize, Deserialize)]
struct WireLocated {
    manifest: Vec<u8>,
    object: [u8; 32],
    epoch: u64,
    holders: Vec<[u8; 32]>,
    owner: [u8; 32],
    quota: [u8; 32],
    sponsor: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
enum Wire {
    Ping,
    Pong {
        free_bytes: u64,
        usage: Vec<([u8; 32], u64)>,
    },
    Store {
        located: WireLocated,
        fragment: Vec<u8>,
    },
    Stored {
        object: [u8; 32],
        epoch: u64,
        index: u16,
    },
    StoreRefused {
        object: [u8; 32],
        epoch: u64,
        index: u16,
        reason: u8,
    },
    Commit(WireLocated),
    Version {
        object: [u8; 32],
        epoch: u64,
        tag: [u8; 32],
    },
    Locate {
        object: [u8; 32],
    },
    Fetch {
        request: u64,
        object: [u8; 32],
        index: u16,
    },
    FetchReply {
        request: u64,
        fragment: Option<Vec<u8>>,
    },
    Challenge {
        request: u64,
        object: [u8; 32],
        index: u16,
        chunk: u64,
    },
    ChallengeReply {
        request: u64,
        proof: Option<Vec<u8>>,
    },
    PutRecord {
        request: u64,
        record: Vec<u8>,
    },
    RecordAck {
        request: u64,
    },
    GetRecords {
        request: u64,
        id: [u8; 32],
    },
    RecordsReply {
        request: u64,
        records: Vec<Vec<u8>>,
    },
    Release {
        object: [u8; 32],
        early: Option<Vec<u8>>,
    },
}

/// Why bytes could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    /// Unknown format version.
    #[error("unknown message format version {0}")]
    UnknownVersion(u8),
    /// Malformed bytes.
    #[error("malformed message")]
    Malformed,
}

fn located_to_wire(l: &Located) -> WireLocated {
    WireLocated {
        manifest: l.manifest.to_bytes(),
        object: *l.placement.object.as_bytes(),
        epoch: l.placement.epoch,
        holders: l.placement.holders.iter().map(|h| *h.as_bytes()).collect(),
        owner: *l.placement.owner.as_bytes(),
        quota: l.placement.quota.0,
        sponsor: l.placement.sponsor.clone(),
    }
}

fn located_from_wire(w: WireLocated) -> Result<Located, CodecError> {
    Ok(Located {
        manifest: Manifest::from_bytes(&w.manifest).map_err(|_| CodecError::Malformed)?,
        placement: PlacementRecord {
            object: Digest::from_bytes(w.object),
            epoch: w.epoch,
            holders: w.holders.into_iter().map(NodeId::from_bytes).collect(),
            owner: NodeId::from_bytes(w.owner),
            quota: QuotaId(w.quota),
            sponsor: w.sponsor,
        },
    })
}

fn fragment_from(bytes: &[u8]) -> Result<Fragment, CodecError> {
    Fragment::from_bytes(bytes).map_err(|_| CodecError::Malformed)
}

fn refusal_code(r: Refusal) -> u8 {
    match r {
        Refusal::Full => 0,
        Refusal::Invalid => 1,
        Refusal::QuotaExceeded => 2,
    }
}

fn refusal_from(code: u8) -> Result<Refusal, CodecError> {
    match code {
        0 => Ok(Refusal::Full),
        1 => Ok(Refusal::Invalid),
        2 => Ok(Refusal::QuotaExceeded),
        _ => Err(CodecError::Malformed),
    }
}

fn framed<T: Serialize>(value: &T) -> Vec<u8> {
    let mut out = vec![VERSION];
    out.extend(postcard::to_stdvec(value).unwrap_or_default());
    out
}

fn unframed<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, CodecError> {
    match bytes.split_first() {
        Some((&VERSION, rest)) => postcard::from_bytes(rest).map_err(|_| CodecError::Malformed),
        Some((v, _)) => Err(CodecError::UnknownVersion(*v)),
        None => Err(CodecError::Malformed),
    }
}

/// Encodes a message for the network.
#[must_use]
pub fn encode_message(message: &Message) -> Vec<u8> {
    let wire = match message {
        Message::Ping => Wire::Ping,
        Message::Pong { free_bytes, usage } => Wire::Pong {
            free_bytes: *free_bytes,
            usage: usage.iter().map(|(q, b)| (q.0, *b)).collect(),
        },
        Message::Store { located, fragment } => Wire::Store {
            located: located_to_wire(located),
            fragment: fragment.to_bytes(),
        },
        Message::Stored {
            object,
            epoch,
            index,
        } => Wire::Stored {
            object: *object.as_bytes(),
            epoch: *epoch,
            index: *index,
        },
        Message::StoreRefused {
            object,
            epoch,
            index,
            reason,
        } => Wire::StoreRefused {
            object: *object.as_bytes(),
            epoch: *epoch,
            index: *index,
            reason: refusal_code(*reason),
        },
        Message::Commit(located) => Wire::Commit(located_to_wire(located)),
        Message::Version { object, epoch, tag } => Wire::Version {
            object: *object.as_bytes(),
            epoch: *epoch,
            tag: *tag,
        },
        Message::Locate { object } => Wire::Locate {
            object: *object.as_bytes(),
        },
        Message::Fetch {
            request,
            object,
            index,
        } => Wire::Fetch {
            request: *request,
            object: *object.as_bytes(),
            index: *index,
        },
        Message::FetchReply { request, fragment } => Wire::FetchReply {
            request: *request,
            fragment: fragment.as_ref().map(Fragment::to_bytes),
        },
        Message::Challenge {
            request,
            object,
            index,
            chunk,
        } => Wire::Challenge {
            request: *request,
            object: *object.as_bytes(),
            index: *index,
            chunk: *chunk,
        },
        Message::ChallengeReply { request, proof } => Wire::ChallengeReply {
            request: *request,
            proof: proof.clone(),
        },
        Message::PutRecord { request, record } => Wire::PutRecord {
            request: *request,
            record: record.to_bytes(),
        },
        Message::RecordAck { request } => Wire::RecordAck { request: *request },
        Message::GetRecords { request, id } => Wire::GetRecords {
            request: *request,
            id: *id.as_bytes(),
        },
        Message::RecordsReply { request, records } => Wire::RecordsReply {
            request: *request,
            records: records.iter().map(Record::to_bytes).collect(),
        },
        Message::Release { object, early } => Wire::Release {
            object: *object.as_bytes(),
            early: early.clone(),
        },
    };
    framed(&wire)
}

/// Decodes a message received from the network.
///
/// # Errors
///
/// Fails on unknown versions or malformed input.
pub fn decode_message(bytes: &[u8]) -> Result<Message, CodecError> {
    let wire: Wire = unframed(bytes)?;
    Ok(match wire {
        Wire::Ping => Message::Ping,
        Wire::Pong { free_bytes, usage } => Message::Pong {
            free_bytes,
            usage: usage.into_iter().map(|(q, b)| (QuotaId(q), b)).collect(),
        },
        Wire::Store { located, fragment } => Message::Store {
            located: located_from_wire(located)?,
            fragment: fragment_from(&fragment)?,
        },
        Wire::Stored {
            object,
            epoch,
            index,
        } => Message::Stored {
            object: Digest::from_bytes(object),
            epoch,
            index,
        },
        Wire::StoreRefused {
            object,
            epoch,
            index,
            reason,
        } => Message::StoreRefused {
            object: Digest::from_bytes(object),
            epoch,
            index,
            reason: refusal_from(reason)?,
        },
        Wire::Commit(located) => Message::Commit(located_from_wire(located)?),
        Wire::Version { object, epoch, tag } => Message::Version {
            object: Digest::from_bytes(object),
            epoch,
            tag,
        },
        Wire::Locate { object } => Message::Locate {
            object: Digest::from_bytes(object),
        },
        Wire::Fetch {
            request,
            object,
            index,
        } => Message::Fetch {
            request,
            object: Digest::from_bytes(object),
            index,
        },
        Wire::FetchReply { request, fragment } => Message::FetchReply {
            request,
            fragment: fragment.as_deref().map(fragment_from).transpose()?,
        },
        Wire::Challenge {
            request,
            object,
            index,
            chunk,
        } => Message::Challenge {
            request,
            object: Digest::from_bytes(object),
            index,
            chunk,
        },
        Wire::ChallengeReply { request, proof } => Message::ChallengeReply { request, proof },
        Wire::PutRecord { request, record } => Message::PutRecord {
            request,
            record: Record::from_bytes(&record).map_err(|_| CodecError::Malformed)?,
        },
        Wire::RecordAck { request } => Message::RecordAck { request },
        Wire::GetRecords { request, id } => Message::GetRecords {
            request,
            id: Digest::from_bytes(id),
        },
        Wire::RecordsReply { request, records } => Message::RecordsReply {
            request,
            records: records
                .iter()
                .map(|r| Record::from_bytes(r).map_err(|_| CodecError::Malformed))
                .collect::<Result<_, _>>()?,
        },
        Wire::Release { object, early } => Message::Release {
            object: Digest::from_bytes(object),
            early,
        },
    })
}

/// Persistent part of a node's state, to survive restarts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Committed objects hosted by the node.
    pub hosted: Vec<Located>,
    /// Staged placements, with their staging time.
    pub staged: Vec<(Located, u64)>,
    /// Objects owned by the node's user.
    pub catalog: Vec<Located>,
    /// When each hosted object was first committed here.
    pub committed: Vec<(Digest, u64)>,
    /// Mutable record versions held.
    pub records: Vec<Record>,
}

#[derive(Serialize, Deserialize)]
struct WireSnapshot {
    hosted: Vec<WireLocated>,
    staged: Vec<(WireLocated, u64)>,
    catalog: Vec<WireLocated>,
    committed: Vec<([u8; 32], u64)>,
    records: Vec<Vec<u8>>,
}

impl Snapshot {
    /// Serializes the snapshot.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        framed(&WireSnapshot {
            hosted: self.hosted.iter().map(located_to_wire).collect(),
            staged: self
                .staged
                .iter()
                .map(|(l, t)| (located_to_wire(l), *t))
                .collect(),
            catalog: self.catalog.iter().map(located_to_wire).collect(),
            committed: self
                .committed
                .iter()
                .map(|(o, t)| (*o.as_bytes(), *t))
                .collect(),
            records: self.records.iter().map(Record::to_bytes).collect(),
        })
    }

    /// Parses a snapshot.
    ///
    /// # Errors
    ///
    /// Fails on unknown versions or malformed input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CodecError> {
        let wire: WireSnapshot = unframed(bytes)?;
        Ok(Self {
            hosted: wire
                .hosted
                .into_iter()
                .map(located_from_wire)
                .collect::<Result<_, _>>()?,
            staged: wire
                .staged
                .into_iter()
                .map(|(l, t)| located_from_wire(l).map(|l| (l, t)))
                .collect::<Result<_, _>>()?,
            catalog: wire
                .catalog
                .into_iter()
                .map(located_from_wire)
                .collect::<Result<_, _>>()?,
            committed: wire
                .committed
                .into_iter()
                .map(|(o, t)| (Digest::from_bytes(o), t))
                .collect(),
            records: wire
                .records
                .iter()
                .map(|r| Record::from_bytes(r).map_err(|_| CodecError::Malformed))
                .collect::<Result<_, _>>()?,
        })
    }
}

/// Encodes a placement with its manifest (for catalogs and directories).
#[must_use]
pub fn encode_located(located: &Located) -> Vec<u8> {
    framed(&located_to_wire(located))
}

/// Decodes a placement with its manifest.
///
/// # Errors
///
/// Fails on unknown versions or malformed input.
pub fn decode_located(bytes: &[u8]) -> Result<Located, CodecError> {
    located_from_wire(unframed(bytes)?)
}

#[cfg(test)]
mod tests {
    use rednet_core::object::{ObjectKey, RegistryId, encode};
    use rednet_core::redundancy::Scheme;

    use super::*;

    fn sample() -> (Located, Fragment) {
        let (manifest, fragments) = encode(
            RegistryId::from_bytes([1; 32]),
            b"codec",
            &ObjectKey::from_bytes([2; 32]),
            Scheme::ErasureCoding { data: 2, total: 4 },
        )
        .expect("encode");
        let located = Located {
            placement: PlacementRecord {
                object: manifest.id(),
                epoch: 3,
                holders: (1..=4).map(|n| NodeId::from_bytes([n; 32])).collect(),
                owner: NodeId::from_bytes([9; 32]),
                quota: QuotaId([8; 32]),
                sponsor: Some(vec![1, 2, 3]),
            },
            manifest,
        };
        (located, fragments[0].clone())
    }

    #[test]
    fn every_message_round_trips() {
        let (located, fragment) = sample();
        let object = located.placement.object;
        let messages = vec![
            Message::Ping,
            Message::Pong {
                free_bytes: 7,
                usage: vec![(QuotaId([1; 32]), 5)],
            },
            Message::Store {
                located: located.clone(),
                fragment: fragment.clone(),
            },
            Message::Stored {
                object,
                epoch: 1,
                index: 2,
            },
            Message::StoreRefused {
                object,
                epoch: 1,
                index: 2,
                reason: Refusal::QuotaExceeded,
            },
            Message::Commit(located.clone()),
            Message::Version {
                object,
                epoch: 4,
                tag: [3; 32],
            },
            Message::Locate { object },
            Message::Fetch {
                request: 9,
                object,
                index: 1,
            },
            Message::FetchReply {
                request: 9,
                fragment: Some(fragment),
            },
            Message::FetchReply {
                request: 9,
                fragment: None,
            },
            Message::Challenge {
                request: 1,
                object,
                index: 0,
                chunk: 3,
            },
            Message::ChallengeReply {
                request: 1,
                proof: Some(vec![1, 2]),
            },
        ];

        for message in messages {
            assert_eq!(decode_message(&encode_message(&message)), Ok(message));
        }
    }

    #[test]
    fn snapshot_round_trips() {
        let (located, _) = sample();
        let snapshot = Snapshot {
            hosted: vec![located.clone()],
            staged: vec![(located.clone(), 42)],
            catalog: vec![located],
            committed: vec![(Digest::from_bytes([5; 32]), 7)],
            records: Vec::new(),
        };

        assert_eq!(Snapshot::from_bytes(&snapshot.to_bytes()), Ok(snapshot));
    }

    #[test]
    fn unknown_version_and_garbage_are_rejected() {
        assert_eq!(decode_message(&[2, 0]), Err(CodecError::UnknownVersion(2)));
        assert_eq!(decode_message(&[]), Err(CodecError::Malformed));
        assert_eq!(decode_message(&[1, 200, 7]), Err(CodecError::Malformed));
    }
}
