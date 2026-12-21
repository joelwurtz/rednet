//! The storage network as seen by the file system: requests to the daemon
//! actor, answered when the node reports the outcome.

use rednet_core::object::{Digest, ObjectKey};
use rednet_core::record::Record;
use rednet_fs::dir::ChunkRef;
use rednet_fs::{Backend, Charge, FsError};
use tokio::sync::{mpsc, oneshot};

/// A file system request to the actor.
#[derive(Debug)]
pub enum Internal {
    /// Encrypt, upload and wait until durable.
    PutChunk {
        /// Content.
        plaintext: Vec<u8>,
        /// Convergent key.
        key: ObjectKey,
        /// Quota charged.
        charge: Charge,
        /// Answer.
        reply: oneshot::Sender<Result<ChunkRef, FsError>>,
    },
    /// Fetch and decrypt.
    GetChunk {
        /// Chunk.
        chunk: ChunkRef,
        /// Answer.
        reply: oneshot::Sender<Result<Vec<u8>, FsError>>,
    },
    /// Store a record version.
    PutRecord {
        /// Record.
        record: Record,
        /// Answer.
        reply: oneshot::Sender<Result<(), FsError>>,
    },
    /// Read record versions.
    GetRecords {
        /// Record.
        id: Digest,
        /// Answer.
        reply: oneshot::Sender<Result<Vec<Record>, FsError>>,
    },
    /// Release a chunk.
    Release {
        /// Chunk.
        chunk: ChunkRef,
    },
    /// Publish a sealed message in the registry (share grants).
    SendMail {
        /// Content sealed to its recipient.
        sealed: Vec<u8>,
    },
    /// An early purge is over: forget the master key.
    EndPurge,
}

/// [`Backend`] implemented by the daemon.
#[derive(Debug, Clone)]
pub struct DaemonBackend {
    tx: mpsc::Sender<Internal>,
}

impl DaemonBackend {
    /// Backend sending requests on `tx`.
    #[must_use]
    pub fn new(tx: mpsc::Sender<Internal>) -> Self {
        Self { tx }
    }

    async fn ask<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<Result<T, FsError>>) -> Internal,
    ) -> Result<T, FsError> {
        let (reply, answer) = oneshot::channel();
        self.tx
            .send(make(reply))
            .await
            .map_err(|_| FsError::Backend("daemon stopped".into()))?;
        answer
            .await
            .map_err(|_| FsError::Backend("daemon stopped".into()))?
    }
}

impl Backend for DaemonBackend {
    async fn put_chunk(
        &self,
        plaintext: Vec<u8>,
        key: ObjectKey,
        charge: Charge,
    ) -> Result<ChunkRef, FsError> {
        self.ask(|reply| Internal::PutChunk {
            plaintext,
            key,
            charge,
            reply,
        })
        .await
    }

    async fn get_chunk(&self, chunk: &ChunkRef) -> Result<Vec<u8>, FsError> {
        let chunk = chunk.clone();
        self.ask(|reply| Internal::GetChunk { chunk, reply }).await
    }

    async fn put_record(&self, record: Record) -> Result<(), FsError> {
        self.ask(|reply| Internal::PutRecord { record, reply })
            .await
    }

    async fn get_records(&self, id: Digest) -> Result<Vec<Record>, FsError> {
        self.ask(|reply| Internal::GetRecords { id, reply }).await
    }

    async fn release(&self, chunk: &ChunkRef) {
        let _ = self
            .tx
            .send(Internal::Release {
                chunk: chunk.clone(),
            })
            .await;
    }
}
