// SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

//! This module provides the main ThinClient struct and core functionality for
//! connecting to the client daemon, managing events, and sending messages.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};

use serde_cbor::{from_slice, Value};

use tokio::sync::{Mutex, RwLock, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf as TcpReadHalf, OwnedWriteHalf as TcpWriteHalf};
use tokio::net::unix::{OwnedReadHalf as UnixReadHalf, OwnedWriteHalf as UnixWriteHalf};

use rand::RngCore;
use rand::Rng;
use log::{debug, error};

use crate::error::ThinClientError;

use crate::{Config, ServiceDescriptor, Geometry, PigeonholeGeometry};
use crate::helpers::find_services;

/// What a waiting caller receives: the daemon's reply, or the error that
/// ended the wait without one.
type ReplyResult = Result<BTreeMap<Value, Value>, ThinClientError>;

/// A request still waiting for its reply, keyed by query id.
///
/// The encoded frame is kept so that the request can be sent again, byte
/// for byte, after a reconnect. It therefore holds whatever the request
/// carries (capabilities, ciphertext, key material) until the reply
/// arrives.
struct PendingRequest {
    reply: oneshot::Sender<ReplyResult>,
    frame: Vec<u8>,
    /// For a StartResending* operation, the key its cancellation names:
    /// the envelope hash, or the hash of the copy command's write cap.
    resend_key: Option<Vec<u8>>,
    /// Set when the caller cancels the operation. A cancelled operation is
    /// never sent again.
    cancelled: bool,
}

/// Request to close the thin client connection.
/// Tells the daemon to clean up ARQ state for this connection.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct ThinCloseRequest {}

/// Request the cert.Certificate-wrapped signed PKI document for an
/// epoch, with every directory authority signature intact. Pass
/// `epoch = 0` to ask the daemon for the document it believes is
/// current.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct GetPKIDocumentRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    epoch: u64,
}

/// Reply to a `GetPKIDocument` request. `payload` carries the
/// cert.Certificate-wrapped signed PKI document; `epoch` is the
/// epoch of the returned document; `error_code` is zero on success.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct GetPKIDocumentReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(default, with = "serde_bytes")]
    payload: Vec<u8>,
    #[serde(default)]
    epoch: u64,
    #[serde(default)]
    error_code: u8,
}

/// A directory authority descriptor as held in the client daemon's
/// configuration. The keys are conveyed in PEM so a consumer need not
/// link a key type to read them; `identity_key_hash` is the 32-byte
/// BLAKE2b-256 hash of the identity public key, the value by which a PKI
/// document's signatures are indexed.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DirectoryAuthority {
    pub identifier: String,
    pub pki_signature_scheme: String,
    pub wire_kem_scheme: String,
    pub addresses: Vec<String>,
    pub identity_public_key_pem: String,
    pub link_public_key_pem: String,
    #[serde(with = "serde_bytes")]
    pub identity_key_hash: Vec<u8>,
}

/// Request the directory authority descriptors the daemon is configured
/// with. Carries only a correlation id; the daemon needs no parameters.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct GetDirectoryAuthoritiesRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
}

/// Reply to a `GetDirectoryAuthorities` request. `authorities` carries the
/// descriptors; `error_code` is zero on success.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct GetDirectoryAuthoritiesReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(default)]
    authorities: Vec<DirectoryAuthority>,
    #[serde(default)]
    error_code: u8,
}

/// The size in bytes of a SURB (Single-Use Reply Block) identifier.
const SURB_ID_SIZE: usize = 16;

/// The size in bytes of a message identifier.
const MESSAGE_ID_SIZE: usize = 16;

/// Upper bound on a single length-prefixed frame from the daemon. The
/// 4-byte big-endian prefix is daemon-controlled; without a ceiling a
/// hostile or buggy daemon could declare a multi-gigabyte frame and
/// drive this client to allocate it before any payload arrives. 40 MiB
/// is far above any legitimate CBOR message yet far below a
/// memory-exhaustion threat. Must match the Go daemon's
/// thin.MaxMessageSize.
const MAX_MESSAGE_SIZE: usize = 40 * 1024 * 1024;

/// The size in bytes of a query identifier.
const QUERY_ID_SIZE: usize = 16;

/// This represent the read half of our network socket.
pub enum ReadHalf {
    Tcp(TcpReadHalf),
    Unix(UnixReadHalf),
}

/// This represent the write half of our network socket.
pub enum WriteHalf {
    Tcp(TcpWriteHalf),
    Unix(UnixWriteHalf),
}

impl WriteHalf {
    async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        match self {
            WriteHalf::Tcp(wh) => wh.write_all(buf).await,
            WriteHalf::Unix(wh) => wh.write_all(buf).await,
        }
    }

    async fn shutdown(&mut self) -> std::io::Result<()> {
        match self {
            WriteHalf::Tcp(wh) => wh.shutdown().await,
            WriteHalf::Unix(wh) => wh.shutdown().await,
        }
    }
}

/// Removes a pending request when the call waiting for it is dropped. After
/// a reply the request is already gone and this does nothing.
struct DetachOnDrop<'a> {
    pending: &'a std::sync::Mutex<HashMap<Vec<u8>, PendingRequest>>,
    query_id: &'a [u8],
}

impl Drop for DetachOnDrop<'_> {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.pending.lock() {
            pending.remove(self.query_id);
        }
    }
}

/// A frame for a connection's writer task, and where to report the
/// outcome of writing it.
struct WriteJob {
    frame: Vec<u8>,
    done: Option<oneshot::Sender<std::io::Result<()>>>,
}

/// The task that owns a connection's write half, and the queue feeding it.
///
/// Frames are written whole and in queue order by this task alone, so a
/// caller whose future is dropped part-way through can never leave a
/// partial frame on the socket for the next request to follow: its frame
/// is either still queued or written to the end. The task ends when the
/// queue is closed, when a write fails (the connection is then broken), or
/// when it is aborted on disconnect or shutdown.
struct ConnWriter {
    jobs: mpsc::UnboundedSender<WriteJob>,
    task: JoinHandle<()>,
}

impl ConnWriter {
    fn spawn(mut write_half: WriteHalf) -> Self {
        let (jobs, mut queue) = mpsc::unbounded_channel::<WriteJob>();
        let task = tokio::spawn(async move {
            while let Some(job) = queue.recv().await {
                let result = write_half.write_all(&job.frame).await;
                let failed = result.is_err();
                if let Some(done) = job.done {
                    let _ = done.send(result);
                }
                if failed {
                    break;
                }
            }
            let _ = write_half.shutdown().await;
        });
        Self { jobs, task }
    }
}

/// The error for a request made while there is no connection to the
/// daemon. The request was not sent.
fn not_connected() -> ThinClientError {
    ThinClientError::IoError(std::io::Error::new(
        std::io::ErrorKind::NotConnected,
        "not connected to the client daemon",
    ))
}

/// Wrapper for event sink receiver that automatically removes the drain when dropped
pub struct EventSinkReceiver {
    receiver: mpsc::UnboundedReceiver<BTreeMap<Value, Value>>,
    sender: mpsc::UnboundedSender<BTreeMap<Value, Value>>,
    drain_remove: mpsc::UnboundedSender<mpsc::UnboundedSender<BTreeMap<Value, Value>>>,
}

impl EventSinkReceiver {
    /// Receive the next event from the sink
    pub async fn recv(&mut self) -> Option<BTreeMap<Value, Value>> {
        self.receiver.recv().await
    }
}

impl Drop for EventSinkReceiver {
    fn drop(&mut self) {
        // Remove the drain when the receiver is dropped
        if self.drain_remove.send(self.sender.clone()).is_err() {
            debug!("Failed to remove drain channel - event sink worker may be stopped");
        }
    }
}

/// The number of recent epochs for which PKI documents are retained in
/// `pki_doc_cache`. Matches the bound used by the Go and Python clients.
const MAX_CACHED_EPOCHS: u64 = 5;

/// How many messages to read while waiting for one leg of the handshake.
const MAX_HANDSHAKE_MESSAGES: usize = 16;

/// How long `stop` waits for its thin_close to be written before it
/// abandons the connection.
const THIN_CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Reads the `Epoch` field from a forwarded PKI document. The daemon
/// serialises the Go struct field in PascalCase, so the CBOR key is
/// `Epoch` and the value is a non-negative integer.
fn doc_epoch(doc: &BTreeMap<Value, Value>) -> Option<u64> {
    match doc.get(&Value::Text("Epoch".to_string())) {
        Some(Value::Integer(i)) => u64::try_from(*i).ok(),
        _ => None,
    }
}

/// Inserts a document into the epoch-keyed cache, then evicts every entry
/// older than `MAX_CACHED_EPOCHS` behind the highest cached epoch so that a
/// long-running client cannot accumulate documents without bound even if
/// stale epochs arrive out of order.
fn cache_pki_doc(
    cache: &mut BTreeMap<u64, BTreeMap<Value, Value>>,
    epoch: u64,
    doc: BTreeMap<Value, Value>,
) {
    cache.insert(epoch, doc);
    if cache.len() as u64 > MAX_CACHED_EPOCHS {
        let newest = *cache.keys().next_back().unwrap_or(&epoch);
        let oldest = newest.saturating_sub(MAX_CACHED_EPOCHS);
        cache.retain(|&e, _| e >= oldest);
    }
}

/// Applies an arriving PKI document to the current slot and epoch cache.
///
/// The document is inserted into the epoch cache (if it carries an `Epoch`),
/// where eviction is anchored to the highest cached epoch. The current
/// document is only replaced if the arriving document is at least as new as
/// the current one (or no current epoch is known), preventing an older or
/// epoch-less event from rolling back the active consensus document.
fn apply_pki_update(
    current: &mut Option<BTreeMap<Value, Value>>,
    cache: &mut BTreeMap<u64, BTreeMap<Value, Value>>,
    new_pki_doc: BTreeMap<Value, Value>,
) -> bool {
    let new_epoch = doc_epoch(&new_pki_doc);
    if let Some(epoch) = new_epoch {
        cache_pki_doc(cache, epoch, new_pki_doc.clone());
        debug!("Cached PKI document for epoch {}.", epoch);
    }

    let cur_epoch = current.as_ref().and_then(doc_epoch);
    let should_replace = match (cur_epoch, new_epoch) {
        (Some(cur), Some(new)) => new >= cur,
        (Some(_), None) => false,
        (None, _) => true,
    };

    if should_replace {
        *current = Some(new_pki_doc);
        debug!("PKI document updated.");
        true
    } else {
        debug!(
            "Ignoring stale PKI document (arriving epoch {:?} < current epoch {:?}).",
            new_epoch, cur_epoch
        );
        false
    }
}

/// This is our ThinClient type which encapsulates our thin client
/// connection management and message processing.
///
/// # Waiting calls, reconnects and cancellation
///
/// A call that waits for a reply (the Pigeonhole and PKI queries, and the
/// StartResending* operations) registers its request before sending it and
/// keeps the encoded request until the reply arrives:
///
/// * If the connection to the daemon fails, the client reconnects and sends
///   every waiting request again, byte for byte. The first reply for a
///   request completes the call and a duplicate is discarded.
/// * A call made while there is no connection fails at once with a
///   `NotConnected` I/O error, and nothing is sent.
/// * Dropping the future of a waiting call (a timeout, a cancelled task)
///   detaches it: the request is forgotten, is not sent again after a
///   reconnect, and its reply is discarded. The daemon is not told, so an
///   operation it already accepted carries on; use
///   `cancel_resending_encrypted_message` or `cancel_resending_copy_command`
///   to stop it. This matches the Go and Python clients.
/// * `stop` and `disconnect` end every waiting call with
///   `ThinClientError::Shutdown`.
pub struct ThinClient {
    read_half: Mutex<ReadHalf>,
    // The writer of the current connection. None while there is no usable
    // connection: after a disconnect, and on a reconnect until the session
    // handshake is done. Never held across an await.
    writer: std::sync::Mutex<Option<ConnWriter>>,
    config: Config,
    pki_doc: Arc<RwLock<Option<BTreeMap<Value, Value>>>>,
    // PKI documents cached by epoch, so a caller may retrieve a document
    // for a specific past epoch during epoch transitions. Bounded to the
    // last few epochs by `cache_pki_doc` so it cannot grow without limit.
    pki_doc_cache: Arc<RwLock<BTreeMap<u64, BTreeMap<Value, Value>>>>,
    worker_task: Mutex<Option<JoinHandle<()>>>,
    event_sink_task: Mutex<Option<JoinHandle<()>>>,
    shutdown: Arc<AtomicBool>,
    is_connected: Arc<AtomicBool>,
    // Event system like Go implementation
    event_sink: mpsc::UnboundedSender<BTreeMap<Value, Value>>,
    drain_add: mpsc::UnboundedSender<mpsc::UnboundedSender<BTreeMap<Value, Value>>>,
    drain_remove: mpsc::UnboundedSender<mpsc::UnboundedSender<BTreeMap<Value, Value>>>,
    // Requests waiting for a reply, keyed by query_id. Never held across
    // an await.
    pending: std::sync::Mutex<HashMap<Vec<u8>, PendingRequest>>,
    // Instance token from the daemon, logged on reconnect
    daemon_instance_token: RwLock<Vec<u8>>,
    // Geometry the daemon supplies in its ConnectionStatusEvent during
    // the handshake. Not configured client-side; runtime state. None
    // until the first connection status event has been processed.
    sphinx_geometry: std::sync::RwLock<Option<Geometry>>,
    pigeonhole_geometry: std::sync::RwLock<Option<PigeonholeGeometry>>,
    // Track if daemon sent ShutdownEvent before disconnect
    received_shutdown: AtomicBool,
    // Client instance token for session resumption across reconnections
    pub(crate) instance_token: [u8; 16],
}


impl ThinClient {

    /// Create a new thin cilent and connect it to the client daemon.
    pub async fn new(config: Config) -> Result<Arc<Self>, Box<dyn std::error::Error>> {
        // Create event system channels like Go implementation
        let (event_sink_tx, event_sink_rx) = mpsc::unbounded_channel();
        let (drain_add_tx, drain_add_rx) = mpsc::unbounded_channel();
        let (drain_remove_tx, drain_remove_rx) = mpsc::unbounded_channel();

        let (read_half, write_half) = config.dial.dial().await?;
        let client = Arc::new(Self {
            read_half: Mutex::new(read_half),
            writer: std::sync::Mutex::new(Some(ConnWriter::spawn(write_half))),
            config,
            pki_doc: Arc::new(RwLock::new(None)),
            pki_doc_cache: Arc::new(RwLock::new(BTreeMap::new())),
            worker_task: Mutex::new(None),
            event_sink_task: Mutex::new(None),
            shutdown: Arc::new(AtomicBool::new(false)),
            is_connected: Arc::new(AtomicBool::new(false)),
            event_sink: event_sink_tx,
            drain_add: drain_add_tx,
            drain_remove: drain_remove_tx,
            pending: std::sync::Mutex::new(HashMap::new()),
            daemon_instance_token: RwLock::new(Vec::new()),
            sphinx_geometry: std::sync::RwLock::new(None),
            pigeonhole_geometry: std::sync::RwLock::new(None),
            received_shutdown: AtomicBool::new(false),
            instance_token: {
                let mut token = [0u8; 16];
                rand::thread_rng().fill_bytes(&mut token);
                token
            },
        });

        // Start worker loop
        let client_clone = Arc::clone(&client);
        let task = tokio::spawn(async move { client_clone.worker_loop().await });
        *client.worker_task.lock().await = Some(task);

        // Start event sink worker
        let client_clone2 = Arc::clone(&client);
        let event_sink_task = tokio::spawn(async move {
            client_clone2.event_sink_worker(event_sink_rx, drain_add_rx, drain_remove_rx).await
        });
        *client.event_sink_task.lock().await = Some(event_sink_task);

        debug!("✅ ThinClient initialized with worker loop and event sink started.");
        Ok(client)
        }

        /// Stop our async worker task and disconnect the thin client.
        /// Sends a thin_close message to the daemon so it can clean up
        /// ARQ state for this connection before disconnecting.
        ///
        /// Shutdown is local and bounded: the thin_close is given
        /// `THIN_CLOSE_TIMEOUT` to be written, after which blocked I/O is
        /// abandoned. Every task the client owns is stopped and joined, and
        /// every call still waiting ends with `ThinClientError::Shutdown`,
        /// as do calls made afterwards. Completing shutdown does not mean
        /// the daemon cancelled or erased work it had already accepted.
        pub async fn stop(&self) {
        debug!("Stopping ThinClient...");

        self.shutdown.store(true, Ordering::Relaxed);

        // Send thin_close to the daemon before shutting down the socket.
        // Best effort — the socket may already be closed, or the writer
        // stalled behind a frame the daemon is not reading.
        let close_value = serde_cbor::value::to_value(&ThinCloseRequest {}).unwrap();
        let mut close_req = BTreeMap::new();
        close_req.insert(Value::Text("thin_close".to_string()), close_value);
        let _ = tokio::time::timeout(THIN_CLOSE_TIMEOUT, self.send_cbor_request(close_req)).await;

        self.shut_down().await;

        debug!("✅ ThinClient stopped.");
    }

    /// Disconnect from the daemon without sending thin_close.
    /// The daemon preserves all state for this client's app ID, allowing
    /// the client to reconnect and resume with the same session token.
    ///
    /// As with `stop`, every task the client owns is stopped and joined,
    /// and every call still waiting ends with `ThinClientError::Shutdown`.
    pub async fn disconnect(&self) {
        debug!("Disconnecting ThinClient (preserving state)...");
        self.shutdown.store(true, Ordering::Relaxed);

        self.shut_down().await;
        debug!("ThinClient disconnected (state preserved).");
    }

    /// Stops and joins every task the client owns, then ends every call
    /// still waiting with `ThinClientError::Shutdown`. The shutdown flag
    /// must already be set, so no call can register after the drain.
    async fn shut_down(&self) {
        // The worker first, so it cannot install a new writer behind us.
        let worker = self.worker_task.lock().await.take();
        if let Some(worker) = worker {
            worker.abort();
            let _ = worker.await;
        }
        // Aborting the writer abandons a write blocked on a daemon that has
        // stopped reading.
        self.close_writer().await;
        let event_sink_task = self.event_sink_task.lock().await.take();
        if let Some(task) = event_sink_task {
            task.abort();
            let _ = task.await;
        }
        let pending: Vec<PendingRequest> = self.pending.lock().unwrap().drain().map(|(_, p)| p).collect();
        for entry in pending {
            let _ = entry.reply.send(Err(ThinClientError::Shutdown));
        }
    }

    /// Returns `true` if the daemon is currently connected to the mixnet.
    ///
    /// Note the distinction: this tracks the daemon's *mixnet* connectivity,
    /// not the local socket between this thin client and the daemon. The
    /// daemon may be reachable while the mixnet itself is unreachable — in
    /// that case the local socket is fine but this method returns `false`,
    /// and `send_message` / `blocking_send_message` will raise
    /// `ThinClientError::OfflineMode`. The latest value is updated by
    /// `ConnectionStatusEvent`s.
    pub fn is_connected(&self) -> bool {
        self.is_connected.load(Ordering::Relaxed)
    }

    /// Creates a new event channel that receives all events from the thin client
    /// This mirrors the Go implementation's EventSink method
    pub fn event_sink(&self) -> EventSinkReceiver {
        let (tx, rx) = mpsc::unbounded_channel();
        if self.drain_add.send(tx.clone()).is_err() {
            debug!("Failed to add drain channel - event sink worker may be stopped");
        }
        EventSinkReceiver {
            receiver: rx,
            sender: tx,
            drain_remove: self.drain_remove.clone(),
        }
    }

    /// Generates a new 16-byte random message ID.
    ///
    /// Message IDs are used to correlate `SendMessage` requests with their
    /// corresponding `MessageSentEvent` and (if a SURB is present)
    /// `MessageReplyEvent`. Callers generally do not need to construct one
    /// by hand — use `blocking_send_message`, which does it internally —
    /// but this helper is exposed for callers composing requests manually.
    ///
    /// Randomness is drawn from the thread-local CSPRNG.
    pub fn new_message_id() -> Vec<u8> {
        let mut id = vec![0; MESSAGE_ID_SIZE];
        rand::thread_rng().fill_bytes(&mut id);
        id
    }

    /// Generates a new random SURB ID of the Sphinx-protocol-defined length.
    ///
    /// SURB IDs identify which Single Use Reply Block a given
    /// `MessageReplyEvent` corresponds to. Pass the returned bytes as the
    /// `surb_id` argument to `send_message`, then watch the event sink for
    /// a matching reply.
    ///
    /// Randomness is drawn from the thread-local CSPRNG.
    pub fn new_surb_id() -> Vec<u8> {
        let mut id = vec![0; SURB_ID_SIZE];
        rand::thread_rng().fill_bytes(&mut id);
        id
    }

    /// Generates a new 16-byte random query ID.
    ///
    /// Query IDs correlate requests and replies within the thin client ↔
    /// daemon CBOR protocol (distinct from mix-network SURB IDs, which
    /// identify replies within the mixnet itself). Most callers never
    /// touch query IDs directly; they are used internally by the
    /// Pigeonhole wire-protocol helpers.
    ///
    /// Randomness is drawn from the thread-local CSPRNG.
    pub fn new_query_id() -> Vec<u8> {
        let mut id = vec![0; QUERY_ID_SIZE];
        rand::thread_rng().fill_bytes(&mut id);
        id
    }

    async fn update_pki_document(&self, new_pki_doc: BTreeMap<Value, Value>) {
        let mut cache = self.pki_doc_cache.write().await;
        let mut pki_doc_lock = self.pki_doc.write().await;
        apply_pki_update(&mut pki_doc_lock, &mut cache, new_pki_doc);
    }

    /// Returns the PKI document for a specific epoch.
    ///
    /// The thin client retains the documents for the last few epochs (see
    /// `cache_pki_doc`), which lets a caller resolve a document for a
    /// recently-elapsed epoch during an epoch transition. When the
    /// requested epoch is not in the cache the current document is
    /// returned instead, matching the Go and Python clients.
    ///
    /// # Errors
    ///
    /// * `ThinClientError::MissingPkiDocument` — no PKI document is
    ///   available at all (neither cached nor current), most commonly on a
    ///   freshly-connected client.
    pub async fn pki_document_for_epoch(&self, epoch: u64) -> Result<BTreeMap<Value, Value>, ThinClientError> {
        if let Some(doc) = self.pki_doc_cache.read().await.get(&epoch) {
            return Ok(doc.clone());
        }
        self.pki_doc.read().await.clone().ok_or(ThinClientError::MissingPkiDocument)
    }

    /// Returns the most recent PKI consensus document the daemon has
    /// forwarded to this thin client.
    ///
    /// The document is a CBOR map describing the current mixnet topology,
    /// the set of available services, and per-node public-key material.
    /// Useful inputs include the PKI epoch, the list of mix nodes, the list
    /// of service providers, and the `ReplicaDescriptor` entries consulted
    /// by Pigeonhole.
    ///
    /// # Errors
    ///
    /// * `ThinClientError::MissingPkiDocument` — the daemon has not yet
    ///   forwarded a PKI document (most commonly on a freshly-connected
    ///   client, before the first `NewDocumentEvent` has arrived).
    pub async fn pki_document(&self) -> Result<BTreeMap<Value, Value>, ThinClientError> {
        self.pki_doc.read().await.clone().ok_or(ThinClientError::MissingPkiDocument)
    }

    /// Returns the cert.Certificate-wrapped signed PKI document for the
    /// requested epoch, with every directory authority signature intact.
    ///
    /// The thin client receives the stripped PKI document by default
    /// (forwarded by the daemon through `NewPKIDocumentEvent`, and
    /// surfaced via [`pki_document`](Self::pki_document)); the daemon
    /// nils the signature map before forwarding it. Use this method
    /// when the caller wishes to verify the directory authority
    /// signatures itself: the returned payload may be deserialized and
    /// verified with the katzenpost `core/pki.FromPayload` routine
    /// against the authorities listed in `client.toml`.
    ///
    /// # Arguments
    ///
    /// * `epoch` — the epoch for which the signed PKI document should
    ///   be returned. Pass `0` to request the document the daemon
    ///   believes is current.
    ///
    /// # Returns
    ///
    /// `(payload, epoch)` where `payload` is the cert.Certificate-
    /// wrapped signed PKI document and `epoch` is the epoch of the
    /// returned document. When `0` was passed in, `epoch` echoes the
    /// epoch the daemon resolved to.
    ///
    /// # Errors
    ///
    /// * `ThinClientError::Other` — the daemon has no cached document
    ///   for the requested epoch, or any other non-zero error code is
    ///   returned. The diagnostic string includes the requested epoch.
    pub async fn get_pki_document_raw(&self, epoch: u64) -> Result<(Vec<u8>, u64), ThinClientError> {
        let query_id = Self::new_query_id();

        let request_inner = GetPKIDocumentRequest {
            query_id: query_id.clone(),
            epoch,
        };

        let request_value = serde_cbor::value::to_value(&request_inner)
            .map_err(ThinClientError::CborError)?;

        let mut request = BTreeMap::new();
        request.insert(Value::Text("get_pki_document".to_string()), request_value);

        let reply_map = self.send_and_wait_direct(query_id, request).await?;

        let reply: GetPKIDocumentReply = serde_cbor::value::from_value(Value::Map(reply_map))
            .map_err(ThinClientError::CborError)?;

        if reply.error_code != 0 {
            return Err(ThinClientError::Other(format!(
                "get_pki_document_raw failed for epoch {}: error code {}",
                epoch, reply.error_code
            )));
        }

        Ok((reply.payload, reply.epoch))
    }

    /// Return the directory authority descriptors the client daemon is
    /// configured with.
    ///
    /// A thin client holds only its dial transport configuration and never
    /// sees the daemon's voting authority peer list. This surfaces it, so a
    /// caller may, for instance, map a PKI document's signature fingerprints
    /// (the keys of its signature map) to authority identifiers via each
    /// descriptor's `identity_key_hash`.
    ///
    /// # Errors
    ///
    /// * `ThinClientError::Other` — the daemon has no voting authority peers
    ///   configured, or any other non-zero error code is returned.
    pub async fn get_directory_authorities(
        &self,
    ) -> Result<Vec<DirectoryAuthority>, ThinClientError> {
        let query_id = Self::new_query_id();

        let request_inner = GetDirectoryAuthoritiesRequest {
            query_id: query_id.clone(),
        };

        let request_value = serde_cbor::value::to_value(&request_inner)
            .map_err(ThinClientError::CborError)?;

        let mut request = BTreeMap::new();
        request.insert(
            Value::Text("get_directory_authorities".to_string()),
            request_value,
        );

        let reply_map = self.send_and_wait_direct(query_id, request).await?;

        let reply: GetDirectoryAuthoritiesReply =
            serde_cbor::value::from_value(Value::Map(reply_map))
                .map_err(ThinClientError::CborError)?;

        if reply.error_code != 0 {
            return Err(ThinClientError::Other(format!(
                "get_directory_authorities failed: error code {}",
                reply.error_code
            )));
        }

        Ok(reply.authorities)
    }

    /// Returns the pigeonhole geometry the daemon supplied during the
    /// connection handshake. This geometry defines the payload sizes and
    /// envelope formats for the pigeonhole protocol.
    ///
    /// Panics if called before the daemon's first ConnectionStatusEvent
    /// has been processed, or if the daemon did not supply the geometry
    /// (an incompatible daemon).
    pub fn pigeonhole_geometry(&self) -> PigeonholeGeometry {
        self.pigeonhole_geometry
            .read()
            .unwrap()
            .clone()
            .expect("pigeonhole geometry not yet received from daemon (incompatible daemon, or called before connect)")
    }

    /// Returns the Sphinx geometry the daemon supplied during the
    /// connection handshake. Same panic semantics as
    /// [`Self::pigeonhole_geometry`].
    pub fn sphinx_geometry(&self) -> Geometry {
        self.sphinx_geometry
            .read()
            .unwrap()
            .clone()
            .expect("sphinx geometry not yet received from daemon (incompatible daemon, or called before connect)")
    }

    /// Returns every instance of the named service advertised in the
    /// current PKI document.
    ///
    /// Multiple mix nodes may advertise the same service name; this method
    /// returns all of them, in the order `find_services` discovers them.
    /// For the common case where any one instance will do, prefer
    /// `get_service`, which picks one at random for load balancing.
    ///
    /// # Arguments
    ///
    /// * `capability` — the service capability to look up (e.g. `"echo"`,
    ///   `"courier"`).
    ///
    /// # Errors
    ///
    /// * `ThinClientError::MissingPkiDocument` — no PKI document is yet
    ///   available; see `pki_document`.
    /// * `ThinClientError::ServiceNotFound` — no node in the current
    ///   consensus advertises `capability`.
    pub async fn get_services(&self, capability: &str) -> Result<Vec<ServiceDescriptor>, ThinClientError> {
        let doc = self.pki_doc.read().await.clone().ok_or(ThinClientError::MissingPkiDocument)?;
        let services = find_services(capability, &doc);
        if services.is_empty() {
            return Err(ThinClientError::ServiceNotFound);
        }
        Ok(services)
    }

    /// Returns a randomly selected instance of the named service from the
    /// current PKI document.
    ///
    /// This is a convenience wrapper around `get_services` that draws one
    /// instance uniformly at random, providing automatic load balancing
    /// across the available instances. To see every advertised instance,
    /// use `get_services`.
    ///
    /// # Arguments
    ///
    /// * `service_name` — the service capability to look up (e.g.
    ///   `"echo"`, `"courier"`).
    ///
    /// # Errors
    ///
    /// * `ThinClientError::MissingPkiDocument` — no PKI document is yet
    ///   available; see `pki_document`.
    /// * `ThinClientError::ServiceNotFound` — no node in the current
    ///   consensus advertises `service_name`.
    pub async fn get_service(&self, service_name: &str) -> Result<ServiceDescriptor, ThinClientError> {
        let mut services = self.get_services(service_name).await?;
        let idx = rand::thread_rng().gen_range(0..services.len());
        Ok(services.swap_remove(idx))
    }

    pub(crate) async fn recv(&self) -> Result<BTreeMap<Value, Value>, ThinClientError> {
        let mut length_prefix = [0; 4];
        {
                let mut read_half = self.read_half.lock().await;
                match &mut *read_half {
            ReadHalf::Tcp(rh) => rh.read_exact(&mut length_prefix).await.map_err(ThinClientError::IoError)?,
            ReadHalf::Unix(rh) => rh.read_exact(&mut length_prefix).await.map_err(ThinClientError::IoError)?,
                };
        }
        let message_length = u32::from_be_bytes(length_prefix) as usize;
        if message_length > MAX_MESSAGE_SIZE {
            return Err(ThinClientError::Other(format!(
                "daemon response frame too large: {} bytes (max {})",
                message_length, MAX_MESSAGE_SIZE
            )));
        }
        let mut buffer = vec![0; message_length];
        {
                let mut read_half = self.read_half.lock().await;
                match &mut *read_half {
            ReadHalf::Tcp(rh) => rh.read_exact(&mut buffer).await.map_err(ThinClientError::IoError)?,
            ReadHalf::Unix(rh) => rh.read_exact(&mut buffer).await.map_err(ThinClientError::IoError)?,
                };
        }
        let response: BTreeMap<Value, Value> = match from_slice(&buffer) {
                Ok(parsed) => {
            parsed
                }
                Err(err) => {
            error!("❌ Failed to parse CBOR: {:?}", err);
            return Err(ThinClientError::CborError(err));
                }
        };
        Ok(response)
    }

    async fn parse_status(&self, event: &BTreeMap<Value, Value>) {
        let is_connected = event.get(&Value::Text("is_connected".to_string()))
            .and_then(|v| match v {
                Value::Bool(b) => Some(*b),
                _ => None,
            })
            .unwrap_or(false);

        // Update connection state
        self.is_connected.store(is_connected, Ordering::Relaxed);

        // Extract and store instance token if present
        if let Some(Value::Bytes(token)) = event.get(&Value::Text("instance_token".to_string())) {
            let mut t = self.daemon_instance_token.write().await;
            *t = token.clone();
        }

        // The daemon supplies the geometries here rather than the thin
        // client carrying them in its config file. A daemon that omits
        // them is incompatible.
        match event.get(&Value::Text("sphinx_geometry".to_string())) {
            Some(v) => match serde_cbor::value::from_value::<Geometry>(v.clone()) {
                Ok(g) => *self.sphinx_geometry.write().unwrap() = Some(g),
                Err(e) => error!("Failed to decode sphinx_geometry from daemon: {:?}", e),
            },
            None => error!("Daemon did not supply sphinx_geometry in its ConnectionStatusEvent (incompatible daemon)"),
        }
        match event.get(&Value::Text("pigeonhole_geometry".to_string())) {
            Some(v) => match serde_cbor::value::from_value::<PigeonholeGeometry>(v.clone()) {
                Ok(g) => *self.pigeonhole_geometry.write().unwrap() = Some(g),
                Err(e) => error!("Failed to decode pigeonhole_geometry from daemon: {:?}", e),
            },
            None => error!("Daemon did not supply pigeonhole_geometry in its ConnectionStatusEvent (incompatible daemon)"),
        }

        if is_connected {
            debug!("Daemon is connected to mixnet - full functionality available.");
        } else {
            debug!("Daemon is not connected to mixnet - entering offline mode (channel operations will work).");
        }
    }

    async fn parse_pki_doc(&self, event: &BTreeMap<Value, Value>) {
        if let Some(Value::Bytes(payload)) = event.get(&Value::Text("payload".to_string())) {
            match serde_cbor::from_slice::<BTreeMap<Value, Value>>(payload) {
                Ok(raw_pki_doc) => {
                    self.update_pki_document(raw_pki_doc).await;
                    debug!("✅ PKI document successfully parsed.");
                }
                Err(err) => {
                    error!("❌ Failed to parse PKI document: {:?}", err);
                }
            }
        } else {
            error!("❌ Missing 'payload' field in PKI document event.");
        }
    }

    async fn handle_response(&self, response: BTreeMap<Value, Value>) {
        if response.is_empty() {
            error!("Received an empty response, ignoring");
            return;
        }

        if let Some(Value::Map(_)) = response.get(&Value::Text("shutdown_event".to_string())) {
            debug!("Received ShutdownEvent from daemon");
            self.received_shutdown.store(true, Ordering::Relaxed);
            return;
        }

        if let Some(Value::Map(event)) = response.get(&Value::Text("connection_status_event".to_string())) {
            debug!("Connection status event received.");
            self.parse_status(event).await;
            if let Some(cb) = self.config.on_connection_status.as_ref() {
                cb(event);
            }
            return;
        }

        if let Some(Value::Map(event)) = response.get(&Value::Text("new_pki_document_event".to_string())) {
            debug!("New PKI document event received.");
            self.parse_pki_doc(event).await;
            if let Some(cb) = self.config.on_new_pki_document.as_ref() {
                cb(event);
            }
            return;
        }

        if let Some(Value::Map(event)) = response.get(&Value::Text("message_sent_event".to_string())) {
            debug!("Message sent event received.");
            if let Some(cb) = self.config.on_message_sent.as_ref() {
                cb(event);
            }
            return;
        }

        if let Some(Value::Map(event)) = response.get(&Value::Text("message_reply_event".to_string())) {
            debug!("Message reply event received.");
            if let Some(cb) = self.config.on_message_reply.as_ref() {
                cb(event);
            }
            return;
        }

        // Route replies to pending requests based on query_id (like Python implementation)
        // This handles *_reply messages with query_id fields. The first
        // reply for a query id completes the request; a duplicate, as a
        // request sent again after a reconnect can produce, is dropped.
        for (key, value) in response.iter() {
            if let Value::Text(reply_type) = key
                && reply_type.ends_with("_reply") {
                    if let Value::Map(reply_map) = value
                        && let Some(Value::Bytes(query_id)) = reply_map.get(&Value::Text("query_id".to_string())) {
                            let entry = self.pending.lock().unwrap().remove(query_id);
                            if let Some(entry) = entry {
                                debug!("Routing {} to waiting caller", reply_type);
                                let _ = entry.reply.send(Ok(reply_map.clone()));
                                return;
                            }
                        }
                    debug!("Unrouted reply: {}", reply_type);
                }
        }

        debug!("Unhandled response (no matching query_id listener): {:?}", response.keys().collect::<Vec<_>>());
    }

    /// Read messages from the daemon until disconnect or shutdown.
    /// Returns (Option<error_string>, is_graceful).
    /// If the returned Option is None, shutdown was requested.
    async fn read_until_disconnect(&self) -> (Option<String>, bool) {
        while !self.shutdown.load(Ordering::Relaxed) {
            match self.recv().await {
                Ok(response) => {
                    // Send all responses to event sink for distribution
                    if self.event_sink.send(response.clone()).is_err() {
                        debug!("Event sink channel closed, stopping read loop");
                        return (None, false);
                    }
                    self.handle_response(response).await;
                }
                Err(_) if self.shutdown.load(Ordering::Relaxed) => {
                    return (None, false);
                }
                Err(err) => {
                    let graceful = self.received_shutdown.load(Ordering::Relaxed);
                    return (Some(format!("{}", err)), graceful);
                }
            }
        }
        (None, false)
    }

    /// Create a new socket connection, replace the read half, and return
    /// the write half. The write half is made available to callers only
    /// once the handshake is done (see `install_connection`).
    async fn dial(&self) -> Result<WriteHalf, String> {
        let (read_half, write_half) = self
            .config
            .dial
            .dial()
            .await
            .map_err(|e| format!("{}", e))?;
        *self.read_half.lock().await = read_half;
        Ok(write_half)
    }

    /// Send SessionToken to the daemon and read SessionTokenReply. Writes
    /// to `write_half` when given (a reconnect, before the connection is
    /// installed), else through `send_cbor_request`. Returns whether the
    /// daemon resumed this client's session.
    async fn send_session_token(&self, write_half: Option<&mut WriteHalf>) -> Result<bool, String> {
        let mut inner = BTreeMap::new();
        inner.insert(
            Value::Text("client_instance_token".to_string()),
            Value::Bytes(self.instance_token.to_vec()),
        );
        let mut request = BTreeMap::new();
        request.insert(
            Value::Text("session_token".to_string()),
            Value::Map(inner),
        );
        match write_half {
            Some(wh) => {
                let frame = encode_frame(request).map_err(|e| format!("{}", e))?;
                wh.write_all(&frame).await.map_err(|e| format!("{}", e))?;
            }
            None => self.send_cbor_request(request).await.map_err(|e| format!("{}", e))?,
        }

        let response = self.recv_until("session_token_reply").await?;
        let mut resumed = false;
        if let Some(Value::Map(reply)) = response.get(&Value::Text("session_token_reply".to_string())) {
            resumed = reply.get(&Value::Text("resumed".to_string()))
                .and_then(|v| if let Value::Bool(b) = v { Some(*b) } else { None })
                .unwrap_or(false);
            debug!("Session token reply: resumed={}", resumed);
        }
        Ok(resumed)
    }

    /// Read until the daemon sends the message named by key. The daemon
    /// pushes events, a new PKI document above all, whenever it has them, so
    /// a message that is not the one being waited for is dispatched and
    /// skipped rather than failing the handshake.
    async fn recv_until(&self, key: &str) -> Result<BTreeMap<Value, Value>, String> {
        for _ in 0..MAX_HANDSHAKE_MESSAGES {
            let response = self.recv().await.map_err(|e| format!("{}", e))?;
            let _ = self.event_sink.send(response.clone());
            self.handle_response(response.clone()).await;
            if response.contains_key(&Value::Text(key.to_string())) {
                return Ok(response);
            }
        }
        Err(format!(
            "daemon sent no {} in the first {} handshake messages",
            key, MAX_HANDSHAKE_MESSAGES
        ))
    }

    /// Attempt to reconnect to the daemon with exponential backoff.
    /// Returns the new connection's write half and whether the daemon
    /// resumed this client's session, or None if shutdown was requested.
    async fn reconnect(&self) -> Option<(WriteHalf, bool)> {
        let mut delay = std::time::Duration::from_secs(1);
        let max_delay = std::time::Duration::from_secs(60);

        loop {
            if self.shutdown.load(Ordering::Relaxed) {
                return None;
            }

            tokio::time::sleep(delay).await;
            if self.shutdown.load(Ordering::Relaxed) {
                return None;
            }

            debug!("Attempting to reconnect to daemon via {:?}", self.config.dial);
            let mut write_half = match self.dial().await {
                Ok(write_half) => write_half,
                Err(e) => {
                    error!("Reconnect failed: {}", e);
                    delay = std::cmp::min(delay * 2, max_delay);
                    continue;
                }
            };

            // Handshake: ConnectionStatusEvent then NewPKIDocumentEvent
            if let Err(e) = self.recv_until("connection_status_event").await {
                error!("Reconnect handshake failed (ConnectionStatusEvent): {}", e);
                delay = std::cmp::min(delay * 2, max_delay);
                continue;
            }
            if let Err(e) = self.recv_until("new_pki_document_event").await {
                error!("Reconnect handshake failed (NewPKIDocumentEvent): {}", e);
                delay = std::cmp::min(delay * 2, max_delay);
                continue;
            }

            let resumed = match self.send_session_token(Some(&mut write_half)).await {
                Ok(resumed) => resumed,
                Err(e) => {
                    error!("Reconnect handshake failed (SessionToken): {}", e);
                    delay = std::cmp::min(delay * 2, max_delay);
                    continue;
                }
            };

            debug!("Reconnected to daemon (connected={}, resumed={})", self.is_connected(), resumed);
            return Some((write_half, resumed));
        }
    }

    /// Makes a reconnected, handshaken connection available to callers.
    ///
    /// Every pending request that was not cancelled is first sent again
    /// with its original bytes, whether or not the daemon instance changed
    /// or the session was resumed: a request written into a socket that
    /// failed may never have been read, and a reply the daemon wrote as
    /// the old connection closed may have been lost. The first reply for a
    /// query id completes the request and a duplicate is dropped. This is
    /// the replay-after-every-reconnect contract of the Python client.
    ///
    /// When the session was not resumed no daemon holds this client's
    /// operations any more, so a cancelled operation can never be
    /// answered; it ends with `StartResendingCancelled` here.
    ///
    /// The replayed frames are queued on the new writer before it is
    /// installed, so a caller's request is written after them, never before
    /// the session token.
    fn install_connection(&self, write_half: WriteHalf, resumed: bool) {
        let mut slot = self.writer.lock().unwrap();
        let frames = {
            let mut pending = self.pending.lock().unwrap();
            if !resumed {
                let cancelled: Vec<Vec<u8>> = pending
                    .iter()
                    .filter(|(_, p)| p.cancelled)
                    .map(|(query_id, _)| query_id.clone())
                    .collect();
                for query_id in cancelled {
                    if let Some(entry) = pending.remove(&query_id) {
                        let _ = entry.reply.send(Err(ThinClientError::StartResendingCancelled));
                    }
                }
            }
            pending
                .values()
                .filter(|p| !p.cancelled)
                .map(|p| p.frame.clone())
                .collect::<Vec<_>>()
        };
        debug!("Replaying {} pending request(s) after reconnect (resumed={})", frames.len(), resumed);
        let writer = ConnWriter::spawn(write_half);
        for frame in frames {
            let _ = writer.jobs.send(WriteJob { frame, done: None });
        }
        *slot = Some(writer);
    }

    /// Takes the current connection's writer, if any, and stops it. Frames
    /// still queued are dropped (a pending request among them is sent again
    /// after a reconnect), and dropping the write half closes our side.
    async fn close_writer(&self) {
        let writer = self.writer.lock().unwrap().take();
        if let Some(writer) = writer {
            writer.task.abort();
            let _ = writer.task.await;
        }
    }

    /// Queues a frame on the current connection's writer.
    fn queue_frame(&self, frame: Vec<u8>, done: Option<oneshot::Sender<std::io::Result<()>>>) -> Result<(), ThinClientError> {
        let slot = self.writer.lock().unwrap();
        let Some(writer) = slot.as_ref() else {
            return Err(self.no_connection_error());
        };
        writer.jobs.send(WriteJob { frame, done }).map_err(|_| not_connected())
    }

    /// The error for a call made without a connection: `Shutdown` once the
    /// client is stopping, else a `NotConnected` I/O error.
    fn no_connection_error(&self) -> ThinClientError {
        if self.shutdown.load(Ordering::Relaxed) {
            ThinClientError::Shutdown
        } else {
            not_connected()
        }
    }

    async fn worker_loop(&self) {
        debug!("Worker loop started");

        // Initial handshake: read ConnectionStatusEvent, NewPKIDocumentEvent,
        // then send SessionToken and read SessionTokenReply.
        if let Err(e) = self.recv_until("connection_status_event").await {
            error!("Initial handshake failed (ConnectionStatusEvent): {}", e);
            return;
        }
        if let Err(e) = self.recv_until("new_pki_document_event").await {
            error!("Initial handshake failed (NewPKIDocumentEvent): {}", e);
            return;
        }
        if let Err(e) = self.send_session_token(None).await {
            error!("Initial handshake failed (SessionToken): {}", e);
            return;
        }

        loop {
            // Reset the shutdown-event flag for this connection
            self.received_shutdown.store(false, Ordering::Relaxed);

            let (disconnect_err, graceful) = self.read_until_disconnect().await;

            // If None, shutdown was requested -- exit cleanly
            if disconnect_err.is_none() {
                debug!("Worker loop exiting due to shutdown.");
                break;
            }

            let err_msg = disconnect_err.unwrap();
            debug!("Disconnected from daemon (graceful={}): {}", graceful, err_msg);

            // Callers fail fast while there is no connection; requests
            // already pending stay pending and are sent again below.
            self.close_writer().await;

            let prev_token = self.daemon_instance_token.read().await.clone();

            // Invoke on_daemon_disconnected callback
            if let Some(cb) = self.config.on_daemon_disconnected.as_ref() {
                cb(graceful, Some(err_msg));
            }

            // Attempt reconnect with backoff
            let Some((write_half, resumed)) = self.reconnect().await else {
                debug!("Worker loop exiting due to shutdown during reconnect.");
                break;
            };

            let new_instance = *self.daemon_instance_token.read().await != prev_token;
            debug!("Reconnected (new daemon instance={}, resumed={})", new_instance, resumed);
            self.install_connection(write_half, resumed);
        }

        debug!("Worker loop exited.");
    }

    /// Event sink worker that distributes events to multiple drain channels
    /// This mirrors the Go implementation's eventSinkWorker
    async fn event_sink_worker(
        &self,
        mut event_sink_rx: mpsc::UnboundedReceiver<BTreeMap<Value, Value>>,
        mut drain_add_rx: mpsc::UnboundedReceiver<mpsc::UnboundedSender<BTreeMap<Value, Value>>>,
        mut drain_remove_rx: mpsc::UnboundedReceiver<mpsc::UnboundedSender<BTreeMap<Value, Value>>>,
    ) {
        debug!("Event sink worker started");
        let mut drains: HashMap<usize, mpsc::UnboundedSender<BTreeMap<Value, Value>>> = HashMap::new();
        let mut next_id = 0usize;

        loop {
            tokio::select! {
                // Handle shutdown
                _ = async { while !self.shutdown.load(Ordering::Relaxed) { tokio::time::sleep(std::time::Duration::from_millis(100)).await; } } => {
                    debug!("Event sink worker shutting down");
                    break;
                }

                // Add new drain channel
                Some(drain) = drain_add_rx.recv() => {
                    drains.insert(next_id, drain);
                    next_id += 1;
                    debug!("Added new drain channel, total drains: {}", drains.len());
                }

                // Remove drain channel when EventSinkReceiver is dropped
                Some(drain_to_remove) = drain_remove_rx.recv() => {
                    drains.retain(|_, drain| !std::ptr::addr_eq(drain, &drain_to_remove));
                    debug!("Removed drain channel, total drains: {}", drains.len());
                }

                // Distribute events to all drain channels
                Some(event) = event_sink_rx.recv() => {
                    let mut bad_drains = Vec::new();

                    for (id, drain) in &drains {
                        if drain.send(event.clone()).is_err() {
                            // Channel is closed, mark for removal
                            bad_drains.push(*id);
                        }
                    }

                    // Remove closed channels
                    for id in bad_drains {
                        drains.remove(&id);
                    }
                }
            }
        }
        debug!("Event sink worker exited.");
    }

    /// Writes a request that expects no reply and waits until it has been
    /// written. If the future is dropped first, the frame is still written
    /// whole by the connection's writer.
    pub(crate) async fn send_cbor_request(&self, request: BTreeMap<Value, Value>) -> Result<(), ThinClientError> {
        let frame = encode_frame(request)?;
        let (done, written) = oneshot::channel();
        self.queue_frame(frame, Some(done))?;
        match written.await {
            Ok(result) => result?,
            // The writer stopped before reaching the frame: the connection
            // was lost, or the client stopped, and the frame was not written.
            Err(_) => return Err(self.no_connection_error()),
        }

        debug!("✅ Request sent successfully.");
        Ok(())
    }

    /// Send a CBOR request and wait for a reply with the matching query_id.
    /// This uses direct response routing via query_id (like Python's _send_and_wait).
    ///
    /// Without a connection the request is not sent and the call fails
    /// with a `NotConnected` I/O error. Once sent, the request stays
    /// pending until its reply arrives: if the connection fails first it
    /// is sent again after the reconnect.
    pub(crate) async fn send_and_wait_direct(&self, query_id: Vec<u8>, request: BTreeMap<Value, Value>) -> Result<BTreeMap<Value, Value>, ThinClientError> {
        self.send_and_wait(query_id, request, None, false).await
    }

    /// Like `send_and_wait_direct`, for a StartResending* operation that a
    /// cancellation names by `resend_key`.
    pub(crate) async fn send_and_wait_resend(&self, query_id: Vec<u8>, request: BTreeMap<Value, Value>, resend_key: Vec<u8>) -> Result<BTreeMap<Value, Value>, ThinClientError> {
        self.send_and_wait(query_id, request, Some(resend_key), false).await
    }

    /// Sends a cancellation of the StartResending* operations named by
    /// `resend_key` and waits for the daemon to acknowledge it.
    ///
    /// The operations are marked cancelled first, so they are never sent
    /// again after a reconnect. Unlike other requests, a cancellation made
    /// while there is no connection is kept and sent once the client has
    /// reconnected, because the daemon may still hold the operation. The
    /// daemon answers a cancelled operation before it acknowledges the
    /// cancellation, so an operation still waiting after the
    /// acknowledgement lost that answer, and `finish_cancelled` ends it.
    ///
    /// Returns the acknowledgement and the query ids of the operations it
    /// cancelled.
    pub(crate) async fn send_and_wait_cancel(&self, query_id: Vec<u8>, request: BTreeMap<Value, Value>, resend_key: &[u8]) -> Result<(BTreeMap<Value, Value>, Vec<Vec<u8>>), ThinClientError> {
        let cancelled: Vec<Vec<u8>> = {
            let mut pending = self.pending.lock().unwrap();
            pending
                .iter_mut()
                .filter(|(_, p)| p.resend_key.as_deref() == Some(resend_key))
                .map(|(original, p)| {
                    p.cancelled = true;
                    original.clone()
                })
                .collect()
        };
        let reply = self.send_and_wait(query_id, request, None, true).await?;
        Ok((reply, cancelled))
    }

    /// Whether a connection is installed for callers to write to.
    #[cfg(test)]
    pub(crate) fn has_connection(&self) -> bool {
        self.writer.lock().unwrap().is_some()
    }

    /// The number of requests waiting for a reply.
    #[cfg(test)]
    pub(crate) fn pending_count(&self) -> usize {
        self.pending.lock().unwrap().len()
    }

    /// Ends operations whose cancellation the daemon acknowledged but which
    /// are still waiting, with `StartResendingCancelled`.
    pub(crate) fn finish_cancelled(&self, cancelled: &[Vec<u8>]) {
        let mut pending = self.pending.lock().unwrap();
        for query_id in cancelled {
            if let Some(entry) = pending.remove(query_id) {
                let _ = entry.reply.send(Err(ThinClientError::StartResendingCancelled));
            }
        }
    }

    async fn send_and_wait(&self, query_id: Vec<u8>, request: BTreeMap<Value, Value>, resend_key: Option<Vec<u8>>, send_when_connected: bool) -> Result<BTreeMap<Value, Value>, ThinClientError> {
        let frame = encode_frame(request)?;
        let (tx, rx) = oneshot::channel();

        // Register BEFORE sending the request (like Python), and register
        // and queue under the writer lock: a reconnect queues pending
        // requests again under the same lock, so it either sees this request
        // or installs the writer this request is then queued on.
        {
            let slot = self.writer.lock().unwrap();
            // Checked under the writer lock, which shutdown takes before it
            // ends pending calls, so a call either is ended or never waits.
            if self.shutdown.load(Ordering::Relaxed) {
                return Err(ThinClientError::Shutdown);
            }
            if slot.is_none() && !send_when_connected {
                return Err(not_connected());
            }
            self.pending.lock().unwrap().insert(query_id.clone(), PendingRequest {
                reply: tx,
                frame: frame.clone(),
                resend_key,
                cancelled: false,
            });
            // If the writer has stopped, the connection is broken; the
            // request stays pending and is sent again after the reconnect.
            if let Some(writer) = slot.as_ref() {
                let _ = writer.jobs.send(WriteJob { frame, done: None });
            }
        }
        // From here until it returns, dropping this future detaches the call.
        let _detach = DetachOnDrop { pending: &self.pending, query_id: &query_id };

        debug!("send_and_wait: waiting for reply with query_id {:?}", &query_id[..std::cmp::min(8, query_id.len())]);

        // Wait for the reply (no timeout - block forever like Go/Python)
        match rx.await {
            Ok(result) => result,
            Err(_) => Err(ThinClientError::Other("Response channel closed without reply".to_string())),
        }
    }

    /// Sends a message encapsulated in a Sphinx packet without any SURB.
    /// No reply will be possible. This method requires mixnet connectivity.
    pub async fn send_message_without_reply(
	&self,
	payload: &[u8],
	dest_node: Vec<u8>,
	dest_queue: Vec<u8>
    ) -> Result<(), ThinClientError> {
        // Check if we're in offline mode
        if !self.is_connected() {
            return Err(ThinClientError::OfflineMode("cannot send message in offline mode - daemon not connected to mixnet".to_string()));
        }
        // Create the SendMessage structure
        let mut send_message = BTreeMap::new();
        send_message.insert(Value::Text("id".to_string()), Value::Null); // No ID for fire-and-forget messages
        send_message.insert(Value::Text("with_surb".to_string()), Value::Bool(false));
        send_message.insert(Value::Text("surbid".to_string()), Value::Null); // No SURB ID for fire-and-forget messages
        send_message.insert(Value::Text("destination_id_hash".to_string()), Value::Bytes(dest_node));
        send_message.insert(Value::Text("recipient_queue_id".to_string()), Value::Bytes(dest_queue));
        send_message.insert(Value::Text("payload".to_string()), Value::Bytes(payload.to_vec()));

        // Wrap in the new Request structure
        let mut request = BTreeMap::new();
        request.insert(Value::Text("send_message".to_string()), Value::Map(send_message));

        self.send_cbor_request(request).await
    }

    /// This method takes a message payload, a destination node,
    /// destination queue ID and a SURB ID and sends a message along
    /// with a SURB so that you can later receive the reply along with
    /// the SURBID you choose.  This method of sending messages should
    /// be considered to be asynchronous because it does NOT actually
    /// wait until the client daemon sends the message. Nor does it
    /// wait for a reply. The only blocking aspect to it's behavior is
    /// merely blocking until the client daemon receives our request
    /// to send a message. This method requires mixnet connectivity.
    pub async fn send_message(
	&self,
	surb_id: Vec<u8>,
	payload: &[u8],
	dest_node: Vec<u8>,
	dest_queue: Vec<u8>
    ) -> Result<(), ThinClientError> {
        // Check if we're in offline mode
        if !self.is_connected() {
            return Err(ThinClientError::OfflineMode("cannot send message in offline mode - daemon not connected to mixnet".to_string()));
        }
        // Create the SendMessage structure
        let mut send_message = BTreeMap::new();
        send_message.insert(Value::Text("id".to_string()), Value::Null); // No ID for regular messages
        send_message.insert(Value::Text("with_surb".to_string()), Value::Bool(true));
        send_message.insert(Value::Text("surbid".to_string()), Value::Bytes(surb_id));
        send_message.insert(Value::Text("destination_id_hash".to_string()), Value::Bytes(dest_node));
        send_message.insert(Value::Text("recipient_queue_id".to_string()), Value::Bytes(dest_queue));
        send_message.insert(Value::Text("payload".to_string()), Value::Bytes(payload.to_vec()));

        // Wrap in the new Request structure
        let mut request = BTreeMap::new();
        request.insert(Value::Text("send_message".to_string()), Value::Map(send_message));

        self.send_cbor_request(request).await
    }

    /// Send a message and block until a reply is received or timeout.
    ///
    /// This method provides a synchronous request-response pattern by
    /// automatically generating a SURB ID, sending the message, and
    /// waiting for the reply. It blocks until either a reply is received
    /// or the timeout expires.
    pub async fn blocking_send_message(
	&self,
	payload: &[u8],
	dest_node: Vec<u8>,
	dest_queue: Vec<u8>,
	timeout: std::time::Duration,
    ) -> Result<Vec<u8>, ThinClientError> {
        if !self.is_connected() {
            return Err(ThinClientError::OfflineMode("cannot send message in offline mode - daemon not connected to mixnet".to_string()));
        }

        let surb_id = Self::new_surb_id();
        let mut event_sink = self.event_sink();

        self.send_message(surb_id.clone(), payload, dest_node, dest_queue).await?;

        let result = tokio::time::timeout(timeout, async {
            loop {
                match event_sink.recv().await {
                    Some(event) => {
                        if let Some(Value::Map(reply)) = event.get(&Value::Text("message_reply_event".to_string()))
                            && let Some(Value::Bytes(reply_surb_id)) = reply.get(&Value::Text("surbid".to_string()))
                                && *reply_surb_id == surb_id
                                    && let Some(Value::Bytes(payload)) = reply.get(&Value::Text("payload".to_string())) {
                                        return Ok(payload.clone());
                                    }
                        // Not our reply, keep waiting
                    }
                    None if self.shutdown.load(Ordering::Relaxed) => {
                        return Err(ThinClientError::Shutdown);
                    }
                    None => {
                        return Err(ThinClientError::OfflineMode("event sink closed".to_string()));
                    }
                }
            }
        }).await;

        match result {
            Ok(inner) => inner,
            Err(_) => Err(ThinClientError::Timeout("blocking_send_message timed out waiting for reply".to_string())),
        }
    }

}

/// Encode a request as one wire frame: a 4-byte big-endian length prefix
/// followed by the CBOR body.
fn encode_frame(request: BTreeMap<Value, Value>) -> Result<Vec<u8>, ThinClientError> {
    let body = serde_cbor::to_vec(&Value::Map(request))?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_cbor::Value;
    use std::collections::BTreeMap;

    /// doc_epoch reads the PascalCase `Epoch` field the daemon serialises.
    #[test]
    fn test_doc_epoch_reads_epoch_field() {
        let mut doc = BTreeMap::new();
        doc.insert(Value::Text("Epoch".to_string()), Value::Integer(42));
        assert_eq!(doc_epoch(&doc), Some(42));

        let empty: BTreeMap<Value, Value> = BTreeMap::new();
        assert_eq!(doc_epoch(&empty), None);
    }

    /// cache_pki_doc retains only the most recent epochs and evicts the
    /// rest, so the cache cannot grow without bound.
    #[test]
    fn test_cache_pki_doc_evicts_old_epochs() {
        let mut cache: BTreeMap<u64, BTreeMap<Value, Value>> = BTreeMap::new();
        let newest = 19u64;
        for epoch in 0..=newest {
            let mut doc = BTreeMap::new();
            doc.insert(Value::Text("Epoch".to_string()), Value::Integer(epoch as i128));
            cache_pki_doc(&mut cache, epoch, doc);
        }

        // Mirrors Go/Python: every entry with epoch >= newest - MAX_CACHED_EPOCHS
        // is kept, so the cache never exceeds MAX_CACHED_EPOCHS + 1 entries.
        assert!(cache.len() as u64 <= MAX_CACHED_EPOCHS + 1);
        assert!(cache.contains_key(&newest));
        assert!(cache.contains_key(&(newest - MAX_CACHED_EPOCHS)));
        assert!(!cache.contains_key(&(newest - MAX_CACHED_EPOCHS - 1)));
        assert!(!cache.contains_key(&0));
    }

    /// Early epochs (below MAX_CACHED_EPOCHS) must not underflow the
    /// eviction boundary; the cache simply retains everything seen so far.
    #[test]
    fn test_cache_pki_doc_no_underflow_for_early_epochs() {
        let mut cache: BTreeMap<u64, BTreeMap<Value, Value>> = BTreeMap::new();
        for epoch in 0..3u64 {
            let mut doc = BTreeMap::new();
            doc.insert(Value::Text("Epoch".to_string()), Value::Integer(epoch as i128));
            cache_pki_doc(&mut cache, epoch, doc);
        }
        assert_eq!(cache.len(), 3);
        assert!(cache.contains_key(&0));
    }

    /// Eviction must anchor to the highest cached epoch, not the arriving
    /// epoch, so an out-of-order stale document cannot bypass eviction or
    /// let the cache exceed its window.
    #[test]
    fn test_cache_pki_doc_out_of_order_anchors_to_highest_epoch() {
        let mut cache: BTreeMap<u64, BTreeMap<Value, Value>> = BTreeMap::new();
        for epoch in 95..=100u64 {
            let mut doc = BTreeMap::new();
            doc.insert(Value::Text("Epoch".to_string()), Value::Integer(epoch as i128));
            cache_pki_doc(&mut cache, epoch, doc);
        }

        // A very old epoch arriving late must be evicted immediately against
        // newest=100 rather than computing oldest from 50.
        let mut stale = BTreeMap::new();
        stale.insert(Value::Text("Epoch".to_string()), Value::Integer(50));
        cache_pki_doc(&mut cache, 50, stale);

        assert!(cache.len() as u64 <= MAX_CACHED_EPOCHS + 1);
        assert!(!cache.contains_key(&50));
        assert!(cache.contains_key(&100));
        assert!(cache.contains_key(&(100 - MAX_CACHED_EPOCHS)));
    }

    /// An older PKI document must not replace the current document, while
    /// still being cached if it falls within the recent epoch window.
    #[test]
    fn test_apply_pki_update_rejects_older_current_doc() {
        let mut current = None;
        let mut cache = BTreeMap::new();

        let make_doc = |epoch: u64, tag: &str| {
            let mut doc = BTreeMap::new();
            doc.insert(Value::Text("Epoch".to_string()), Value::Integer(epoch as i128));
            doc.insert(Value::Text("Tag".to_string()), Value::Text(tag.to_string()));
            doc
        };

        assert!(apply_pki_update(&mut current, &mut cache, make_doc(100, "e100")));
        assert_eq!(doc_epoch(current.as_ref().unwrap()), Some(100));

        // Older epoch inside the cache window: cached, but does not roll back current.
        assert!(!apply_pki_update(&mut current, &mut cache, make_doc(98, "e98")));
        assert_eq!(doc_epoch(current.as_ref().unwrap()), Some(100));
        assert!(cache.contains_key(&98));

        // Same epoch refreshes current.
        assert!(apply_pki_update(&mut current, &mut cache, make_doc(100, "e100-v2")));
        assert_eq!(
            current.as_ref().unwrap().get(&Value::Text("Tag".to_string())),
            Some(&Value::Text("e100-v2".to_string()))
        );

        // Epoch-less document cannot replace a document with a known epoch.
        let mut no_epoch = BTreeMap::new();
        no_epoch.insert(Value::Text("Tag".to_string()), Value::Text("none".to_string()));
        assert!(!apply_pki_update(&mut current, &mut cache, no_epoch));
        assert_eq!(doc_epoch(current.as_ref().unwrap()), Some(100));

        // Newer epoch advances current.
        assert!(apply_pki_update(&mut current, &mut cache, make_doc(101, "e101")));
        assert_eq!(doc_epoch(current.as_ref().unwrap()), Some(101));
    }
}
