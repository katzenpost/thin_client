// SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

//! Connection lifecycle tests: a `ThinClient` is driven against a scripted
//! daemon on a local Unix socket, so cancellation, reconnect, interrupted
//! writes and shutdown can be exercised without a mixnet.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use blake2::{Blake2b, Digest, digest::consts::U32};
use serde_cbor::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use crate::transport::{DialConfig, UnixDialConfig};
use crate::{Config, ThinClient, ThinClientError};

/// Upper bound on any single step a test waits for.
const STEP: Duration = Duration::from_secs(10);

const TOKEN_A: [u8; 16] = [0xaa; 16];
const TOKEN_B: [u8; 16] = [0xbb; 16];

/// Error code the daemon puts in a StartResending* reply it cancelled.
const CANCELLED: u8 = 24;

/// A scripted daemon listening on a Unix socket.
struct MockDaemon {
    listener: UnixListener,
    path: PathBuf,
}

impl MockDaemon {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            "tc-mock-{}-{}.sock",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let mut path = std::env::temp_dir().join(&name);
        // Unix socket paths are limited to about 100 bytes.
        if path.as_os_str().len() > 100 {
            path = PathBuf::from("/tmp").join(&name);
        }
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind mock daemon socket");
        Self { listener, path }
    }

    fn config(&self) -> Config {
        Config {
            dial: DialConfig {
                unix: Some(UnixDialConfig {
                    address: self.path.to_string_lossy().into_owned(),
                }),
                tcp: None,
            },
            on_connection_status: None,
            on_new_pki_document: None,
            on_message_sent: None,
            on_message_reply: None,
            on_daemon_disconnected: None,
        }
    }

    async fn accept(&self) -> MockConn {
        let (stream, _) = tokio::time::timeout(STEP, self.listener.accept())
            .await
            .expect("client did not connect")
            .expect("accept");
        MockConn { stream }
    }
}

impl Drop for MockDaemon {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// One accepted thin client connection.
struct MockConn {
    stream: UnixStream,
}

impl MockConn {
    async fn send(&mut self, message: BTreeMap<Value, Value>) {
        let body = serde_cbor::to_vec(&Value::Map(message)).unwrap();
        let mut frame = (body.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&body);
        self.stream.write_all(&frame).await.expect("mock daemon write");
    }

    /// Reads one frame body.
    async fn recv_body(&mut self) -> Vec<u8> {
        tokio::time::timeout(STEP, async {
            let mut prefix = [0u8; 4];
            self.stream.read_exact(&mut prefix).await.expect("frame prefix");
            let mut body = vec![0u8; u32::from_be_bytes(prefix) as usize];
            self.stream.read_exact(&mut body).await.expect("frame body");
            body
        })
        .await
        .expect("no frame from client")
    }

    /// Reads one request and returns its kind and inner map.
    async fn next_request(&mut self) -> (String, BTreeMap<Value, Value>) {
        let body = self.recv_body().await;
        let outer: BTreeMap<Value, Value> = serde_cbor::from_slice(&body).expect("request is CBOR");
        assert_eq!(outer.len(), 1, "a request has exactly one key: {:?}", outer.keys());
        match outer.into_iter().next().unwrap() {
            (Value::Text(kind), Value::Map(inner)) => (kind, inner),
            other => panic!("unexpected request shape: {:?}", other),
        }
    }

    /// Reads one request and checks its kind.
    async fn expect_request(&mut self, kind: &str) -> BTreeMap<Value, Value> {
        let (got, inner) = self.next_request().await;
        assert_eq!(got, kind);
        inner
    }

    /// Plays the daemon's side of the handshake: ConnectionStatusEvent,
    /// NewPKIDocumentEvent, then SessionToken -> SessionTokenReply.
    async fn handshake(&mut self, mixnet_connected: bool, instance_token: [u8; 16], resumed: bool) {
        self.send(message("connection_status_event", vec![
            ("is_connected", Value::Bool(mixnet_connected)),
            ("instance_token", Value::Bytes(instance_token.to_vec())),
        ]))
        .await;
        let mut doc = BTreeMap::new();
        doc.insert(text("Epoch"), Value::Integer(1));
        let doc = serde_cbor::to_vec(&Value::Map(doc)).unwrap();
        self.send(message("new_pki_document_event", vec![("payload", Value::Bytes(doc))])).await;
        self.expect_request("session_token").await;
        self.send(message("session_token_reply", vec![
            ("app_id", Value::Bytes(vec![1; 16])),
            ("resumed", Value::Bool(resumed)),
        ]))
        .await;
    }

    /// Sends a `<kind>` reply carrying only a query id and an error code.
    async fn reply(&mut self, kind: &str, query_id: &[u8], error_code: u8) {
        self.send(message(kind, vec![
            ("query_id", Value::Bytes(query_id.to_vec())),
            ("error_code", Value::Integer(error_code as i128)),
        ]))
        .await;
    }
}

fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

/// Builds `{kind: {field: value, ...}}`.
fn message(kind: &str, fields: Vec<(&str, Value)>) -> BTreeMap<Value, Value> {
    let inner: BTreeMap<Value, Value> = fields.into_iter().map(|(k, v)| (text(k), v)).collect();
    let mut outer = BTreeMap::new();
    outer.insert(text(kind), Value::Map(inner));
    outer
}

fn bytes_field(map: &BTreeMap<Value, Value>, name: &str) -> Vec<u8> {
    match map.get(&text(name)) {
        Some(Value::Bytes(b)) => b.clone(),
        other => panic!("field {} is not bytes: {:?}", name, other),
    }
}

async fn within<T>(fut: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(STEP, fut).await.expect("step timed out")
}

/// Connects a client to `daemon` and completes the handshake.
async fn connect(daemon: &MockDaemon, mixnet_connected: bool) -> (Arc<ThinClient>, MockConn) {
    let client = ThinClient::new(daemon.config()).await.expect("ThinClient::new");
    let mut conn = daemon.accept().await;
    conn.handshake(mixnet_connected, TOKEN_A, false).await;
    (client, conn)
}

/// Sends a `next_message_box_index` request and answers it, proving the
/// connection carries ordinary requests and nothing was sent before it.
async fn probe(client: &Arc<ThinClient>, conn: &mut MockConn) {
    let c = client.clone();
    let call = tokio::spawn(async move { c.next_message_box_index(&[7u8; 8]).await });
    let req = conn.expect_request("next_message_box_index").await;
    conn.send(message("next_message_box_index_reply", vec![
        ("query_id", Value::Bytes(bytes_field(&req, "query_id"))),
        ("next_message_box_index", Value::Bytes(vec![8u8; 8])),
        ("error_code", Value::Integer(0)),
    ]))
    .await;
    assert_eq!(within(call).await.unwrap().unwrap(), vec![8u8; 8]);
}

/// The two kinds of resending operation a caller can cancel.
#[derive(Clone, Copy, Debug)]
enum Resend {
    Encrypted,
    Copy,
}

const WRITE_CAP: [u8; 32] = [3u8; 32];
const ENVELOPE_HASH: [u8; 32] = [5u8; 32];

impl Resend {
    fn start_kind(self) -> &'static str {
        match self {
            Resend::Encrypted => "start_resending_encrypted_message",
            Resend::Copy => "start_resending_copy_command",
        }
    }

    fn cancel_kind(self) -> &'static str {
        match self {
            Resend::Encrypted => "cancel_resending_encrypted_message",
            Resend::Copy => "cancel_resending_copy_command",
        }
    }

    /// The key the cancellation names, and the field that carries it.
    fn key(self) -> ([u8; 32], &'static str) {
        match self {
            Resend::Encrypted => (ENVELOPE_HASH, "envelope_hash"),
            Resend::Copy => {
                let hash: [u8; 32] = Blake2b::<U32>::digest(WRITE_CAP).into();
                (hash, "write_cap_hash")
            }
        }
    }

    /// Starts the operation; resolves to Ok(()) or the operation's error.
    fn start(self, client: &Arc<ThinClient>) -> tokio::task::JoinHandle<Result<(), ThinClientError>> {
        let c = client.clone();
        tokio::spawn(async move {
            match self {
                Resend::Encrypted => c
                    .start_resending_encrypted_message(
                        None,
                        Some(&WRITE_CAP),
                        Some(&[9u8; 8]),
                        None,
                        &[1u8; 16],
                        &[2u8; 64],
                        &ENVELOPE_HASH,
                    )
                    .await
                    .map(|_| ()),
                Resend::Copy => c.start_resending_copy_command(&WRITE_CAP, None, None).await,
            }
        })
    }

    fn cancel(self, client: &Arc<ThinClient>) -> tokio::task::JoinHandle<Result<(), ThinClientError>> {
        let c = client.clone();
        let (key, _) = self.key();
        tokio::spawn(async move {
            match self {
                Resend::Encrypted => c.cancel_resending_encrypted_message(&key).await,
                Resend::Copy => c.cancel_resending_copy_command(&key).await,
            }
        })
    }
}

/// Finding 1: with the daemon offline from the mixnet but its socket up, a
/// cancellation reaches the daemon, the original waiter ends cancelled, and
/// a reconnect does not hand the cancelled work to the daemon again.
#[tokio::test]
async fn cancel_reaches_daemon_while_mixnet_offline() {
    for op in [Resend::Encrypted, Resend::Copy] {
        let daemon = MockDaemon::new();
        let (client, mut conn) = connect(&daemon, false).await;
        assert!(!client.is_connected());

        let started = op.start(&client);
        let start = conn.expect_request(op.start_kind()).await;
        let start_qid = bytes_field(&start, "query_id");

        let cancelled = op.cancel(&client);
        let cancel = conn.expect_request(op.cancel_kind()).await;
        let (key, key_field) = op.key();
        assert_eq!(bytes_field(&cancel, key_field), key.to_vec(), "{:?}", op);

        // The daemon answers the original with the cancelled code, then
        // acknowledges the cancellation.
        conn.reply(&format!("{}_reply", op.start_kind()), &start_qid, CANCELLED).await;
        conn.reply(&format!("{}_reply", op.cancel_kind()), &bytes_field(&cancel, "query_id"), 0).await;

        let outcome = within(started).await.unwrap();
        assert!(matches!(outcome, Err(ThinClientError::StartResendingCancelled)), "{:?}: {:?}", op, outcome);
        within(cancelled).await.unwrap().expect("cancel acknowledged");

        // The daemon restarts; the cancelled operation is not sent again.
        drop(conn);
        let mut conn = daemon.accept().await;
        conn.handshake(false, TOKEN_B, false).await;
        probe(&client, &mut conn).await;

        client.stop().await;
    }
}
