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

/// Waits until the client has a connection installed: on a reconnect that
/// happens just after the session handshake, and requests made before it
/// fail without being sent.
async fn wait_for_connection(client: &Arc<ThinClient>) {
    within(async {
        while !client.has_connection() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
}

/// Sends a `next_message_box_index` request and answers it, proving the
/// connection carries ordinary requests and nothing was sent before it.
async fn probe(client: &Arc<ThinClient>, conn: &mut MockConn) {
    wait_for_connection(client).await;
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

/// Connects a client built from `config` and completes the handshake.
async fn connect_with(daemon: &MockDaemon, config: Config) -> (Arc<ThinClient>, MockConn) {
    let client = ThinClient::new(config).await.expect("ThinClient::new");
    let mut conn = daemon.accept().await;
    conn.handshake(true, TOKEN_A, false).await;
    (client, conn)
}

/// A config whose disconnect callback signals the returned `Notify`.
fn config_notifying_disconnect(daemon: &MockDaemon) -> (Config, Arc<tokio::sync::Notify>) {
    let disconnected = Arc::new(tokio::sync::Notify::new());
    let mut config = daemon.config();
    let n = disconnected.clone();
    config.on_daemon_disconnected = Some(Arc::new(move |_, _| n.notify_one()));
    (config, disconnected)
}

/// Decodes a request frame body to its kind and inner map.
fn decode_request(body: &[u8]) -> (String, BTreeMap<Value, Value>) {
    let outer: BTreeMap<Value, Value> = serde_cbor::from_slice(body).unwrap();
    match outer.into_iter().next().unwrap() {
        (Value::Text(kind), Value::Map(inner)) => (kind, inner),
        other => panic!("unexpected request shape: {:?}", other),
    }
}

/// Finding 2: a request lost when the connection failed is sent again,
/// byte for byte, after the reconnect, whether the daemon is the same
/// instance with the session resumed, the same instance with the session
/// expired, or a restarted daemon; the waiter completes and nothing else is
/// sent again.
#[tokio::test]
async fn lost_request_is_replayed_after_every_reconnect() {
    let cases = [
        ("same instance, session resumed", TOKEN_A, true),
        ("same instance, session expired", TOKEN_A, false),
        ("daemon restarted", TOKEN_B, false),
    ];
    for (case, token, resumed) in cases {
        for op in [Resend::Encrypted, Resend::Copy] {
            let daemon = MockDaemon::new();
            let (client, mut conn) = connect(&daemon, true).await;

            let started = op.start(&client);
            let sent = conn.recv_body().await;
            let (kind, start) = decode_request(&sent);
            assert_eq!(kind, op.start_kind());

            // The connection fails before the daemon processes the request.
            drop(conn);
            let mut conn = daemon.accept().await;
            conn.handshake(true, token, resumed).await;

            let replayed = conn.recv_body().await;
            assert_eq!(replayed, sent, "{} {:?}: replay is byte-identical", case, op);
            conn.reply(&format!("{}_reply", op.start_kind()), &bytes_field(&start, "query_id"), 0).await;
            within(started).await.unwrap().unwrap_or_else(|e| panic!("{} {:?}: {:?}", case, op, e));

            // Nothing else is replayed.
            probe(&client, &mut conn).await;
            assert_eq!(client.pending_count(), 0);
            client.stop().await;
        }
    }
}

/// Finding 2: on a resumed session the daemon delivers the reply it queued
/// while the client was away, and also answers the replayed request. The
/// waiter completes once, with the first reply; the duplicate is dropped.
#[tokio::test]
async fn resumed_session_reply_wins_over_replay_duplicate() {
    let daemon = MockDaemon::new();
    let (client, mut conn) = connect(&daemon, true).await;

    let c = client.clone();
    let started = tokio::spawn(async move {
        c.start_resending_encrypted_message(None, Some(&WRITE_CAP), Some(&[9u8; 8]), None, &[1u8; 16], &[2u8; 64], &ENVELOPE_HASH)
            .await
    });
    let start = conn.expect_request("start_resending_encrypted_message").await;
    let query_id = bytes_field(&start, "query_id");

    drop(conn);
    let mut conn = daemon.accept().await;
    conn.handshake(true, TOKEN_A, true).await;

    // The queued reply is flushed right after the session token reply.
    let answer = |plaintext: u8| message("start_resending_encrypted_message_reply", vec![
        ("query_id", Value::Bytes(query_id.clone())),
        ("plaintext", Value::Bytes(vec![plaintext])),
        ("error_code", Value::Integer(0)),
    ]);
    conn.send(answer(1)).await;
    conn.expect_request("start_resending_encrypted_message").await;
    conn.send(answer(2)).await;

    let result = within(started).await.unwrap().unwrap();
    assert_eq!(result.plaintext, vec![1]);
    probe(&client, &mut conn).await;
    assert_eq!(client.pending_count(), 0);
    client.stop().await;
}

/// Finding 2: a local query whose reply was lost with the connection is
/// sent again after the reconnect and completes.
#[tokio::test]
async fn pending_local_query_is_replayed_after_reconnect() {
    let daemon = MockDaemon::new();
    let (client, mut conn) = connect(&daemon, true).await;

    let c = client.clone();
    let call = tokio::spawn(async move { c.next_message_box_index(&[7u8; 8]).await });
    let sent = conn.recv_body().await;

    drop(conn);
    let mut conn = daemon.accept().await;
    conn.handshake(true, TOKEN_A, true).await;

    assert_eq!(conn.recv_body().await, sent);
    let (_, req) = decode_request(&sent);
    conn.send(message("next_message_box_index_reply", vec![
        ("query_id", Value::Bytes(bytes_field(&req, "query_id"))),
        ("next_message_box_index", Value::Bytes(vec![8u8; 8])),
        ("error_code", Value::Integer(0)),
    ]))
    .await;
    assert_eq!(within(call).await.unwrap().unwrap(), vec![8u8; 8]);
    client.stop().await;
}

/// Finding 2 (with finding 1): a cancellation made while the client has no
/// connection is sent after the reconnect, the cancelled operation is not,
/// and once the daemon acknowledges the cancellation the operation ends,
/// here although the daemon's answer to it was lost.
#[tokio::test]
async fn cancel_without_connection_is_delivered_after_reconnect() {
    for op in [Resend::Encrypted, Resend::Copy] {
        let daemon = MockDaemon::new();
        let (config, disconnected) = config_notifying_disconnect(&daemon);
        let (client, mut conn) = connect_with(&daemon, config).await;

        let started = op.start(&client);
        conn.expect_request(op.start_kind()).await;
        drop(conn);
        within(disconnected.notified()).await;

        let cancelled = op.cancel(&client);
        let mut conn = daemon.accept().await;
        conn.handshake(true, TOKEN_A, true).await;

        let cancel = conn.expect_request(op.cancel_kind()).await;
        conn.reply(&format!("{}_reply", op.cancel_kind()), &bytes_field(&cancel, "query_id"), 0).await;
        within(cancelled).await.unwrap().expect("cancel acknowledged");
        let outcome = within(started).await.unwrap();
        assert!(matches!(outcome, Err(ThinClientError::StartResendingCancelled)), "{:?}: {:?}", op, outcome);

        probe(&client, &mut conn).await;
        client.stop().await;
    }
}

/// Finding 2: when the session is not resumed no daemon holds the cancelled
/// operation, so it ends as cancelled at the reconnect, without waiting for
/// the daemon, and is not sent again.
#[tokio::test]
async fn cancelled_operation_ends_when_session_is_not_resumed() {
    let op = Resend::Encrypted;
    let daemon = MockDaemon::new();
    let (config, disconnected) = config_notifying_disconnect(&daemon);
    let (client, mut conn) = connect_with(&daemon, config).await;

    let started = op.start(&client);
    conn.expect_request(op.start_kind()).await;
    drop(conn);
    within(disconnected.notified()).await;

    let cancelled = op.cancel(&client);
    let mut conn = daemon.accept().await;
    conn.handshake(true, TOKEN_B, false).await;

    let outcome = within(started).await.unwrap();
    assert!(matches!(outcome, Err(ThinClientError::StartResendingCancelled)), "{:?}", outcome);

    let cancel = conn.expect_request(op.cancel_kind()).await;
    conn.reply(&format!("{}_reply", op.cancel_kind()), &bytes_field(&cancel, "query_id"), 0).await;
    within(cancelled).await.unwrap().expect("cancel acknowledged");
    probe(&client, &mut conn).await;
    client.stop().await;
}

impl MockConn {
    /// Reads exactly `n` bytes.
    async fn read_bytes(&mut self, n: usize) -> Vec<u8> {
        let mut buf = vec![0u8; n];
        within(self.stream.read_exact(&mut buf)).await.expect("read");
        buf
    }
}

/// Finding 4: the daemon stops reading part-way through a frame, the
/// sending call is dropped, and another request is made. The daemon then
/// reads the whole first frame followed by the second, never the second
/// request's bytes inside the first frame.
#[tokio::test]
async fn dropped_send_leaves_no_partial_frame() {
    let daemon = MockDaemon::new();
    let (client, mut conn) = connect(&daemon, true).await;

    // Far larger than the socket buffers, so the write blocks while the
    // daemon is not reading.
    let big = vec![0x5a_u8; 4 * 1024 * 1024];
    let c = client.clone();
    let first = tokio::spawn(async move { c.send_message_without_reply(&big, vec![1; 32], vec![2; 16]).await });

    // Read the length prefix and part of the body, then stop reading.
    let prefix = conn.read_bytes(4).await;
    let body_len = u32::from_be_bytes(prefix.try_into().unwrap()) as usize;
    let head = conn.read_bytes(64 * 1024).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!first.is_finished(), "the write should be blocked part-way");
    first.abort();
    let _ = first.await;

    let c = client.clone();
    let second = tokio::spawn(async move { c.send_message_without_reply(b"second", vec![1; 32], vec![2; 16]).await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Resume reading: the rest of the first frame, then the second frame.
    let mut body = head;
    body.extend(conn.read_bytes(body_len - body.len()).await);
    let (kind, first_req) = decode_request(&body);
    assert_eq!(kind, "send_message");
    assert_eq!(bytes_field(&first_req, "payload").len(), 4 * 1024 * 1024);

    let (kind, second_req) = conn.next_request().await;
    assert_eq!(kind, "send_message");
    assert_eq!(bytes_field(&second_req, "payload"), b"second".to_vec());
    within(second).await.unwrap().unwrap();
    client.stop().await;
}

/// Finding 5: with the write path stalled behind a frame the daemon is not
/// reading and several calls waiting, `stop()` completes in bounded time,
/// every waiter ends with `Shutdown`, no task the client owns survives,
/// and a later call fails at once.
#[tokio::test]
async fn stop_is_bounded_and_ends_every_waiter() {
    let daemon = MockDaemon::new();
    let (client, conn) = connect(&daemon, true).await;

    // The daemon never reads again, so this write stalls the writer.
    let big = vec![0u8; 4 * 1024 * 1024];
    let c = client.clone();
    let stalled = tokio::spawn(async move { c.send_message_without_reply(&big, vec![1; 32], vec![2; 16]).await });
    let waiters: Vec<_> = (0..3u8)
        .map(|i| {
            let c = client.clone();
            tokio::spawn(async move { c.next_message_box_index(&[i; 8]).await })
        })
        .collect();
    let resend = Resend::Encrypted.start(&client);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(client.pending_count(), 4);

    within(client.stop()).await;

    for waiter in waiters {
        let outcome = within(waiter).await.unwrap();
        assert!(matches!(outcome, Err(ThinClientError::Shutdown)), "{:?}", outcome);
    }
    let outcome = within(resend).await.unwrap();
    assert!(matches!(outcome, Err(ThinClientError::Shutdown)), "{:?}", outcome);
    assert!(within(stalled).await.unwrap().is_err());
    assert_eq!(client.pending_count(), 0);

    // The worker and event sink tasks held the other references.
    assert_eq!(Arc::strong_count(&client), 1, "a client-owned task is still running");
    let outcome = client.next_message_box_index(&[0u8; 8]).await;
    assert!(matches!(outcome, Err(ThinClientError::Shutdown)), "{:?}", outcome);
    drop(conn);
}

/// Finding 3: dropping a waiting call detaches it. Its registration is
/// removed, repeated abandoned calls leave nothing behind, the daemon is
/// not sent a cancellation, and a restarted daemon is not handed the
/// abandoned operations.
#[tokio::test]
async fn dropped_call_detaches_and_is_not_replayed() {
    let daemon = MockDaemon::new();
    let (client, mut conn) = connect(&daemon, true).await;

    for i in 0..20u8 {
        let c = client.clone();
        let call = tokio::spawn(async move {
            c.start_resending_encrypted_message(None, Some(&WRITE_CAP), Some(&[9u8; 8]), None, &[1u8; 16], &[2u8; 64], &[i; 32])
                .await
        });
        conn.expect_request("start_resending_encrypted_message").await;
        call.abort();
        let _ = call.await;

        let c = client.clone();
        let call = tokio::spawn(async move { c.next_message_box_index(&[i; 8]).await });
        conn.expect_request("next_message_box_index").await;
        call.abort();
        let _ = call.await;
    }
    assert_eq!(client.pending_count(), 0);

    // Nothing was sent on behalf of the abandoned calls.
    probe(&client, &mut conn).await;

    drop(conn);
    let mut conn = daemon.accept().await;
    conn.handshake(true, TOKEN_B, false).await;
    probe(&client, &mut conn).await;
    client.stop().await;
}
