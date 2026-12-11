// SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

//! Pigeonhole protocol API for the thin client.
//!
//! This module provides methods for interacting with the Pigeonhole protocol,
//! including key generation, encryption, and ARQ (Automatic Repeat Request)
//! for reliable message delivery to the courier.

use std::collections::BTreeMap;
use serde_cbor::Value;
use log::debug;
use blake2::{Blake2b, Digest, digest::consts::U32};

use crate::error::{ThinClientError, error_code_to_error};
use crate::core::ThinClient;

// ========================================================================
// Helper module for serializing Option<Vec<u8>> as CBOR byte strings
// ========================================================================

mod optional_bytes {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S>(value: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(bytes) => serde_bytes::serialize(bytes, serializer),
            None => Option::<&[u8]>::None.serialize(serializer),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt: Option<serde_bytes::ByteBuf> = Option::deserialize(deserializer)?;
        Ok(opt.map(|b| b.into_vec()))
    }
}

// ========================================================================
// NEW Pigeonhole API Protocol Message Structs
// ========================================================================

/// Request to create a new keypair for the Pigeonhole protocol.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct NewKeypairRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    seed: Vec<u8>,
}

/// Reply containing the generated keypair and first message index.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct NewKeypairReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(default, with = "optional_bytes")]
    write_cap: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    read_cap: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    first_message_index: Option<Vec<u8>>,
    #[serde(default)]
    error_code: u8,
}

/// Request to encrypt a read operation.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct EncryptReadRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    read_cap: Vec<u8>,
    #[serde(with = "serde_bytes")]
    message_box_index: Vec<u8>,
}

/// Reply containing the encrypted read operation.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct EncryptReadReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(default, with = "optional_bytes")]
    message_ciphertext: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    envelope_descriptor: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    envelope_hash: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    next_message_box_index: Option<Vec<u8>>,
    #[serde(default)]
    error_code: u8,
}

/// Request to encrypt a write operation.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct EncryptWriteRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    plaintext: Vec<u8>,
    #[serde(with = "serde_bytes")]
    write_cap: Vec<u8>,
    #[serde(with = "serde_bytes")]
    message_box_index: Vec<u8>,
}

/// Reply containing the encrypted write operation.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct EncryptWriteReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(default, with = "optional_bytes")]
    message_ciphertext: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    envelope_descriptor: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    envelope_hash: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    next_message_box_index: Option<Vec<u8>>,
    #[serde(default)]
    error_code: u8,
}

/// Request to start resending an encrypted message via ARQ.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct StartResendingEncryptedMessageRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none", with = "optional_bytes")]
    read_cap: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none", with = "optional_bytes")]
    write_cap: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none", with = "optional_bytes")]
    message_box_index: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reply_index: Option<u8>,
    #[serde(with = "serde_bytes")]
    envelope_descriptor: Vec<u8>,
    #[serde(with = "serde_bytes")]
    message_ciphertext: Vec<u8>,
    #[serde(with = "serde_bytes")]
    envelope_hash: Vec<u8>,
    /// If true, BoxIDNotFound errors on reads trigger immediate error instead of automatic retries.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    no_retry_on_box_id_not_found: bool,
    /// If true, BoxAlreadyExists errors on writes are returned as errors instead of idempotent success.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    no_idempotent_box_already_exists: bool,
}

/// Reply containing the plaintext from a resent encrypted message.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct StartResendingEncryptedMessageReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(default, with = "optional_bytes")]
    plaintext: Option<Vec<u8>>,
    error_code: u8,
    #[serde(default, with = "optional_bytes")]
    courier_identity_hash: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    courier_queue_id: Option<Vec<u8>>,
}

/// Result returned by `start_resending_encrypted_message` and its variants.
///
/// Contains the decrypted plaintext (for reads) along with the courier identity
/// that was selected to handle the message. Callers can watch PKI document updates
/// and cancel+re-encrypt if the courier disappears from consensus.
#[derive(Debug, Clone)]
pub struct StartResendingResult {
    pub plaintext: Vec<u8>,
    pub courier_identity_hash: Option<Vec<u8>>,
    pub courier_queue_id: Option<Vec<u8>>,
}

/// Request to cancel resending an encrypted message.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CancelResendingEncryptedMessageRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    envelope_hash: Vec<u8>,
}

/// Reply confirming cancellation of resending.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CancelResendingEncryptedMessageReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    error_code: u8,
}

/// Request to increment a MessageBoxIndex.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct NextMessageBoxIndexRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    message_box_index: Vec<u8>,
}

/// Reply containing the incremented MessageBoxIndex.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct NextMessageBoxIndexReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(default, with = "optional_bytes")]
    next_message_box_index: Option<Vec<u8>>,
    #[serde(default)]
    error_code: u8,
}

/// Request to read the BACAP Idx64 counter from a MessageBoxIndex.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct GetMessageBoxIndexCounterRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    message_box_index: Vec<u8>,
}

/// Reply containing the BACAP Idx64 counter.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct GetMessageBoxIndexCounterReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(default)]
    counter: u64,
    #[serde(default)]
    error_code: u8,
}

/// Request to start resending a copy command.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct StartResendingCopyCommandRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    write_cap: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none", default, with = "optional_bytes")]
    courier_identity_hash: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none", default, with = "optional_bytes")]
    courier_queue_id: Option<Vec<u8>>,
}

/// Reply confirming start of copy command resending.
///
/// `replica_error_code` and `failed_envelope_index` are populated only when
/// `error_code == 26` (`ThinClientErrorCopyCommandFailed`) — they carry
/// diagnostic detail about which replica rejected which envelope in the copy
/// stream. Absent tags decode to zero via `#[serde(default)]`, preserving
/// compatibility with daemons that omit them.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct StartResendingCopyCommandReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    error_code: u8,
    #[serde(default)]
    replica_error_code: u8,
    #[serde(default)]
    failed_envelope_index: u64,
}

/// Thin-client error code reserved for courier-reported copy command failures.
/// Mirrors `ThinClientErrorCopyCommandFailed` in the Go thin client.
const THIN_CLIENT_ERROR_COPY_COMMAND_FAILED: u8 = 26;

/// Maps a `StartResendingCopyCommandReply` to an error variant (or `None` on
/// success). Unlike `error_code_to_error()`, this helper has access to the
/// reply's diagnostic fields and can populate
/// `ThinClientError::CopyCommandFailed { .. }` when the courier reports code 26.
fn copy_reply_to_error(reply: &StartResendingCopyCommandReply) -> Option<ThinClientError> {
    match reply.error_code {
        0 => None,
        THIN_CLIENT_ERROR_COPY_COMMAND_FAILED => Some(ThinClientError::CopyCommandFailed {
            replica_error_code: reply.replica_error_code,
            failed_envelope_index: reply.failed_envelope_index,
        }),
        code => Some(error_code_to_error(code)),
    }
}

/// Request to cancel resending a copy command.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CancelResendingCopyCommandRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    write_cap_hash: Vec<u8>,
}

/// Reply confirming cancellation of copy command resending.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CancelResendingCopyCommandReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    error_code: u8,
}

/// Request to create courier envelopes from a payload.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CreateCourierEnvelopesFromPayloadRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    payload: Vec<u8>,
    #[serde(with = "serde_bytes")]
    dest_write_cap: Vec<u8>,
    #[serde(with = "serde_bytes")]
    dest_start_index: Vec<u8>,
    is_start: bool,
    is_last: bool,
}

/// Reply containing the created courier envelopes and next destination index.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CreateCourierEnvelopesFromPayloadReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    /// Envelopes is None when the daemon returns an error.
    envelopes: Option<Vec<serde_bytes::ByteBuf>>,
    /// Next destination message box index after all boxes consumed by this call.
    #[serde(default, with = "optional_bytes")]
    next_dest_index: Option<Vec<u8>>,
    #[serde(default)]
    error_code: u8,
}

/// A destination for creating courier envelopes.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct EnvelopeDestination {
    #[serde(with = "serde_bytes")]
    payload: Vec<u8>,
    #[serde(with = "serde_bytes")]
    write_cap: Vec<u8>,
    #[serde(with = "serde_bytes")]
    start_index: Vec<u8>,
}

/// Request to create courier envelopes from multiple payloads.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CreateCourierEnvelopesFromPayloadsRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    destinations: Vec<EnvelopeDestination>,
    is_start: bool,
    is_last: bool,
    #[serde(default, with = "optional_bytes")]
    buffer: Option<Vec<u8>>,
}

/// Reply containing the created courier envelopes from multiple payloads and buffer state.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CreateCourierEnvelopesFromPayloadsReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    /// Envelopes is None when the daemon returns an error.
    envelopes: Option<Vec<serde_bytes::ByteBuf>>,
    /// Buffer contains any data buffered by the encoder that hasn't been output yet.
    /// None when the daemon returns an error.
    #[serde(default, with = "optional_bytes")]
    buffer: Option<Vec<u8>>,
    /// Next destination indices for each destination, in request order.
    #[serde(default)]
    next_dest_indices: Option<Vec<serde_bytes::ByteBuf>>,
    #[serde(default)]
    error_code: u8,
}

/// Request to create courier envelopes from a range of tombstones.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CreateCourierEnvelopesFromTombstoneRangeRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    dest_write_cap: Vec<u8>,
    #[serde(with = "serde_bytes")]
    dest_start_index: Vec<u8>,
    max_count: u32,
    is_start: bool,
    is_last: bool,
    #[serde(default, with = "optional_bytes")]
    buffer: Option<Vec<u8>>,
}

/// Reply containing the created tombstone courier envelopes.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CreateCourierEnvelopesFromTombstoneRangeReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    /// Envelopes is None when the daemon returns an error.
    envelopes: Option<Vec<serde_bytes::ByteBuf>>,
    /// Buffer contains any residual data for the next call.
    #[serde(default, with = "optional_bytes")]
    buffer: Option<Vec<u8>>,
    /// Next destination index after all tombstones created.
    #[serde(default, with = "optional_bytes")]
    next_dest_index: Option<Vec<u8>>,
    #[serde(default)]
    error_code: u8,
}

// ========================================================================
// Contact Voucher API Protocol Message Structs
// ========================================================================

/// The long VoucherPayload form for [`ThinClient::voucher_mint_form`]: the
/// signed CBOR map that inductors from before the compact form read. Its reply
/// is the MKEM ciphertext in VoucherStream box 1.
pub const VOUCHER_FORM_LONG: u8 = 1;

/// The compact VoucherPayload form for [`ThinClient::voucher_mint_form`]: the
/// signed CBOR array. Its reply is a sealed box framed over VoucherStream
/// boxes 1 on. The daemon mints it when no form is given.
pub const VOUCHER_FORM_COMPACT: u8 = 2;

/// Request to mint a Voucher from the joiner's MessageStream write cap.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct VoucherMintRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    message_write_cap: Vec<u8>,
    display_name: String,
    /// The VoucherPayload form: [`VOUCHER_FORM_LONG`] or [`VOUCHER_FORM_COMPACT`];
    /// 0, left off the wire, means compact.
    #[serde(default, skip_serializing_if = "is_zero")]
    form: u8,
}

fn is_zero(n: &u8) -> bool {
    *n == 0
}

/// Reply containing the minted Voucher and the joiner's reply keypair.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct VoucherMintReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(default, with = "optional_bytes")]
    voucher: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    voucher_payload: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    voucher_write_cap: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    voucher_read_cap: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    voucher_secret_key: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    voucher_public_key: Option<Vec<u8>>,
    #[serde(default)]
    error_code: u8,
}

/// Request to verify a published VoucherPayload and seal a reply.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct VoucherInductRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    voucher: Vec<u8>,
    #[serde(with = "serde_bytes")]
    voucher_payload: Vec<u8>,
    #[serde(with = "serde_bytes")]
    who_reply: Vec<u8>,
}

/// Reply containing the sealed reply and the joiner's salt-mutated read cap.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct VoucherInductReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(default)]
    display_name: String,
    #[serde(default, with = "optional_bytes")]
    mutated_message_read_cap: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    sealed_reply: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    voucher_write_cap: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    voucher_read_cap: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    salt: Option<Vec<u8>>,
    #[serde(default)]
    error_code: u8,
}

/// Request to open the inductor's sealed reply for the joiner.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct VoucherOpenRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    voucher_secret_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    sealed_reply: Vec<u8>,
    #[serde(with = "serde_bytes")]
    message_write_cap: Vec<u8>,
}

/// Reply containing the opened WhoReply and the joiner's salt-mutated write cap.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct VoucherOpenReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(default, with = "optional_bytes")]
    who_reply: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    salt: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    mutated_message_write_cap: Option<Vec<u8>>,
    #[serde(default)]
    error_code: u8,
}

/// Request to derive the VoucherStream caps from a Voucher.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct VoucherDeriveStreamRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    voucher: Vec<u8>,
}

/// Reply containing the derived VoucherStream caps.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct VoucherDeriveStreamReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(default, with = "optional_bytes")]
    voucher_write_cap: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    voucher_read_cap: Option<Vec<u8>>,
    #[serde(default)]
    error_code: u8,
}

/// Result from new_keypair containing the generated capabilities.
#[derive(Clone)]
pub struct KeypairResult {
    pub write_cap: Vec<u8>,
    pub read_cap: Vec<u8>,
    pub first_message_index: Vec<u8>,
}

/// Result from encrypt_read containing the encrypted read request.
#[derive(Debug, Clone)]
pub struct EncryptReadResult {
    pub message_ciphertext: Vec<u8>,
    pub envelope_descriptor: Vec<u8>,
    pub envelope_hash: [u8; 32],
    pub next_message_box_index: Vec<u8>,
}

/// Result from encrypt_write containing the encrypted write request.
#[derive(Debug, Clone)]
pub struct EncryptWriteResult {
    pub message_ciphertext: Vec<u8>,
    pub envelope_descriptor: Vec<u8>,
    pub envelope_hash: [u8; 32],
    pub next_message_box_index: Vec<u8>,
}

/// Result of creating courier envelopes.
#[derive(Debug, Clone)]
pub struct CreateEnvelopesResult {
    /// The serialized CopyStreamElements to send to the network.
    pub envelopes: Vec<Vec<u8>>,
    /// The buffered data that hasn't been output yet. Persist this for crash recovery.
    /// Only populated by create_courier_envelopes_from_multi_payload.
    pub buffer: Vec<u8>,
    /// The next destination message box index after all boxes consumed by this call.
    /// Only populated by create_courier_envelopes_from_payload.
    pub next_dest_index: Option<Vec<u8>>,
    /// The next destination indices for each destination, in request order.
    /// Only populated by create_courier_envelopes_from_multi_payload.
    pub next_dest_indices: Option<Vec<Vec<u8>>>,
}

/// Result from voucher_mint. Persist `voucher_secret_key` to open the
/// inductor's reply later; hand `voucher` to the inductor out of band and
/// publish `voucher_payload` to VoucherStream box 0.
#[derive(Clone)]
pub struct VoucherMintResult {
    pub voucher: Vec<u8>,
    pub voucher_payload: Vec<u8>,
    pub voucher_write_cap: Vec<u8>,
    pub voucher_read_cap: Vec<u8>,
    pub voucher_secret_key: Vec<u8>,
    pub voucher_public_key: Vec<u8>,
}

/// Result from voucher_induct. `mutated_message_read_cap` is the joiner's
/// salt-mutated read cap: the live read cap the inductor hands the group.
/// Write `sealed_reply` to VoucherStream box 1.
#[derive(Clone)]
pub struct VoucherInductResult {
    pub display_name: String,
    pub mutated_message_read_cap: Vec<u8>,
    pub sealed_reply: Vec<u8>,
    pub voucher_write_cap: Vec<u8>,
    pub voucher_read_cap: Vec<u8>,
    pub salt: Vec<u8>,
}

/// Result from voucher_open. `mutated_message_write_cap` is the joiner's
/// salt-mutated write cap: the live write cap for real messages, which lands
/// on the same box sequence as the read cap the inductor handed the group.
#[derive(Clone)]
pub struct VoucherOpenResult {
    pub who_reply: Vec<u8>,
    pub salt: Vec<u8>,
    pub mutated_message_write_cap: Vec<u8>,
}

/// Result from voucher_derive_stream: the rendezvous stream caps.
#[derive(Clone)]
pub struct VoucherStreamResult {
    pub voucher_write_cap: Vec<u8>,
    pub voucher_read_cap: Vec<u8>,
}

/// Debug for result types that carry capabilities or secret keys: byte
/// fields print as their length, so logging a result with `{:?}` leaks nothing.
macro_rules! redacted_debug {
    ($ty:ident { $($field:ident),* } $(, shown: $($plain:ident),*)?) => {
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($ty))
                    $($(.field(stringify!($plain), &self.$plain))*)?
                    $(.field(stringify!($field), &format_args!("[{} bytes]", self.$field.len())))*
                    .finish()
            }
        }
    };
}

redacted_debug!(KeypairResult { write_cap, read_cap, first_message_index });
redacted_debug!(VoucherMintResult { voucher, voucher_payload, voucher_write_cap, voucher_read_cap, voucher_secret_key, voucher_public_key });
redacted_debug!(VoucherInductResult { mutated_message_read_cap, sealed_reply, voucher_write_cap, voucher_read_cap, salt }, shown: display_name);
redacted_debug!(VoucherOpenResult { who_reply, salt, mutated_message_write_cap });
redacted_debug!(VoucherStreamResult { voucher_write_cap, voucher_read_cap });

// ========================================================================
// NEW Pigeonhole API Methods
// ========================================================================

impl ThinClient {
    /// Creates a new keypair for use with the Pigeonhole protocol.
    ///
    /// This method generates a WriteCap and ReadCap from the provided seed using
    /// the BACAP (Blinding-and-Capability) protocol. The WriteCap should be stored
    /// securely for writing messages, while the ReadCap can be shared with others
    /// to allow them to read messages.
    ///
    /// # Arguments
    /// * `seed` - 32-byte seed used to derive the keypair
    ///
    /// # Returns
    /// * `Ok((write_cap, read_cap, first_message_index))` on success
    /// * `Err(ThinClientError)` on failure
    pub async fn new_keypair(&self, seed: &[u8; 32]) -> Result<KeypairResult, ThinClientError> {
        let query_id = Self::new_query_id();

        let request_inner = NewKeypairRequest {
            query_id: query_id.clone(),
            seed: seed.to_vec(),
        };

        let request_value = serde_cbor::value::to_value(&request_inner)
            .map_err(ThinClientError::CborError)?;

        let mut request = BTreeMap::new();
        request.insert(Value::Text("new_keypair".to_string()), request_value);

        let reply_map = self.send_and_wait_direct(query_id, request).await?;

        let reply: NewKeypairReply = serde_cbor::value::from_value(Value::Map(reply_map))
            .map_err(ThinClientError::CborError)?;

        if reply.error_code != 0 {
            return Err(ThinClientError::Other(format!("new_keypair failed with error code: {}", reply.error_code)));
        }

        let write_cap = reply.write_cap.ok_or_else(|| ThinClientError::Other("new_keypair: write_cap is None".to_string()))?;
        let read_cap = reply.read_cap.ok_or_else(|| ThinClientError::Other("new_keypair: read_cap is None".to_string()))?;
        let first_message_index = reply.first_message_index.ok_or_else(|| ThinClientError::Other("new_keypair: first_message_index is None".to_string()))?;

        Ok(KeypairResult { write_cap, read_cap, first_message_index })
    }

    /// Encrypts a read operation for a given read capability.
    ///
    /// This method prepares an encrypted read request that can be sent to the
    /// courier service to retrieve a message from a pigeonhole box.
    ///
    /// # Arguments
    /// * `read_cap` - Read capability that grants access to the channel
    /// * `message_box_index` - Starting read position for the channel
    ///
    /// # Returns
    /// * `Ok(EncryptReadResult)` on success
    /// * `Err(ThinClientError)` on failure
    pub async fn encrypt_read(
        &self,
        read_cap: &[u8],
        message_box_index: &[u8]
    ) -> Result<EncryptReadResult, ThinClientError> {
        let query_id = Self::new_query_id();

        let request_inner = EncryptReadRequest {
            query_id: query_id.clone(),
            read_cap: read_cap.to_vec(),
            message_box_index: message_box_index.to_vec(),
        };

        let request_value = serde_cbor::value::to_value(&request_inner)
            .map_err(ThinClientError::CborError)?;

        let mut request = BTreeMap::new();
        request.insert(Value::Text("encrypt_read".to_string()), request_value);

        let reply_map = self.send_and_wait_direct(query_id, request).await?;

        let reply: EncryptReadReply = serde_cbor::value::from_value(Value::Map(reply_map))
            .map_err(ThinClientError::CborError)?;

        if reply.error_code != 0 {
            return Err(ThinClientError::Other(format!("encrypt_read failed with error code: {}", reply.error_code)));
        }

        let message_ciphertext = reply.message_ciphertext.ok_or_else(|| ThinClientError::Other("encrypt_read: message_ciphertext is None".to_string()))?;
        let envelope_descriptor = reply.envelope_descriptor.ok_or_else(|| ThinClientError::Other("encrypt_read: envelope_descriptor is None".to_string()))?;
        let envelope_hash_vec = reply.envelope_hash.ok_or_else(|| ThinClientError::Other("encrypt_read: envelope_hash is None".to_string()))?;
        let next_message_box_index = reply.next_message_box_index.ok_or_else(|| ThinClientError::Other("encrypt_read: next_message_box_index is None".to_string()))?;

        let envelope_hash: [u8; 32] = envelope_hash_vec.try_into().map_err(|_| {
            ThinClientError::Other("encrypt_read: envelope_hash must be exactly 32 bytes".to_string())
        })?;

        Ok(EncryptReadResult {
            message_ciphertext,
            envelope_descriptor,
            envelope_hash,
            next_message_box_index,
        })
    }

    /// Encrypts a write operation for a given write capability.
    ///
    /// This method prepares an encrypted write request that can be sent to the
    /// courier service to store a message in a pigeonhole box.
    ///
    /// # Plaintext Size Constraint
    ///
    /// The `plaintext` must not exceed `PigeonholeGeometry.max_plaintext_payload_length` bytes.
    /// The daemon internally adds a 4-byte big-endian length prefix before padding and
    /// encryption, so the actual wire format is `[4-byte length][plaintext][zero padding]`.
    ///
    /// If the plaintext exceeds the maximum size, the daemon will return
    /// `ThinClientErrorInvalidRequest`.
    ///
    /// # Arguments
    /// * `plaintext` - The plaintext message to encrypt. Must be at most
    ///   `PigeonholeGeometry.max_plaintext_payload_length` bytes.
    /// * `write_cap` - Write capability that grants access to the channel.
    /// * `message_box_index` - The message box index for this write operation.
    ///
    /// # Returns
    /// * `Ok((message_ciphertext, envelope_descriptor, envelope_hash))` on success
    /// * `Err(ThinClientError)` on failure (including if plaintext is too large)
    pub async fn encrypt_write(
        &self,
        plaintext: &[u8],
        write_cap: &[u8],
        message_box_index: &[u8]
    ) -> Result<EncryptWriteResult, ThinClientError> {
        let query_id = Self::new_query_id();

        let request_inner = EncryptWriteRequest {
            query_id: query_id.clone(),
            plaintext: plaintext.to_vec(),
            write_cap: write_cap.to_vec(),
            message_box_index: message_box_index.to_vec(),
        };

        let request_value = serde_cbor::value::to_value(&request_inner)
            .map_err(ThinClientError::CborError)?;

        let mut request = BTreeMap::new();
        request.insert(Value::Text("encrypt_write".to_string()), request_value);

        let reply_map = self.send_and_wait_direct(query_id, request).await?;

        let reply: EncryptWriteReply = serde_cbor::value::from_value(Value::Map(reply_map))
            .map_err(ThinClientError::CborError)?;

        if reply.error_code != 0 {
            return Err(ThinClientError::Other(format!("encrypt_write failed with error code: {}", reply.error_code)));
        }

        let message_ciphertext = reply.message_ciphertext.ok_or_else(|| ThinClientError::Other("encrypt_write: message_ciphertext is None".to_string()))?;
        let envelope_descriptor = reply.envelope_descriptor.ok_or_else(|| ThinClientError::Other("encrypt_write: envelope_descriptor is None".to_string()))?;
        let envelope_hash_vec = reply.envelope_hash.ok_or_else(|| ThinClientError::Other("encrypt_write: envelope_hash is None".to_string()))?;
        let next_message_box_index = reply.next_message_box_index.ok_or_else(|| ThinClientError::Other("encrypt_write: next_message_box_index is None".to_string()))?;

        let envelope_hash: [u8; 32] = envelope_hash_vec.try_into().map_err(|_| {
            ThinClientError::Other("encrypt_write: envelope_hash must be exactly 32 bytes".to_string())
        })?;

        Ok(EncryptWriteResult {
            message_ciphertext,
            envelope_descriptor,
            envelope_hash,
            next_message_box_index,
        })
    }

    /// Sends an encrypted read or write request to a courier through the
    /// daemon's stop-and-wait ARQ and blocks until the operation
    /// completes, fails, or is cancelled via
    /// `cancel_resending_encrypted_message`. The daemon retransmits until
    /// the courier answers; see
    /// <https://katzenpost.network/docs/pigeonhole_explained/#the-pigeonhole-arq>
    /// for the retransmission behavior and per-operation round-trip costs.
    ///
    /// Reads and writes are both two-phased: the courier ACKs the query,
    /// and the daemon then collects the replica's answer with a fresh
    /// SURB. A write completes once a replica confirms the box is stored,
    /// retries temporary replica failures, and by default treats
    /// BoxAlreadyExists as idempotent success. A read decrypts the payload
    /// and returns the plaintext; by default a read retries BoxIdNotFound
    /// until the box is written.
    ///
    /// # Arguments
    /// * `read_cap` - Optional read capability (for read operations)
    /// * `write_cap` - Optional write capability (for write operations)
    /// * `message_box_index` - Current message box index being operated on (for read operations)
    /// * `reply_index` - Reply index for the operation (None for tombstone writes)
    /// * `envelope_descriptor` - Envelope descriptor from encrypt_read/encrypt_write
    /// * `message_ciphertext` - Encrypted message from encrypt_read/encrypt_write
    /// * `envelope_hash` - Envelope hash from encrypt_read/encrypt_write
    ///
    /// # Returns
    /// * `Ok(plaintext)` - For read operations, the decrypted plaintext message
    ///   (at most `PigeonholeGeometry.max_plaintext_payload_length` bytes).
    ///   For write operations, returns an empty vector on success.
    /// * `Err(ThinClientError)` on failure
    #[allow(clippy::too_many_arguments)]
    pub async fn start_resending_encrypted_message(
        &self,
        read_cap: Option<&[u8]>,
        write_cap: Option<&[u8]>,
        message_box_index: Option<&[u8]>,
        reply_index: Option<u8>,
        envelope_descriptor: &[u8],
        message_ciphertext: &[u8],
        envelope_hash: &[u8; 32]
    ) -> Result<StartResendingResult, ThinClientError> {
        self.start_resending_encrypted_message_with_options(
            read_cap,
            write_cap,
            message_box_index,
            reply_index,
            envelope_descriptor,
            message_ciphertext,
            envelope_hash,
            false,
            false,
        ).await
    }

    /// Behaves exactly like `start_resending_encrypted_message` save that
    /// it returns `ThinClientError::BoxAlreadyExists` when the replica
    /// reports the destination box has already been written, rather than
    /// swallowing the condition as idempotent success.
    ///
    /// An in-flight call may be cancelled via
    /// `cancel_resending_encrypted_message`.
    ///
    /// # Arguments
    /// Same as `start_resending_encrypted_message`
    ///
    /// # Returns
    /// * `Ok(plaintext)` on success
    /// * `Err(ThinClientError::BoxAlreadyExists)` if the box already contains data
    /// * `Err(ThinClientError)` on other failures
    #[allow(clippy::too_many_arguments)]
    pub async fn start_resending_encrypted_message_return_box_exists(
        &self,
        read_cap: Option<&[u8]>,
        write_cap: Option<&[u8]>,
        message_box_index: Option<&[u8]>,
        reply_index: Option<u8>,
        envelope_descriptor: &[u8],
        message_ciphertext: &[u8],
        envelope_hash: &[u8; 32]
    ) -> Result<StartResendingResult, ThinClientError> {
        self.start_resending_encrypted_message_with_options(
            read_cap,
            write_cap,
            message_box_index,
            reply_index,
            envelope_descriptor,
            message_ciphertext,
            envelope_hash,
            false,
            true,  // no_idempotent_box_already_exists
        ).await
    }

    /// Behaves exactly like `start_resending_encrypted_message` save that
    /// it disables the daemon's automatic retry of
    /// `ThinClientError::BoxIdNotFound`: the caller learns at once that
    /// the box has not been written yet, rather than blocking until it
    /// appears.
    ///
    /// An in-flight call may be cancelled via
    /// `cancel_resending_encrypted_message`.
    ///
    /// # Arguments
    /// Same as `start_resending_encrypted_message`
    ///
    /// # Returns
    /// * `Ok(plaintext)` on success
    /// * `Err(ThinClientError::BoxIdNotFound)` if the box does not exist (no automatic retries)
    /// * `Err(ThinClientError)` on other failures
    #[allow(clippy::too_many_arguments)]
    pub async fn start_resending_encrypted_message_no_retry(
        &self,
        read_cap: Option<&[u8]>,
        write_cap: Option<&[u8]>,
        message_box_index: Option<&[u8]>,
        reply_index: Option<u8>,
        envelope_descriptor: &[u8],
        message_ciphertext: &[u8],
        envelope_hash: &[u8; 32]
    ) -> Result<StartResendingResult, ThinClientError> {
        self.start_resending_encrypted_message_with_options(
            read_cap,
            write_cap,
            message_box_index,
            reply_index,
            envelope_descriptor,
            message_ciphertext,
            envelope_hash,
            true,  // no_retry_on_box_id_not_found
            false,
        ).await
    }

    /// Internal method with all options for start_resending_encrypted_message.
    #[allow(clippy::too_many_arguments)]
    async fn start_resending_encrypted_message_with_options(
        &self,
        read_cap: Option<&[u8]>,
        write_cap: Option<&[u8]>,
        message_box_index: Option<&[u8]>,
        reply_index: Option<u8>,
        envelope_descriptor: &[u8],
        message_ciphertext: &[u8],
        envelope_hash: &[u8; 32],
        no_retry_on_box_id_not_found: bool,
        no_idempotent_box_already_exists: bool,
    ) -> Result<StartResendingResult, ThinClientError> {
        let query_id = Self::new_query_id();

        let request_inner = StartResendingEncryptedMessageRequest {
            query_id: query_id.clone(),
            read_cap: read_cap.map(|rc| rc.to_vec()),
            write_cap: write_cap.map(|wc| wc.to_vec()),
            message_box_index: message_box_index.map(|mbi| mbi.to_vec()),
            reply_index,
            envelope_descriptor: envelope_descriptor.to_vec(),
            message_ciphertext: message_ciphertext.to_vec(),
            envelope_hash: envelope_hash.to_vec(),
            no_retry_on_box_id_not_found,
            no_idempotent_box_already_exists,
        };

        let request_value = serde_cbor::value::to_value(&request_inner)
            .map_err(ThinClientError::CborError)?;

        let mut request = BTreeMap::new();
        request.insert(Value::Text("start_resending_encrypted_message".to_string()), request_value);

        // Track in-flight request for replay on reconnect to new daemon instance
        let tracking_key = envelope_hash.to_vec();
        self.in_flight_resends.lock().await.insert(tracking_key.clone(), request.clone());

        // Use direct response routing (like Python's _send_and_wait)
        // This blocks until the daemon sends a reply with matching query_id
        let reply_map = match self.send_and_wait_direct(query_id, request).await {
            Ok(reply) => {
                self.in_flight_resends.lock().await.remove(&tracking_key);
                reply
            }
            Err(e) => {
                self.in_flight_resends.lock().await.remove(&tracking_key);
                return Err(e);
            }
        };

        // Parse the reply
        let reply: StartResendingEncryptedMessageReply = serde_cbor::value::from_value(Value::Map(reply_map))
            .map_err(ThinClientError::CborError)?;

        debug!("start_resending_encrypted_message: received reply, error_code={}, plaintext_len={}",
               reply.error_code, reply.plaintext.as_ref().map(|p| p.len()).unwrap_or(0));

        if reply.error_code != 0 {
            return Err(error_code_to_error(reply.error_code));
        }

        Ok(StartResendingResult {
            plaintext: reply.plaintext.unwrap_or_default(),
            courier_identity_hash: reply.courier_identity_hash,
            courier_queue_id: reply.courier_queue_id,
        })
    }

    /// Cancels ARQ resending for an encrypted message.
    ///
    /// The daemon stops retransmitting the operation identified by
    /// `envelope_hash`, the blocked `start_resending_encrypted_message`
    /// caller returns an error, and the operation is removed from
    /// in-flight tracking so it is not replayed after a reconnect.
    ///
    /// # Arguments
    /// * `envelope_hash` - Hash of the courier envelope to cancel
    ///
    /// # Returns
    /// * `Ok(())` on success
    /// * `Err(ThinClientError)` on failure
    pub async fn cancel_resending_encrypted_message(&self, envelope_hash: &[u8; 32]) -> Result<(), ThinClientError> {
        // Remove from in-flight tracking so it won't be replayed on reconnect
        self.in_flight_resends.lock().await.remove(&envelope_hash.to_vec());

        // If disconnected, just remove from tracking — daemon has no state to cancel
        if !self.is_connected() {
            return Ok(());
        }

        let query_id = Self::new_query_id();

        let request_inner = CancelResendingEncryptedMessageRequest {
            query_id: query_id.clone(),
            envelope_hash: envelope_hash.to_vec(),
        };

        let request_value = serde_cbor::value::to_value(&request_inner)
            .map_err(ThinClientError::CborError)?;

        let mut request = BTreeMap::new();
        request.insert(Value::Text("cancel_resending_encrypted_message".to_string()), request_value);

        let reply_map = self.send_and_wait_direct(query_id, request).await?;

        let reply: CancelResendingEncryptedMessageReply = serde_cbor::value::from_value(Value::Map(reply_map))
            .map_err(ThinClientError::CborError)?;

        if reply.error_code != 0 {
            return Err(ThinClientError::Other(format!("cancel_resending_encrypted_message failed with error code: {}", reply.error_code)));
        }

        Ok(())
    }

    /// Returns the message box index that follows `message_box_index` in
    /// its BACAP stream. The computation happens in the daemon and causes
    /// no mixnet traffic.
    ///
    /// Most callers never need this method: `encrypt_read`,
    /// `encrypt_write`, and the copy stream constructors already return
    /// the next index alongside their results.
    ///
    /// # Arguments
    /// * `message_box_index` - Current message box index to increment
    ///
    /// # Returns
    /// * `Ok(next_message_box_index)` - The incremented message box index
    /// * `Err(ThinClientError)` on failure
    pub async fn next_message_box_index(&self, message_box_index: &[u8]) -> Result<Vec<u8>, ThinClientError> {
        let query_id = Self::new_query_id();

        let request_inner = NextMessageBoxIndexRequest {
            query_id: query_id.clone(),
            message_box_index: message_box_index.to_vec(),
        };

        let request_value = serde_cbor::value::to_value(&request_inner)
            .map_err(ThinClientError::CborError)?;

        let mut request = BTreeMap::new();
        request.insert(Value::Text("next_message_box_index".to_string()), request_value);

        let reply_map = self.send_and_wait_direct(query_id, request).await?;

        let reply: NextMessageBoxIndexReply = serde_cbor::value::from_value(Value::Map(reply_map))
            .map_err(ThinClientError::CborError)?;

        if reply.error_code != 0 {
            return Err(ThinClientError::Other(format!("next_message_box_index failed with error code: {}", reply.error_code)));
        }

        let next_index = reply.next_message_box_index.ok_or_else(|| ThinClientError::Other("next_message_box_index: next_message_box_index is None".to_string()))?;
        Ok(next_index)
    }

    /// Returns the BACAP `Idx64` counter embedded in a `MessageBoxIndex`.
    ///
    /// Callers that persist `MessageBoxIndex` blobs across sessions can use this
    /// to order or compare two indices — e.g. to detect a duplicate ACK that
    /// would otherwise regress a write-cap's index — without having to peek at
    /// the binary layout themselves. The layout (first 8 bytes little-endian)
    /// is a BACAP implementation detail and must not be relied on outside the
    /// daemon.
    ///
    /// # Arguments
    /// * `message_box_index` - The `MessageBoxIndex` blob whose counter should be returned.
    ///
    /// # Returns
    /// * `Ok(counter)` - The BACAP `Idx64` value.
    /// * `Err(ThinClientError)` on failure.
    pub async fn get_message_box_index_counter(&self, message_box_index: &[u8]) -> Result<u64, ThinClientError> {
        let query_id = Self::new_query_id();

        let request_inner = GetMessageBoxIndexCounterRequest {
            query_id: query_id.clone(),
            message_box_index: message_box_index.to_vec(),
        };

        let request_value = serde_cbor::value::to_value(&request_inner)
            .map_err(ThinClientError::CborError)?;

        let mut request = BTreeMap::new();
        request.insert(Value::Text("get_message_box_index_counter".to_string()), request_value);

        let reply_map = self.send_and_wait_direct(query_id, request).await?;

        let reply: GetMessageBoxIndexCounterReply = serde_cbor::value::from_value(Value::Map(reply_map))
            .map_err(ThinClientError::CborError)?;

        if reply.error_code != 0 {
            return Err(ThinClientError::Other(format!("get_message_box_index_counter failed with error code: {}", reply.error_code)));
        }

        Ok(reply.counter)
    }

    /// Sends a copy command to a courier through the daemon's
    /// stop-and-wait ARQ and blocks until the courier acknowledges
    /// completion. The copy command hands the courier the write
    /// capability of a temporary copy stream; the courier executes the
    /// stream's envelopes to their destination boxes and tombstones the
    /// temporary stream. See
    /// <https://katzenpost.network/docs/pigeonhole_explained/#copy-commands>
    /// for the workflow and its all-or-nothing semantics.
    ///
    /// If `courier_identity_hash` and `courier_queue_id` are both
    /// provided, the copy command is pinned to that specific courier;
    /// otherwise the daemon picks one.
    ///
    /// An in-flight call may be cancelled via
    /// `cancel_resending_copy_command`.
    ///
    /// # Arguments
    /// * `write_cap` - Write capability for the temporary channel containing the data
    /// * `courier_identity_hash` - Optional identity hash of a specific courier to use
    /// * `courier_queue_id` - Optional queue ID for the specified courier
    ///
    /// # Returns
    /// * `Ok(())` on success
    /// * `Err(ThinClientError)` on failure
    pub async fn start_resending_copy_command(
        &self,
        write_cap: &[u8],
        courier_identity_hash: Option<&[u8]>,
        courier_queue_id: Option<&[u8]>
    ) -> Result<(), ThinClientError> {
        // Compute write cap hash for in-flight tracking (matches daemon-side hash)
        let tracking_key = Blake2b::<U32>::digest(write_cap).to_vec();

        let query_id = Self::new_query_id();

        let request_inner = StartResendingCopyCommandRequest {
            query_id: query_id.clone(),
            write_cap: write_cap.to_vec(),
            courier_identity_hash: courier_identity_hash.map(|h| h.to_vec()),
            courier_queue_id: courier_queue_id.map(|q| q.to_vec()),
        };

        let request_value = serde_cbor::value::to_value(&request_inner)
            .map_err(ThinClientError::CborError)?;

        let mut request = BTreeMap::new();
        request.insert(Value::Text("start_resending_copy_command".to_string()), request_value);

        // Track in-flight request for replay on reconnect to new daemon instance
        self.in_flight_resends.lock().await.insert(tracking_key.clone(), request.clone());

        let reply_map = match self.send_and_wait_direct(query_id, request).await {
            Ok(reply) => {
                self.in_flight_resends.lock().await.remove(&tracking_key);
                reply
            }
            Err(e) => {
                self.in_flight_resends.lock().await.remove(&tracking_key);
                return Err(e);
            }
        };

        let reply: StartResendingCopyCommandReply = serde_cbor::value::from_value(Value::Map(reply_map))
            .map_err(ThinClientError::CborError)?;

        if let Some(err) = copy_reply_to_error(&reply) {
            return Err(err);
        }

        Ok(())
    }

    /// Cancels ARQ resending for a copy command.
    ///
    /// The daemon stops retransmitting the copy command identified by
    /// `write_cap_hash` (the blake2b-256 hash of the serialized write
    /// capability), and the operation is removed from in-flight tracking
    /// so it is not replayed after a reconnect.
    ///
    /// # Arguments
    /// * `write_cap_hash` - Hash of the WriteCap used in start_resending_copy_command
    ///
    /// # Returns
    /// * `Ok(())` on success
    /// * `Err(ThinClientError)` on failure
    pub async fn cancel_resending_copy_command(&self, write_cap_hash: &[u8; 32]) -> Result<(), ThinClientError> {
        // Remove from in-flight tracking so it won't be replayed on reconnect
        self.in_flight_resends.lock().await.remove(&write_cap_hash.to_vec());

        // If disconnected, just remove from tracking — daemon has no state to cancel
        if !self.is_connected() {
            return Ok(());
        }

        let query_id = Self::new_query_id();

        let request_inner = CancelResendingCopyCommandRequest {
            query_id: query_id.clone(),
            write_cap_hash: write_cap_hash.to_vec(),
        };

        let request_value = serde_cbor::value::to_value(&request_inner)
            .map_err(ThinClientError::CborError)?;

        let mut request = BTreeMap::new();
        request.insert(Value::Text("cancel_resending_copy_command".to_string()), request_value);

        let reply_map = self.send_and_wait_direct(query_id, request).await?;

        let reply: CancelResendingCopyCommandReply = serde_cbor::value::from_value(Value::Map(reply_map))
            .map_err(ThinClientError::CborError)?;

        if reply.error_code != 0 {
            return Err(ThinClientError::Other(format!("cancel_resending_copy_command failed with error code: {}", reply.error_code)));
        }

        Ok(())
    }

    /// Packs a payload of arbitrary size (up to 10 MB) into properly sized
    /// `CopyStreamElement` chunks for one destination channel. Each chunk
    /// is a serialised `CopyStreamElement`, ready to be written to a box
    /// via `encrypt_write` followed by `start_resending_encrypted_message`;
    /// the caller marks the boundaries of the stream with the `is_start`
    /// and `is_last` flags.
    ///
    /// This method is stateless: no daemon state is kept between calls.
    /// It causes no mixnet traffic. See
    /// <https://katzenpost.network/docs/pigeonhole_explained/#copy-commands>
    /// for the copy command workflow the chunks feed into.
    ///
    /// Multiple calls can target the same destination stream by passing
    /// `next_dest_index` from the previous result as `dest_start_index`.
    ///
    /// # Arguments
    /// * `payload` - The data to be encoded into courier envelopes
    /// * `dest_write_cap` - Write capability for the destination channel
    /// * `dest_start_index` - Starting index in the destination channel
    /// * `is_start` - Whether this is the first call (sets IsStart on first element)
    /// * `is_last` - Whether this is the last payload in the sequence
    ///
    /// # Returns
    /// * `Ok(CreateEnvelopesResult)` - Contains envelopes and next_dest_index
    /// * `Err(ThinClientError)` on failure
    pub async fn create_courier_envelopes_from_payload(
        &self,
        payload: &[u8],
        dest_write_cap: &[u8],
        dest_start_index: &[u8],
        is_start: bool,
        is_last: bool
    ) -> Result<CreateEnvelopesResult, ThinClientError> {
        let query_id = Self::new_query_id();

        let request_inner = CreateCourierEnvelopesFromPayloadRequest {
            query_id: query_id.clone(),
            payload: payload.to_vec(),
            dest_write_cap: dest_write_cap.to_vec(),
            dest_start_index: dest_start_index.to_vec(),
            is_start,
            is_last,
        };

        let request_value = serde_cbor::value::to_value(&request_inner)
            .map_err(ThinClientError::CborError)?;

        let mut request = BTreeMap::new();
        request.insert(Value::Text("create_courier_envelopes_from_payload".to_string()), request_value);

        let reply_map = self.send_and_wait_direct(query_id, request).await?;

        let reply: CreateCourierEnvelopesFromPayloadReply = serde_cbor::value::from_value(Value::Map(reply_map))
            .map_err(ThinClientError::CborError)?;

        if reply.error_code != 0 {
            return Err(ThinClientError::Other(format!("create_courier_envelopes_from_payload failed with error code: {}", reply.error_code)));
        }

        Ok(CreateEnvelopesResult {
            envelopes: reply.envelopes.unwrap_or_default().into_iter().map(|b| b.into_vec()).collect(),
            buffer: Vec::new(),
            next_dest_index: reply.next_dest_index,
            next_dest_indices: None,
        })
    }

    /// Packs payloads bound for several destination channels into a single
    /// stream of `CopyStreamElement` chunks. This is more space-efficient
    /// than calling `create_courier_envelopes_from_payload` once per
    /// destination, because it avoids padding the final box of each
    /// destination independently.
    ///
    /// This method is stateless: the `buffer` argument carries any
    /// residual state across calls. Pass `None` for `buffer` on the first
    /// call and the `buffer` returned by the previous call thereafter;
    /// set `is_last` on the final call to flush the remainder.
    ///
    /// # Arguments
    /// * `destinations` - List of (payload, write_cap, start_index) tuples
    /// * `is_start` - Whether this is the first call in the sequence
    /// * `is_last` - Whether this is the last set of payloads in the sequence
    /// * `buffer` - Residual encoder buffer from a previous call, or None
    ///
    /// # Returns
    /// * `Ok(CreateEnvelopesResult)` - Contains envelopes and buffer for next call
    /// * `Err(ThinClientError)` on failure
    pub async fn create_courier_envelopes_from_multi_payload(
        &self,
        destinations: Vec<(&[u8], &[u8], &[u8])>,
        is_start: bool,
        is_last: bool,
        buffer: Option<Vec<u8>>,
    ) -> Result<CreateEnvelopesResult, ThinClientError> {
        let query_id = Self::new_query_id();

        let destinations_inner: Vec<EnvelopeDestination> = destinations
            .into_iter()
            .map(|(payload, write_cap, start_index)| EnvelopeDestination {
                payload: payload.to_vec(),
                write_cap: write_cap.to_vec(),
                start_index: start_index.to_vec(),
            })
            .collect();

        let request_inner = CreateCourierEnvelopesFromPayloadsRequest {
            query_id: query_id.clone(),
            destinations: destinations_inner,
            is_start,
            is_last,
            buffer,
        };

        let request_value = serde_cbor::value::to_value(&request_inner)
            .map_err(ThinClientError::CborError)?;

        let mut request = BTreeMap::new();
        request.insert(Value::Text("create_courier_envelopes_from_multi_payload".to_string()), request_value);

        let reply_map = self.send_and_wait_direct(query_id, request).await?;

        let reply: CreateCourierEnvelopesFromPayloadsReply = serde_cbor::value::from_value(Value::Map(reply_map))
            .map_err(ThinClientError::CborError)?;

        if reply.error_code != 0 {
            return Err(ThinClientError::Other(format!("create_courier_envelopes_from_multi_payload failed with error code: {}", reply.error_code)));
        }

        Ok(CreateEnvelopesResult {
            envelopes: reply.envelopes.unwrap_or_default().into_iter().map(|b| b.into_vec()).collect(),
            buffer: reply.buffer.unwrap_or_default(),
            next_dest_index: None,
            next_dest_indices: reply.next_dest_indices.map(|v| v.into_iter().map(|b| b.into_vec()).collect()),
        })
    }

    /// Packs tombstones for a consecutive range of destination boxes into
    /// `CopyStreamElement` chunks, combining tombstone creation with the
    /// copy stream encoding of `create_courier_envelopes_from_payload`.
    ///
    /// This method is stateless: the `buffer` argument carries any
    /// residual state across calls. Pass `None` for `buffer` on the first
    /// call and the `buffer` returned by the previous call thereafter;
    /// set `is_last` on the final call to flush the remainder.
    ///
    /// # Arguments
    /// * `dest_write_cap` - Write capability for the destination channel
    /// * `dest_start_index` - Starting index in the destination channel
    /// * `max_count` - Number of tombstones to create
    /// * `is_start` - Whether this is the first call in the sequence
    /// * `is_last` - Whether this is the last call in the sequence
    /// * `buffer` - Residual encoder buffer from a previous call, or None
    ///
    /// # Returns
    /// * `Ok(CreateEnvelopesResult)` - Contains envelopes, buffer, and next_dest_index
    /// * `Err(ThinClientError)` on failure
    pub async fn create_courier_envelopes_from_tombstone_range(
        &self,
        dest_write_cap: &[u8],
        dest_start_index: &[u8],
        max_count: u32,
        is_start: bool,
        is_last: bool,
        buffer: Option<Vec<u8>>,
    ) -> Result<CreateEnvelopesResult, ThinClientError> {
        let query_id = Self::new_query_id();

        let request_inner = CreateCourierEnvelopesFromTombstoneRangeRequest {
            query_id: query_id.clone(),
            dest_write_cap: dest_write_cap.to_vec(),
            dest_start_index: dest_start_index.to_vec(),
            max_count,
            is_start,
            is_last,
            buffer,
        };

        let request_value = serde_cbor::value::to_value(&request_inner)
            .map_err(ThinClientError::CborError)?;

        let mut request = BTreeMap::new();
        request.insert(Value::Text("create_courier_envelopes_from_tombstone_range".to_string()), request_value);

        let reply_map = self.send_and_wait_direct(query_id, request).await?;

        let reply: CreateCourierEnvelopesFromTombstoneRangeReply = serde_cbor::value::from_value(Value::Map(reply_map))
            .map_err(ThinClientError::CborError)?;

        if reply.error_code != 0 {
            return Err(ThinClientError::Other(format!("create_courier_envelopes_from_tombstone_range failed with error code: {}", reply.error_code)));
        }

        Ok(CreateEnvelopesResult {
            envelopes: reply.envelopes.unwrap_or_default().into_iter().map(|b| b.into_vec()).collect(),
            buffer: reply.buffer.unwrap_or_default(),
            next_dest_index: reply.next_dest_index,
            next_dest_indices: None,
        })
    }

}

/// A single tombstone envelope ready to be sent.
#[derive(Debug, Clone)]
pub struct TombstoneEnvelope {
    /// The encrypted tombstone payload.
    pub message_ciphertext: Vec<u8>,
    /// The envelope descriptor.
    pub envelope_descriptor: Vec<u8>,
    /// The envelope hash for cancellation.
    pub envelope_hash: Vec<u8>,
    /// The box index this envelope is for.
    pub box_index: Vec<u8>,
}

/// Result of a tombstone_range operation.
#[derive(Debug)]
pub struct TombstoneRangeResult {
    /// List of tombstone envelopes ready to be sent.
    pub envelopes: Vec<TombstoneEnvelope>,
    /// The next MessageBoxIndex after the last processed.
    pub next: Vec<u8>,
    /// Error message if the operation failed partway through.
    pub error: Option<String>,
}

impl ThinClient {
    /// Prepares the encrypted envelopes needed to tombstone a consecutive
    /// range of pigeonhole boxes beginning at the supplied
    /// `MessageBoxIndex`. A tombstone is a signed empty payload that
    /// deletes a box's contents; see
    /// <https://katzenpost.network/docs/pigeonhole_explained/#tombstones>.
    ///
    /// This method does not itself touch the network: it returns the
    /// envelopes for the caller to dispatch one by one, typically via
    /// `start_resending_encrypted_message`. To tombstone a single box,
    /// pass `max_count = 1`.
    ///
    /// If an error occurs while creating envelopes, a partial result is
    /// returned containing the envelopes created so far together with the
    /// next index and an error message, so the caller may resume or
    /// surface the failure as appropriate.
    ///
    /// # Arguments
    /// * `write_cap` - Write capability for the boxes
    /// * `start` - Starting MessageBoxIndex
    /// * `max_count` - Maximum number of boxes to tombstone
    ///
    /// # Returns
    /// * `TombstoneRangeResult` containing the envelopes and next index
    pub async fn tombstone_range(
        &self,
        write_cap: &[u8],
        start: &[u8],
        max_count: u32
    ) -> TombstoneRangeResult {
        if max_count == 0 {
            return TombstoneRangeResult {
                envelopes: Vec::new(),
                next: start.to_vec(),
                error: None,
            };
        }

        let mut cur = start.to_vec();
        let mut envelopes: Vec<TombstoneEnvelope> = Vec::with_capacity(tombstone_initial_capacity(max_count));

        while (envelopes.len() as u32) < max_count {
            match self.encrypt_write(&[], write_cap, &cur).await {
                Ok(result) => {
                    envelopes.push(TombstoneEnvelope {
                        message_ciphertext: result.message_ciphertext,
                        envelope_descriptor: result.envelope_descriptor,
                        envelope_hash: result.envelope_hash.to_vec(),
                        box_index: cur.clone(),
                    });
                    cur = result.next_message_box_index;
                }
                Err(e) => {
                    let count = envelopes.len();
                    return TombstoneRangeResult {
                        envelopes,
                        next: cur,
                        error: Some(format!("Error creating tombstone at index {}: {:?}", count, e)),
                    };
                }
            }
        }

        TombstoneRangeResult {
            envelopes,
            next: cur,
            error: None,
        }
    }
}

// ========================================================================
// Contact Voucher API Methods
// ========================================================================

impl ThinClient {
    /// Mints a Voucher from the joiner's MessageStream write cap.
    ///
    /// The result carries the Voucher to hand the inductor out of band, the
    /// payload to publish to VoucherStream box 0, the rendezvous stream caps,
    /// and the reply keypair. Persist `voucher_secret_key` to open the
    /// inductor's reply later.
    pub async fn voucher_mint(
        &self,
        message_write_cap: &[u8],
        display_name: &str,
    ) -> Result<VoucherMintResult, ThinClientError> {
        self.voucher_mint_form(message_write_cap, display_name, 0).await
    }

    /// Mints a Voucher, as [`ThinClient::voucher_mint`] does, in the chosen
    /// VoucherPayload form.
    ///
    /// # Arguments
    /// * `message_write_cap` - the joiner's MessageStream write cap.
    /// * `display_name` - the joiner's chosen display name.
    /// * `form` - [`VOUCHER_FORM_LONG`], to join a group whose inductors only
    ///   read the long form, or [`VOUCHER_FORM_COMPACT`]; 0 lets the daemon
    ///   choose, which is the compact form.
    ///
    /// # Returns
    /// The Voucher, the payload to publish to VoucherStream box 0, the
    /// rendezvous stream caps and the reply keypair.
    ///
    /// # Errors
    /// The daemon's error (for instance for a malformed write cap), or a
    /// connection or decoding error.
    pub async fn voucher_mint_form(
        &self,
        message_write_cap: &[u8],
        display_name: &str,
        form: u8,
    ) -> Result<VoucherMintResult, ThinClientError> {
        let query_id = Self::new_query_id();
        let request_inner = VoucherMintRequest {
            query_id: query_id.clone(),
            message_write_cap: message_write_cap.to_vec(),
            display_name: display_name.to_string(),
            form,
        };
        let request_value = serde_cbor::value::to_value(&request_inner)
            .map_err(ThinClientError::CborError)?;
        let mut request = BTreeMap::new();
        request.insert(Value::Text("voucher_mint".to_string()), request_value);

        let reply_map = self.send_and_wait_direct(query_id, request).await?;
        let reply: VoucherMintReply = serde_cbor::value::from_value(Value::Map(reply_map))
            .map_err(ThinClientError::CborError)?;
        if reply.error_code != 0 {
            return Err(error_code_to_error(reply.error_code));
        }
        Ok(VoucherMintResult {
            voucher: reply.voucher.ok_or_else(|| ThinClientError::Other("voucher_mint: voucher is None".to_string()))?,
            voucher_payload: reply.voucher_payload.ok_or_else(|| ThinClientError::Other("voucher_mint: voucher_payload is None".to_string()))?,
            voucher_write_cap: reply.voucher_write_cap.ok_or_else(|| ThinClientError::Other("voucher_mint: voucher_write_cap is None".to_string()))?,
            voucher_read_cap: reply.voucher_read_cap.ok_or_else(|| ThinClientError::Other("voucher_mint: voucher_read_cap is None".to_string()))?,
            voucher_secret_key: reply.voucher_secret_key.ok_or_else(|| ThinClientError::Other("voucher_mint: voucher_secret_key is None".to_string()))?,
            voucher_public_key: reply.voucher_public_key.ok_or_else(|| ThinClientError::Other("voucher_mint: voucher_public_key is None".to_string()))?,
        })
    }

    /// Verifies a published VoucherPayload and seals a reply to the joiner.
    ///
    /// The result carries the joiner's salt-mutated read cap (the live read
    /// cap to hand the group), the sealed reply to write to VoucherStream
    /// box 1, and the salt the inductor minted.
    pub async fn voucher_induct(
        &self,
        voucher: &[u8],
        voucher_payload: &[u8],
        who_reply: &[u8],
    ) -> Result<VoucherInductResult, ThinClientError> {
        let query_id = Self::new_query_id();
        let request_inner = VoucherInductRequest {
            query_id: query_id.clone(),
            voucher: voucher.to_vec(),
            voucher_payload: voucher_payload.to_vec(),
            who_reply: who_reply.to_vec(),
        };
        let request_value = serde_cbor::value::to_value(&request_inner)
            .map_err(ThinClientError::CborError)?;
        let mut request = BTreeMap::new();
        request.insert(Value::Text("voucher_induct".to_string()), request_value);

        let reply_map = self.send_and_wait_direct(query_id, request).await?;
        let reply: VoucherInductReply = serde_cbor::value::from_value(Value::Map(reply_map))
            .map_err(ThinClientError::CborError)?;
        if reply.error_code != 0 {
            return Err(error_code_to_error(reply.error_code));
        }
        Ok(VoucherInductResult {
            display_name: reply.display_name,
            mutated_message_read_cap: reply.mutated_message_read_cap.ok_or_else(|| ThinClientError::Other("voucher_induct: mutated_message_read_cap is None".to_string()))?,
            sealed_reply: reply.sealed_reply.ok_or_else(|| ThinClientError::Other("voucher_induct: sealed_reply is None".to_string()))?,
            voucher_write_cap: reply.voucher_write_cap.ok_or_else(|| ThinClientError::Other("voucher_induct: voucher_write_cap is None".to_string()))?,
            voucher_read_cap: reply.voucher_read_cap.ok_or_else(|| ThinClientError::Other("voucher_induct: voucher_read_cap is None".to_string()))?,
            salt: reply.salt.ok_or_else(|| ThinClientError::Other("voucher_induct: salt is None".to_string()))?,
        })
    }

    /// Opens the inductor's sealed reply with the joiner's voucher secret key,
    /// recovers the salt, and mutates the joiner's MessageStream write cap by
    /// it. The result carries the opaque WhoReply, the salt, and the
    /// salt-mutated write cap with which the joiner writes real messages.
    pub async fn voucher_open(
        &self,
        voucher_secret_key: &[u8],
        sealed_reply: &[u8],
        message_write_cap: &[u8],
    ) -> Result<VoucherOpenResult, ThinClientError> {
        let query_id = Self::new_query_id();
        let request_inner = VoucherOpenRequest {
            query_id: query_id.clone(),
            voucher_secret_key: voucher_secret_key.to_vec(),
            sealed_reply: sealed_reply.to_vec(),
            message_write_cap: message_write_cap.to_vec(),
        };
        let request_value = serde_cbor::value::to_value(&request_inner)
            .map_err(ThinClientError::CborError)?;
        let mut request = BTreeMap::new();
        request.insert(Value::Text("voucher_open".to_string()), request_value);

        let reply_map = self.send_and_wait_direct(query_id, request).await?;
        let reply: VoucherOpenReply = serde_cbor::value::from_value(Value::Map(reply_map))
            .map_err(ThinClientError::CborError)?;
        if reply.error_code != 0 {
            return Err(error_code_to_error(reply.error_code));
        }
        Ok(VoucherOpenResult {
            who_reply: reply.who_reply.ok_or_else(|| ThinClientError::Other("voucher_open: who_reply is None".to_string()))?,
            salt: reply.salt.ok_or_else(|| ThinClientError::Other("voucher_open: salt is None".to_string()))?,
            mutated_message_write_cap: reply.mutated_message_write_cap.ok_or_else(|| ThinClientError::Other("voucher_open: mutated_message_write_cap is None".to_string()))?,
        })
    }

    /// Derives the VoucherStream caps from the Voucher, which the inductor
    /// needs to read box 0 before inducting.
    pub async fn voucher_derive_stream(
        &self,
        voucher: &[u8],
    ) -> Result<VoucherStreamResult, ThinClientError> {
        let query_id = Self::new_query_id();
        let request_inner = VoucherDeriveStreamRequest {
            query_id: query_id.clone(),
            voucher: voucher.to_vec(),
        };
        let request_value = serde_cbor::value::to_value(&request_inner)
            .map_err(ThinClientError::CborError)?;
        let mut request = BTreeMap::new();
        request.insert(Value::Text("voucher_derive_stream".to_string()), request_value);

        let reply_map = self.send_and_wait_direct(query_id, request).await?;
        let reply: VoucherDeriveStreamReply = serde_cbor::value::from_value(Value::Map(reply_map))
            .map_err(ThinClientError::CborError)?;
        if reply.error_code != 0 {
            return Err(error_code_to_error(reply.error_code));
        }
        Ok(VoucherStreamResult {
            voucher_write_cap: reply.voucher_write_cap.ok_or_else(|| ThinClientError::Other("voucher_derive_stream: voucher_write_cap is None".to_string()))?,
            voucher_read_cap: reply.voucher_read_cap.ok_or_else(|| ThinClientError::Other("voucher_derive_stream: voucher_read_cap is None".to_string()))?,
        })
    }
}

// ========================================================================
// NIKE and sealed boxes: the daemon does the cryptography
// ========================================================================

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct NikeGenerateKeyPairRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    nike_scheme: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct NikeGenerateKeyPairReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(default, with = "optional_bytes")]
    public_key: Option<Vec<u8>>,
    #[serde(default, with = "optional_bytes")]
    private_key: Option<Vec<u8>>,
    #[serde(default)]
    error_code: u8,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct NikeDeriveSecretRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    nike_scheme: String,
    #[serde(with = "serde_bytes")]
    private_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    public_key: Vec<u8>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct NikeDeriveSecretReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(default, with = "optional_bytes")]
    shared_secret: Option<Vec<u8>>,
    #[serde(default)]
    error_code: u8,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct BoxSealRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    nike_scheme: String,
    #[serde(with = "serde_bytes")]
    public_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    plaintext: Vec<u8>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct BoxSealReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(default, with = "optional_bytes")]
    ciphertext: Option<Vec<u8>>,
    #[serde(default)]
    error_code: u8,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct BoxOpenRequest {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    nike_scheme: String,
    #[serde(with = "serde_bytes")]
    private_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct BoxOpenReply {
    #[serde(with = "serde_bytes")]
    query_id: Vec<u8>,
    #[serde(default, with = "optional_bytes")]
    plaintext: Option<Vec<u8>>,
    #[serde(default)]
    error_code: u8,
}

/// A NIKE keypair from nike_generate_key_pair, as hpqc encodes its keys.
#[derive(Clone)]
pub struct NikeKeyPair {
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
}

impl std::fmt::Debug for NikeKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NikeKeyPair").field("public_key", &self.public_key).finish_non_exhaustive()
    }
}

fn required(v: Option<Vec<u8>>, what: &str) -> Result<Vec<u8>, ThinClientError> {
    v.ok_or_else(|| ThinClientError::Other(format!("{what} is None")))
}

impl ThinClient {
    /// Sends a request served locally by the daemon and decodes its reply.
    async fn local_query<Req: serde::Serialize, Reply: serde::de::DeserializeOwned>(
        &self,
        key: &str,
        query_id: Vec<u8>,
        req: &Req,
    ) -> Result<Reply, ThinClientError> {
        let request_value = serde_cbor::value::to_value(req).map_err(ThinClientError::CborError)?;
        let mut request = BTreeMap::new();
        request.insert(Value::Text(key.to_string()), request_value);
        let reply_map = self.send_and_wait_direct(query_id, request).await?;
        if let Some(Value::Integer(code)) = reply_map.get(&Value::Text("error_code".to_string()))
            && *code != 0
        {
            return Err(error_code_to_error(*code as u8));
        }
        serde_cbor::value::from_value(Value::Map(reply_map)).map_err(ThinClientError::CborError)
    }

    /// Generates a keypair for the NIKE named by `nike_scheme`, e.g.
    /// "X25519-CTIDH1024". The daemon does the cryptography and keeps nothing.
    pub async fn nike_generate_key_pair(&self, nike_scheme: &str) -> Result<NikeKeyPair, ThinClientError> {
        let query_id = Self::new_query_id();
        let req = NikeGenerateKeyPairRequest { query_id: query_id.clone(), nike_scheme: nike_scheme.to_string() };
        let reply: NikeGenerateKeyPairReply = self.local_query("nike_generate_key_pair", query_id, &req).await?;
        Ok(NikeKeyPair {
            public_key: required(reply.public_key, "nike_generate_key_pair: public_key")?,
            private_key: required(reply.private_key, "nike_generate_key_pair: private_key")?,
        })
    }

    /// Derives the shared secret of `private_key` and the peer's
    /// `public_key`. A degenerate (all zero) secret is an error.
    pub async fn nike_derive_secret(
        &self,
        nike_scheme: &str,
        private_key: &[u8],
        public_key: &[u8],
    ) -> Result<Vec<u8>, ThinClientError> {
        let query_id = Self::new_query_id();
        let req = NikeDeriveSecretRequest {
            query_id: query_id.clone(),
            nike_scheme: nike_scheme.to_string(),
            private_key: private_key.to_vec(),
            public_key: public_key.to_vec(),
        };
        let reply: NikeDeriveSecretReply = self.local_query("nike_derive_secret", query_id, &req).await?;
        required(reply.shared_secret, "nike_derive_secret: shared_secret")
    }

    /// Seals `plaintext` to a NIKE public key with hpqc's sealedbox.
    pub async fn box_seal(&self, nike_scheme: &str, public_key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, ThinClientError> {
        let query_id = Self::new_query_id();
        let req = BoxSealRequest {
            query_id: query_id.clone(),
            nike_scheme: nike_scheme.to_string(),
            public_key: public_key.to_vec(),
            plaintext: plaintext.to_vec(),
        };
        let reply: BoxSealReply = self.local_query("box_seal", query_id, &req).await?;
        required(reply.ciphertext, "box_seal: ciphertext")
    }

    /// Opens a box sealed with box_seal, with the recipient's NIKE private key.
    pub async fn box_open(&self, nike_scheme: &str, private_key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, ThinClientError> {
        let query_id = Self::new_query_id();
        let req = BoxOpenRequest {
            query_id: query_id.clone(),
            nike_scheme: nike_scheme.to_string(),
            private_key: private_key.to_vec(),
            ciphertext: ciphertext.to_vec(),
        };
        let reply: BoxOpenReply = self.local_query("box_open", query_id, &req).await?;
        required(reply.plaintext, "box_open: plaintext")
    }
}

#[cfg(test)]
mod redacted_debug_tests {
    use super::*;

    #[test]
    fn keypair_result_debug_hides_caps() {
        let write_cap = vec![0xAB; 8];
        let read_cap = vec![0xCD; 8];
        let r = KeypairResult { write_cap: write_cap.clone(), read_cap: read_cap.clone(), first_message_index: vec![7; 4] };
        for out in [format!("{r:?}"), format!("{r:#?}")] {
            assert!(out.contains("KeypairResult"), "{out}");
            assert!(out.contains("write_cap") && out.contains("[8 bytes]"), "{out}");
            for cap in [&write_cap, &read_cap] {
                for leak in [format!("{cap:?}"), format!("{cap:#?}"), format!("{:?}", cap[0])] {
                    assert!(!out.contains(&leak), "{leak} leaked in {out}");
                }
            }
        }
    }
}

#[cfg(test)]
mod sack_request_tests {
    use super::*;

    fn map_keys(value: Value) -> Vec<String> {
        match value {
            Value::Map(m) => m
                .into_keys()
                .filter_map(|k| match k {
                    Value::Text(s) => Some(s),
                    _ => None,
                })
                .collect(),
            _ => panic!("expected a CBOR map"),
        }
    }

    // The daemon decodes these requests by CBOR field name; a rename here that
    // drifts from the Go `cbor:"..."` tags would silently break interop, so we
    // pin the wire field names.
    #[test]
    fn voucher_mint_request_field_names() {
        let req = VoucherMintRequest {
            query_id: vec![1],
            message_write_cap: vec![2],
            display_name: "bob".to_string(),
            form: 0,
        };
        let keys = map_keys(serde_cbor::value::to_value(&req).unwrap());
        for expected in ["query_id", "message_write_cap", "display_name"] {
            assert!(keys.iter().any(|k| k == expected), "missing field {expected}, got {keys:?}");
        }
        assert!(!keys.iter().any(|k| k == "form"), "form 0 must be left out, got {keys:?}");
    }

    #[test]
    fn voucher_mint_request_form() {
        let req = VoucherMintRequest {
            query_id: vec![1],
            message_write_cap: vec![2],
            display_name: "bob".to_string(),
            form: VOUCHER_FORM_LONG,
        };
        let Value::Map(m) = serde_cbor::value::to_value(&req).unwrap() else { panic!("not a map") };
        assert_eq!(m.get(&Value::Text("form".to_string())), Some(&Value::Integer(1)));
    }

    #[test]
    fn voucher_induct_request_field_names() {
        let req = VoucherInductRequest {
            query_id: vec![1],
            voucher: vec![2],
            voucher_payload: vec![3],
            who_reply: vec![4],
        };
        let keys = map_keys(serde_cbor::value::to_value(&req).unwrap());
        for expected in ["query_id", "voucher", "voucher_payload", "who_reply"] {
            assert!(keys.iter().any(|k| k == expected), "missing field {expected}, got {keys:?}");
        }
    }

    #[test]
    fn voucher_open_request_field_names() {
        let req = VoucherOpenRequest {
            query_id: vec![1],
            voucher_secret_key: vec![2],
            sealed_reply: vec![3],
            message_write_cap: vec![4],
        };
        let keys = map_keys(serde_cbor::value::to_value(&req).unwrap());
        for expected in ["query_id", "voucher_secret_key", "sealed_reply", "message_write_cap"] {
            assert!(keys.iter().any(|k| k == expected), "missing field {expected}, got {keys:?}");
        }
    }

    fn seq(start: u8, n: usize) -> Vec<u8> {
        (0..n).map(|i| start.wrapping_add(i as u8)).collect()
    }

    fn vector_body(section: &str, name: &str) -> Vec<u8> {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/vectors.json")).unwrap();
        let e = v[section].as_array().unwrap().iter().find(|e| e["name"] == name).unwrap();
        hex::decode(e["body"].as_str().unwrap()).unwrap()
    }

    // The requests encode byte for byte as the Go reference's vectors.
    #[test]
    fn box_requests_match_go_vectors() {
        let q = seq(0x20, 16);
        let s = "X25519-CTIDH1024".to_string();
        let cases = [
            ("nike_generate_key_pair", serde_cbor::to_vec(&NikeGenerateKeyPairRequest { query_id: q.clone(), nike_scheme: s.clone() })),
            ("nike_derive_secret", serde_cbor::to_vec(&NikeDeriveSecretRequest {
                query_id: q.clone(), nike_scheme: s.clone(), private_key: seq(0x91, 32), public_key: seq(0xa1, 32) })),
            ("box_seal", serde_cbor::to_vec(&BoxSealRequest {
                query_id: q.clone(), nike_scheme: s.clone(), public_key: seq(0xa1, 32), plaintext: seq(0xb1, 16) })),
            ("box_open", serde_cbor::to_vec(&BoxOpenRequest {
                query_id: q.clone(), nike_scheme: s.clone(), private_key: seq(0x91, 32), ciphertext: seq(0xc1, 48) })),
        ];
        for (name, got) in cases {
            assert_eq!(hex::encode(got.unwrap()), hex::encode(vector_body("requests", name)), "{name}");
        }
    }

    #[test]
    fn box_replies_decode_go_vectors() {
        let r: NikeGenerateKeyPairReply = serde_cbor::from_slice(&vector_body("responses", "nike_generate_key_pair_reply")).unwrap();
        assert_eq!((r.public_key, r.private_key), (Some(seq(0xa1, 32)), Some(seq(0x91, 32))));
        let r: NikeDeriveSecretReply = serde_cbor::from_slice(&vector_body("responses", "nike_derive_secret_reply")).unwrap();
        assert_eq!(r.shared_secret, Some(seq(0xd1, 32)));
        let r: BoxSealReply = serde_cbor::from_slice(&vector_body("responses", "box_seal_reply")).unwrap();
        assert_eq!(r.ciphertext, Some(seq(0xc1, 48)));
        let r: BoxOpenReply = serde_cbor::from_slice(&vector_body("responses", "box_open_reply")).unwrap();
        assert_eq!(r.plaintext, Some(seq(0xb1, 16)));
        let r: BoxOpenReply = serde_cbor::from_slice(&vector_body("responses", "box_open_reply_err")).unwrap();
        assert_eq!(r.error_code, 3);
    }

    #[test]
    fn box_request_field_names() {
        let cases = [
            (serde_cbor::value::to_value(NikeGenerateKeyPairRequest { query_id: vec![1], nike_scheme: "X".into() }).unwrap(),
             vec!["query_id", "nike_scheme"]),
            (serde_cbor::value::to_value(NikeDeriveSecretRequest { query_id: vec![1], nike_scheme: "X".into(), private_key: vec![2], public_key: vec![3] }).unwrap(),
             vec!["query_id", "nike_scheme", "private_key", "public_key"]),
            (serde_cbor::value::to_value(BoxSealRequest { query_id: vec![1], nike_scheme: "X".into(), public_key: vec![2], plaintext: vec![3] }).unwrap(),
             vec!["query_id", "nike_scheme", "public_key", "plaintext"]),
            (serde_cbor::value::to_value(BoxOpenRequest { query_id: vec![1], nike_scheme: "X".into(), private_key: vec![2], ciphertext: vec![3] }).unwrap(),
             vec!["query_id", "nike_scheme", "private_key", "ciphertext"]),
        ];
        for (value, expected) in cases {
            let mut keys = map_keys(value);
            keys.sort();
            let mut expected: Vec<String> = expected.into_iter().map(String::from).collect();
            expected.sort();
            assert_eq!(keys, expected);
        }
    }

    #[test]
    fn voucher_derive_stream_request_field_names() {
        let req = VoucherDeriveStreamRequest {
            query_id: vec![1],
            voucher: vec![2],
        };
        let keys = map_keys(serde_cbor::value::to_value(&req).unwrap());
        for expected in ["query_id", "voucher"] {
            assert!(keys.iter().any(|k| k == expected), "missing field {expected}, got {keys:?}");
        }
    }
}
/// Initial capacity for `tombstone_range`, capped so a large caller-supplied
/// `max_count` cannot force a huge allocation before any envelope exists.
fn tombstone_initial_capacity(max_count: u32) -> usize {
    max_count.min(64) as usize
}

#[cfg(test)]
mod tombstone_capacity_tests {
    use super::tombstone_initial_capacity;

    #[test]
    fn large_max_count_gets_small_initial_capacity() {
        assert_eq!(tombstone_initial_capacity(u32::MAX), 64);
        assert_eq!(tombstone_initial_capacity(3), 3);
    }
}
