//! BitChat binary frames, versions 1 and 2, derived from upstream's
//! `BinaryProtocol.swift` and `BitchatPacket.swift` and checked against the
//! golden vectors. Every multi-byte integer is big-endian.
//!
//! ```text
//! version 1 header (14 bytes)         version 2 header (16 bytes)
//!   version      u8                     version      u8
//!   type         u8                     type         u8
//!   ttl          u8                     ttl          u8
//!   timestamp    u64 (ms)               timestamp    u64 (ms)
//!   flags        u8                     flags        u8
//!   payload len  u16                    payload len  u32
//!
//! then, in order:
//!   sender id     8 bytes
//!   recipient id  8 bytes          only if flags & 0x01
//!   route         u8 count + count * 8 bytes
//!                                  only in version 2, only if flags & 0x08
//!   payload       "payload len" bytes
//!   signature     64 bytes         only if flags & 0x02
//!
//! flags: 0x01 recipient, 0x02 signature, 0x04 payload compressed,
//!        0x08 route (version 2 only), 0x10 RSR; 0xE0 reserved.
//! ```
//!
//! The payload length counts the payload only, never the route or the
//! signature. Compressed payloads start with the original size (two bytes
//! in v1, four in v2), followed by a raw DEFLATE stream.
//! The whole frame is optionally padded to a block size, see [`pad`].
//!
//! [`Frame::payload`] always holds the payload exactly as it is on the wire,
//! including that size prefix. DEFLATE output differs between encoders and
//! clients disagree on whether to compress, and a signature covers the
//! compressed bytes the originator sent, so a relay must forward them
//! unchanged. [`Frame::decoded_payload`] inflates on demand.

use std::borrow::Cow;

use sha2::{Digest, Sha256};

pub const FLAG_HAS_RECIPIENT: u8 = 0x01;
pub const FLAG_HAS_SIGNATURE: u8 = 0x02;
pub const FLAG_COMPRESSED: u8 = 0x04;
/// Only meaningful in version 2; version 1 decoders ignore it.
pub const FLAG_HAS_ROUTE: u8 = 0x08;
/// Route-sensitive relay marker. Mutable in transit, never signed.
pub const FLAG_RSR: u8 = 0x10;

const V1_HEADER_LEN: usize = 14;
const V2_HEADER_LEN: usize = 16;
const ID_LEN: usize = 8;
const SIGNATURE_LEN: usize = 64;

/// Largest payload any frame may declare: a 1 MiB file plus two maximal TLV
/// strings and the widest frame envelope (upstream `FileTransferLimits`).
const MAX_FRAMED_PAYLOAD: usize =
    1024 * 1024 + 18 + 2 * 65_535 + V2_HEADER_LEN + 2 * ID_LEN + SIGNATURE_LEN;

/// Upstream's expansion ceiling for raw DEFLATE, and the tighter one for
/// media-class frames (`PacketPayloadLimits`).
const MAX_DEFLATE_RATIO: usize = 1032;
const MAX_MEDIA_DEFLATE_RATIO: usize = 32;

/// Message type byte. Values upstream does not name are kept in
/// [`MessageType::Unknown`] so a frame can be relayed unchanged.
///
/// Always build it with [`From<u8>`]: `Unknown` must never hold a value that
/// has a named variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageType {
    Announce,
    Message,
    Leave,
    CourierEnvelope,
    RequestSync,
    NoiseHandshake,
    NoiseEncrypted,
    Fragment,
    FileTransfer,
    BoardPost,
    PrekeyBundle,
    GroupMessage,
    Ping,
    Pong,
    NostrCarrier,
    VoiceFrame,
    AnnounceV2,
    Unknown(u8),
}

impl From<u8> for MessageType {
    fn from(value: u8) -> Self {
        match value {
            0x01 => Self::Announce,
            0x02 => Self::Message,
            0x03 => Self::Leave,
            0x04 => Self::CourierEnvelope,
            0x10 => Self::NoiseHandshake,
            0x11 => Self::NoiseEncrypted,
            0x20 => Self::Fragment,
            0x21 => Self::RequestSync,
            0x22 => Self::FileTransfer,
            0x23 => Self::BoardPost,
            0x24 => Self::PrekeyBundle,
            0x25 => Self::GroupMessage,
            0x26 => Self::Ping,
            0x27 => Self::Pong,
            0x28 => Self::NostrCarrier,
            0x29 => Self::VoiceFrame,
            0x2C => Self::AnnounceV2,
            other => Self::Unknown(other),
        }
    }
}

impl From<MessageType> for u8 {
    fn from(value: MessageType) -> Self {
        match value {
            MessageType::Announce => 0x01,
            MessageType::Message => 0x02,
            MessageType::Leave => 0x03,
            MessageType::CourierEnvelope => 0x04,
            MessageType::NoiseHandshake => 0x10,
            MessageType::NoiseEncrypted => 0x11,
            MessageType::Fragment => 0x20,
            MessageType::RequestSync => 0x21,
            MessageType::FileTransfer => 0x22,
            MessageType::BoardPost => 0x23,
            MessageType::PrekeyBundle => 0x24,
            MessageType::GroupMessage => 0x25,
            MessageType::Ping => 0x26,
            MessageType::Pong => 0x27,
            MessageType::NostrCarrier => 0x28,
            MessageType::VoiceFrame => 0x29,
            MessageType::AnnounceV2 => 0x2C,
            MessageType::Unknown(other) => other,
        }
    }
}

impl MessageType {
    /// Upstream's name for the type, `"unknown"` for unnamed values.
    pub fn name(self) -> &'static str {
        match self {
            Self::Announce => "announce",
            Self::Message => "message",
            Self::Leave => "leave",
            Self::CourierEnvelope => "courierEnvelope",
            Self::RequestSync => "requestSync",
            Self::NoiseHandshake => "noiseHandshake",
            Self::NoiseEncrypted => "noiseEncrypted",
            Self::Fragment => "fragment",
            Self::FileTransfer => "fileTransfer",
            Self::BoardPost => "boardPost",
            Self::PrekeyBundle => "prekeyBundle",
            Self::GroupMessage => "groupMessage",
            Self::Ping => "ping",
            Self::Pong => "pong",
            Self::NostrCarrier => "nostrCarrier",
            Self::VoiceFrame => "voiceFrame",
            Self::AnnounceV2 => "announceV2",
            Self::Unknown(_) => "unknown",
        }
    }

    /// Largest decoded payload accepted for the type, compressed or not
    /// (upstream `PacketPayloadLimits.maxPayloadBytes`).
    pub(crate) fn max_payload_len(self) -> usize {
        match self {
            Self::FileTransfer | Self::NoiseEncrypted => MAX_FRAMED_PAYLOAD,
            Self::Message | Self::GroupMessage | Self::Unknown(_) => 128 * 1024,
            Self::CourierEnvelope | Self::NostrCarrier => 64 * 1024,
            Self::RequestSync => 8 * 1024,
            Self::Fragment => 1280,
            Self::Announce
            | Self::AnnounceV2
            | Self::Leave
            | Self::BoardPost
            | Self::PrekeyBundle
            | Self::VoiceFrame
            | Self::NoiseHandshake
            | Self::Ping
            | Self::Pong => 4 * 1024,
        }
    }

    fn max_deflate_ratio(self) -> usize {
        match self {
            Self::FileTransfer | Self::NoiseEncrypted => MAX_MEDIA_DEFLATE_RATIO,
            _ => MAX_DEFLATE_RATIO,
        }
    }
}

/// Why bytes could not be decoded into, or encoded from, a [`Frame`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    #[error("frame truncated: needed {needed} more bytes, {available} available")]
    Truncated { needed: usize, available: usize },
    #[error("unsupported frame version {0}")]
    UnsupportedVersion(u8),
    #[error("{length} payload bytes exceed the {limit} byte limit for this message type")]
    PayloadLimitExceeded { length: usize, limit: usize },
    #[error("invalid compressed payload: {0}")]
    Payload(#[from] PayloadError),
    #[error("{0} bytes follow the end of the frame")]
    TrailingBytes(usize),
    #[error("payload of {length} bytes does not fit the {max} byte length field")]
    PayloadTooLong { length: usize, max: u64 },
    #[error("route of {0} hops does not fit the one byte hop count")]
    RouteTooLong(usize),
    #[error("version 1 frames cannot carry a route")]
    RouteNotSupported,
}

/// Why a compressed payload is not acceptable or cannot be inflated.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PayloadError {
    #[error("payload is shorter than its original-size field")]
    MissingOriginalSize,
    #[error("payload has no DEFLATE stream")]
    EmptyStream,
    #[error("declared original size is zero")]
    EmptyOriginal,
    #[error("{declared} bytes exceed the {limit} byte limit for this message type")]
    SizeLimit { declared: usize, limit: usize },
    #[error("{declared} bytes cannot come from {compressed} compressed bytes")]
    ImpossibleRatio { declared: usize, compressed: usize },
    #[error("DEFLATE stream is invalid: {0}")]
    Inflate(String),
    #[error("stream inflates to {actual} bytes but declares {declared}")]
    SizeMismatch { declared: usize, actual: usize },
}

/// A decoded BitChat frame. Decoding does not authenticate anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub version: u8,
    pub message_type: MessageType,
    pub ttl: u8,
    pub timestamp_ms: u64,
    /// The complete wire flags on decode. On encode the recipient, signature
    /// and (version 2) route bits follow the fields below; the compressed,
    /// RSR and reserved bits, and the route bit of a version 1 frame, are
    /// written as given. A relay sets or clears [`FLAG_RSR`] here.
    pub flags: u8,
    pub sender_id: [u8; 8],
    pub recipient_id: Option<[u8; 8]>,
    /// Source route hops. Empty for version 1.
    pub route: Vec<[u8; 8]>,
    /// The payload as on the wire: for a frame with [`FLAG_COMPRESSED`] the
    /// original-size field plus the DEFLATE stream.
    pub payload: Vec<u8>,
    pub signature: Option<[u8; 64]>,
}

impl Frame {
    /// Decodes a frame, which may be followed by padding, rejecting anything
    /// upstream's decoder rejects. Never panics.
    ///
    /// The buffer is parsed once. Whatever follows the frame must be exactly
    /// the valid padding that ends the buffer, and only then is a compressed
    /// payload inflated.
    pub fn decode(buf: &[u8]) -> Result<Self, FrameError> {
        let mut reader = Reader { buf, pos: 0 };
        let version = reader.u8()?;
        if !matches!(version, 1 | 2) {
            return Err(FrameError::UnsupportedVersion(version));
        }
        let message_type = MessageType::from(reader.u8()?);
        let ttl = reader.u8()?;
        let timestamp_ms = reader.u64()?;
        let flags = reader.u8()?;
        let payload_len = if version == 2 {
            usize::try_from(reader.u32()?).unwrap_or(usize::MAX)
        } else {
            usize::from(reader.u16()?)
        };
        if payload_len > MAX_FRAMED_PAYLOAD {
            return Err(FrameError::PayloadLimitExceeded {
                length: payload_len,
                limit: MAX_FRAMED_PAYLOAD,
            });
        }

        let sender_id = reader.array::<ID_LEN>()?;
        let recipient_id = if flags & FLAG_HAS_RECIPIENT != 0 {
            Some(reader.array::<ID_LEN>()?)
        } else {
            None
        };
        let mut route = Vec::new();
        if version == 2 && flags & FLAG_HAS_ROUTE != 0 {
            let hops = reader.u8()?;
            route.reserve_exact(usize::from(hops));
            for _ in 0..hops {
                route.push(reader.array::<ID_LEN>()?);
            }
        }

        let payload = reader.take(payload_len)?;
        if flags & FLAG_COMPRESSED == 0 && payload_len > message_type.max_payload_len() {
            return Err(FrameError::PayloadLimitExceeded {
                length: payload_len,
                limit: message_type.max_payload_len(),
            });
        }

        let signature = if flags & FLAG_HAS_SIGNATURE != 0 {
            Some(reader.array::<SIGNATURE_LEN>()?)
        } else {
            None
        };
        let trailing = buf.len() - reader.pos;
        if trailing != 0 && unpadded_len(buf) != Some(reader.pos) {
            return Err(FrameError::TrailingBytes(trailing));
        }
        if flags & FLAG_COMPRESSED != 0 {
            inflate_wire_payload(payload, version, message_type)?;
        }

        Ok(Self {
            version,
            message_type,
            ttl,
            timestamp_ms,
            flags,
            sender_id,
            recipient_id,
            route,
            payload: payload.to_vec(),
            signature,
        })
    }

    /// Encodes the frame, optionally padded to the wire block size. Payload
    /// bytes are written as held, so a decoded frame re-encodes to the bytes
    /// it came from (before padding) whatever DEFLATE encoder produced them.
    pub fn encode(&self, padded: bool) -> Result<Vec<u8>, FrameError> {
        let mut out = self.to_bytes(false)?;
        if padded {
            let target = wire_block_size(out.len());
            pad_in_place(&mut out, target);
        }
        Ok(out)
    }

    /// The bytes an Ed25519 signature covers, as upstream's
    /// `toBinaryDataForSigning`: the frame encoded without signature, with
    /// TTL 0 (relays change it) and without the RSR bit, padded to the signing
    /// block size.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, FrameError> {
        let mut out = self.to_bytes(true)?;
        let target = signing_block_size(out.len());
        pad_in_place(&mut out, target);
        Ok(out)
    }

    /// Every preimage a verifier accepts, as upstream's
    /// `signingPreimagesForVerification`: the signing bytes, plus the same
    /// frame padded to the wire block size (what iOS 2.0.0 and 2.1.0 signed)
    /// when that differs.
    pub fn signing_preimages(&self) -> Result<Vec<Vec<u8>>, FrameError> {
        let mut signing = self.to_bytes(true)?;
        let len = signing.len();
        let signing_target = signing_block_size(len);
        let wire_target = wire_block_size(len);
        if padded_len(len, signing_target) == padded_len(len, wire_target) {
            pad_in_place(&mut signing, signing_target);
            return Ok(vec![signing]);
        }
        let mut wire = signing.clone();
        pad_in_place(&mut signing, signing_target);
        pad_in_place(&mut wire, wire_target);
        Ok(vec![signing, wire])
    }

    /// The payload with any compression removed. Borrows when the frame is
    /// not compressed.
    pub fn decoded_payload(&self) -> Result<Cow<'_, [u8]>, PayloadError> {
        if self.flags & FLAG_COMPRESSED == 0 {
            return Ok(Cow::Borrowed(&self.payload));
        }
        inflate_wire_payload(&self.payload, self.version, self.message_type).map(Cow::Owned)
    }

    /// Wire encoding without padding. `signing` selects the signing form.
    fn to_bytes(&self, signing: bool) -> Result<Vec<u8>, FrameError> {
        let version2 = match self.version {
            1 => false,
            2 => true,
            other => return Err(FrameError::UnsupportedVersion(other)),
        };
        if !version2 && !self.route.is_empty() {
            return Err(FrameError::RouteNotSupported);
        }
        let hop_count = u8::try_from(self.route.len())
            .map_err(|_| FrameError::RouteTooLong(self.route.len()))?;

        let has_route =
            version2 && (!self.route.is_empty() || (!signing && self.flags & FLAG_HAS_ROUTE != 0));
        let mut flags = if signing {
            self.flags & FLAG_COMPRESSED
        } else {
            self.flags & !(FLAG_HAS_RECIPIENT | FLAG_HAS_SIGNATURE)
        };
        if self.recipient_id.is_some() {
            flags |= FLAG_HAS_RECIPIENT;
        }
        if !signing && self.signature.is_some() {
            flags |= FLAG_HAS_SIGNATURE;
        }
        if version2 {
            flags &= !FLAG_HAS_ROUTE;
            if has_route {
                flags |= FLAG_HAS_ROUTE;
            }
        }

        let payload_len = self.payload.len();
        let header_len = if version2 {
            V2_HEADER_LEN
        } else {
            V1_HEADER_LEN
        };
        let mut out = Vec::with_capacity(
            header_len
                + ID_LEN
                + usize::from(self.recipient_id.is_some()) * ID_LEN
                + usize::from(has_route)
                + self.route.len() * ID_LEN
                + payload_len
                + usize::from(flags & FLAG_HAS_SIGNATURE != 0) * SIGNATURE_LEN,
        );
        out.push(self.version);
        out.push(self.message_type.into());
        out.push(if signing { 0 } else { self.ttl });
        out.extend_from_slice(&self.timestamp_ms.to_be_bytes());
        out.push(flags);
        if version2 {
            let len = u32::try_from(payload_len).map_err(|_| FrameError::PayloadTooLong {
                length: payload_len,
                max: u64::from(u32::MAX),
            })?;
            out.extend_from_slice(&len.to_be_bytes());
        } else {
            let len = u16::try_from(payload_len).map_err(|_| FrameError::PayloadTooLong {
                length: payload_len,
                max: u64::from(u16::MAX),
            })?;
            out.extend_from_slice(&len.to_be_bytes());
        }
        out.extend_from_slice(&self.sender_id);
        if let Some(recipient) = &self.recipient_id {
            out.extend_from_slice(recipient);
        }
        if has_route {
            out.push(hop_count);
            for hop in &self.route {
                out.extend_from_slice(hop);
            }
        }
        out.extend_from_slice(&self.payload);
        if let Some(signature) = self.signature.as_ref().filter(|_| !signing) {
            out.extend_from_slice(signature);
        }
        Ok(out)
    }
}

/// Checks a compressed wire payload as upstream's decoder does and inflates it.
fn inflate_wire_payload(
    wire: &[u8],
    version: u8,
    message_type: MessageType,
) -> Result<Vec<u8>, PayloadError> {
    let prefix_len = if version == 2 { 4 } else { 2 };
    if wire.len() < prefix_len {
        return Err(PayloadError::MissingOriginalSize);
    }
    let (prefix, stream) = wire.split_at(prefix_len);
    let declared = prefix
        .iter()
        .fold(0usize, |acc, &byte| (acc << 8) | usize::from(byte));
    let limit = message_type.max_payload_len();
    if declared > limit {
        return Err(PayloadError::SizeLimit { declared, limit });
    }
    if declared == 0 {
        return Err(PayloadError::EmptyOriginal);
    }
    if stream.is_empty() {
        return Err(PayloadError::EmptyStream);
    }
    if stream.len() > limit {
        return Err(PayloadError::SizeLimit {
            declared: stream.len(),
            limit,
        });
    }
    if declared
        > stream
            .len()
            .saturating_mul(message_type.max_deflate_ratio())
    {
        return Err(PayloadError::ImpossibleRatio {
            declared,
            compressed: stream.len(),
        });
    }
    let inflated = miniz_oxide::inflate::decompress_to_vec_with_limit(stream, declared)
        .map_err(|err| PayloadError::Inflate(format!("{:?}", err.status)))?;
    if inflated.len() != declared {
        return Err(PayloadError::SizeMismatch {
            declared,
            actual: inflated.len(),
        });
    }
    Ok(inflated)
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], FrameError> {
        let available = self.buf.len() - self.pos;
        if len > available {
            return Err(FrameError::Truncated {
                needed: len,
                available,
            });
        }
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], FrameError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, FrameError> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, FrameError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, FrameError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, FrameError> {
        Ok(u64::from_be_bytes(self.array()?))
    }
}

/// Smallest wire block (a multiple of 256 up to 2048) that holds `len` bytes;
/// longer frames are not padded.
pub fn wire_block_size(len: usize) -> usize {
    (1..=8)
        .map(|n| n * 256)
        .find(|&block| len <= block)
        .unwrap_or(len)
}

/// Block size for the signing preimage: the rule from before the 256-byte
/// stride, which iOS 1.x and Android still sign and verify with. It reserves
/// 16 bytes and has only the 256, 512, 1024 and 2048 blocks.
pub fn signing_block_size(len: usize) -> usize {
    let total = len.saturating_add(16);
    [256, 512, 1024, 2048]
        .into_iter()
        .find(|&block| total <= block)
        .unwrap_or(len)
}

/// PKCS#7-style padding: every pad byte equals the pad length. Data already at
/// or beyond `target`, or needing more than 255 bytes, is left unchanged.
pub fn pad(data: &[u8], target: usize) -> Vec<u8> {
    let mut out = data.to_vec();
    pad_in_place(&mut out, target);
    out
}

/// Length of `len` bytes after [`pad`]ding to `target`.
fn padded_len(len: usize, target: usize) -> usize {
    if target > len && target - len <= usize::from(u8::MAX) {
        target
    } else {
        len
    }
}

fn pad_in_place(data: &mut Vec<u8>, target: usize) {
    if data.len() >= target {
        return;
    }
    if let Ok(fill) = u8::try_from(target - data.len()) {
        data.resize(target, fill);
    }
}

/// Strips valid padding; data that does not end in valid padding is returned
/// as is.
pub fn unpad(data: &[u8]) -> &[u8] {
    unpadded_len(data).map_or(data, |len| &data[..len])
}

/// Length before padding, if `data` ends in valid PKCS#7-style padding.
fn unpadded_len(data: &[u8]) -> Option<usize> {
    let last = *data.last()?;
    let pad_len = usize::from(last);
    if pad_len == 0 || pad_len > data.len() {
        return None;
    }
    let start = data.len() - pad_len;
    data[start..]
        .iter()
        .all(|&byte| byte == last)
        .then_some(start)
}

/// SHA-256 of a Noise static public key.
pub fn fingerprint(noise_public_key: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(noise_public_key));
    out
}

/// The 8-byte peer ID: the first 8 bytes of the key's fingerprint.
pub fn peer_id(noise_public_key: &[u8; 32]) -> [u8; 8] {
    let digest = fingerprint(noise_public_key);
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}
