//! Announce payload: `type, length, value` fields with one-byte lengths.
//!
//! Follows upstream's `AnnouncementPacket`, but decoding is strict about
//! structure and keys: both public keys must be present exactly once and be 32
//! bytes, and no field may run past the end of the payload. Unknown field types
//! are skipped. Decoding does not verify the packet signature.

use thiserror::Error;

pub const TAG_NICKNAME: u8 = 0x01;
pub const TAG_NOISE_PUBLIC_KEY: u8 = 0x02;
pub const TAG_SIGNING_PUBLIC_KEY: u8 = 0x03;
pub const TAG_DIRECT_NEIGHBORS: u8 = 0x04;
pub const TAG_CAPABILITIES: u8 = 0x05;
pub const TAG_BRIDGE_GEOHASH: u8 = 0x06;

/// Upstream sends at most this many neighbours; more are accepted on decode.
pub const MAX_ENCODED_NEIGHBORS: usize = 10;
/// Longest bridge geohash upstream sends or accepts, in bytes.
pub const MAX_BRIDGE_GEOHASH_LEN: usize = 12;

/// Why an announce payload was rejected.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AnnouncementError {
    #[error("truncated field header at offset {offset}")]
    TruncatedHeader { offset: usize },
    #[error("field 0x{tag:02x} declares {declared} bytes but only {remaining} remain")]
    FieldOverrun {
        tag: u8,
        declared: usize,
        remaining: usize,
    },
    #[error("duplicate field 0x{tag:02x}")]
    DuplicateField { tag: u8 },
    #[error("missing required field 0x{tag:02x}")]
    MissingField { tag: u8 },
    #[error("field 0x{tag:02x} has invalid length {len}")]
    InvalidLength { tag: u8, len: usize },
    #[error("field 0x{tag:02x} is not valid UTF-8")]
    InvalidUtf8 { tag: u8 },
    #[error("field 0x{tag:02x} is {len} bytes, more than 255")]
    FieldTooLong { tag: u8, len: usize },
}

/// A decoded announce payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announcement {
    pub nickname: String,
    pub noise_public_key: [u8; 32],
    pub signing_public_key: [u8; 32],
    /// Never `Some` of an empty list when decoded; an empty list is not encoded.
    pub direct_neighbors: Option<Vec<[u8; 8]>>,
    pub capabilities: Option<u64>,
    /// Omitted on encode when empty or longer than [`MAX_BRIDGE_GEOHASH_LEN`].
    pub bridge_geohash: Option<String>,
}

impl Announcement {
    /// Parses an announce payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, AnnouncementError> {
        let mut nickname = None;
        let mut noise_public_key = None;
        let mut signing_public_key = None;
        let mut direct_neighbors = None;
        let mut capabilities = None;
        let mut bridge_geohash = None;

        let mut offset = 0;
        while offset < bytes.len() {
            let Some(&[tag, declared]) = bytes[offset..].first_chunk::<2>() else {
                return Err(AnnouncementError::TruncatedHeader { offset });
            };
            let start = offset + 2;
            let declared = usize::from(declared);
            let remaining = bytes.len() - start;
            if declared > remaining {
                return Err(AnnouncementError::FieldOverrun {
                    tag,
                    declared,
                    remaining,
                });
            }
            let value = &bytes[start..start + declared];
            offset = start + declared;

            match tag {
                TAG_NICKNAME => set_once(&mut nickname, tag, utf8(tag, value)?)?,
                TAG_NOISE_PUBLIC_KEY => set_once(&mut noise_public_key, tag, key(tag, value)?)?,
                TAG_SIGNING_PUBLIC_KEY => {
                    set_once(&mut signing_public_key, tag, key(tag, value)?)?;
                }
                TAG_DIRECT_NEIGHBORS if !value.is_empty() => {
                    set_once(&mut direct_neighbors, tag, neighbors(value)?)?;
                }
                TAG_CAPABILITIES => set_once(&mut capabilities, tag, decode_capabilities(value))?,
                TAG_BRIDGE_GEOHASH if value.len() <= MAX_BRIDGE_GEOHASH_LEN => {
                    set_once(&mut bridge_geohash, tag, utf8(tag, value)?)?;
                }
                _ => {}
            }
        }

        Ok(Self {
            nickname: nickname.ok_or(AnnouncementError::MissingField { tag: TAG_NICKNAME })?,
            noise_public_key: noise_public_key.ok_or(AnnouncementError::MissingField {
                tag: TAG_NOISE_PUBLIC_KEY,
            })?,
            signing_public_key: signing_public_key.ok_or(AnnouncementError::MissingField {
                tag: TAG_SIGNING_PUBLIC_KEY,
            })?,
            direct_neighbors,
            capabilities,
            bridge_geohash,
        })
    }

    /// Serializes in upstream's field order. Like upstream, only the first
    /// [`MAX_ENCODED_NEIGHBORS`] neighbours are sent, and an empty neighbour
    /// list or an empty or over-long geohash is left out.
    pub fn encode(&self) -> Result<Vec<u8>, AnnouncementError> {
        let mut out = Vec::new();
        push_field(&mut out, TAG_NICKNAME, self.nickname.as_bytes())?;
        push_field(&mut out, TAG_NOISE_PUBLIC_KEY, &self.noise_public_key)?;
        push_field(&mut out, TAG_SIGNING_PUBLIC_KEY, &self.signing_public_key)?;
        if let Some(neighbors) = &self.direct_neighbors {
            let sent = &neighbors[..neighbors.len().min(MAX_ENCODED_NEIGHBORS)];
            if !sent.is_empty() {
                push_field(&mut out, TAG_DIRECT_NEIGHBORS, sent.as_flattened())?;
            }
        }
        if let Some(raw) = self.capabilities {
            push_field(&mut out, TAG_CAPABILITIES, &encode_capabilities(raw))?;
        }
        if let Some(geohash) = &self.bridge_geohash
            && (1..=MAX_BRIDGE_GEOHASH_LEN).contains(&geohash.len())
        {
            push_field(&mut out, TAG_BRIDGE_GEOHASH, geohash.as_bytes())?;
        }
        Ok(out)
    }
}

/// Minimal little-endian encoding; zero is a single `0x00` byte.
pub fn encode_capabilities(raw: u64) -> Vec<u8> {
    let bytes = raw.to_le_bytes();
    let len = bytes
        .iter()
        .rposition(|&b| b != 0)
        .map_or(1, |last| last + 1);
    bytes[..len].to_vec()
}

/// Reads little-endian capability bits of any length; bytes past the low 64
/// bits are ignored, as upstream does.
pub fn decode_capabilities(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .take(8)
        .enumerate()
        .fold(0, |acc, (i, &b)| acc | (u64::from(b) << (8 * i)))
}

fn set_once<T>(slot: &mut Option<T>, tag: u8, value: T) -> Result<(), AnnouncementError> {
    if slot.replace(value).is_some() {
        return Err(AnnouncementError::DuplicateField { tag });
    }
    Ok(())
}

fn utf8(tag: u8, value: &[u8]) -> Result<String, AnnouncementError> {
    String::from_utf8(value.to_vec()).map_err(|_| AnnouncementError::InvalidUtf8 { tag })
}

fn key(tag: u8, value: &[u8]) -> Result<[u8; 32], AnnouncementError> {
    value
        .try_into()
        .map_err(|_| AnnouncementError::InvalidLength {
            tag,
            len: value.len(),
        })
}

fn neighbors(value: &[u8]) -> Result<Vec<[u8; 8]>, AnnouncementError> {
    let (chunks, rest) = value.as_chunks::<8>();
    if !rest.is_empty() {
        return Err(AnnouncementError::InvalidLength {
            tag: TAG_DIRECT_NEIGHBORS,
            len: value.len(),
        });
    }
    Ok(chunks.to_vec())
}

fn push_field(out: &mut Vec<u8>, tag: u8, value: &[u8]) -> Result<(), AnnouncementError> {
    let len = u8::try_from(value.len()).map_err(|_| AnnouncementError::FieldTooLong {
        tag,
        len: value.len(),
    })?;
    out.extend_from_slice(&[tag, len]);
    out.extend_from_slice(value);
    Ok(())
}
