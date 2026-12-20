//! Fragmentation of frames larger than a link's MTU, and their reassembly.
//!
//! A frame is encoded, cut into chunks, and each chunk travels in its own
//! frame of type `0x20` ([`MessageType::Fragment`]) with this payload, as
//! upstream's `BLEOutboundFragmentPlanner` builds it:
//!
//! ```text
//! fragment id      8 bytes   chosen by the sender, shared by the whole set
//! index            u16       big-endian, 0-based
//! total            u16       big-endian, number of fragments in the set
//! original type    u8        message type of the frame being carried
//! chunk            1 or more bytes of the encoded frame
//! ```
//!
//! Every fragment copies the original's sender, recipient, route, timestamp
//! and TTL, is unsigned, and is version 2 only when it carries a route.
//!
//! Fragments come from unauthenticated radios, so the [`Reassembler`] treats
//! them as hostile. A set is keyed by the sender *and* the fragment ID, so one
//! peer cannot disturb another's set by reusing an ID. Memory is bounded by
//! [`Limits`]: the number of concurrent sets, the fragments and the bytes of a
//! set, and the bytes of all sets together. Chunks are stored sparsely, so a
//! fragment that declares a huge `total` costs only its own bytes. An
//! incomplete set is discarded once its lifetime has passed. The lifetime runs
//! from the first fragment and is not renewed, so a trickle of fragments
//! cannot hold a slot, unlike upstream, which renews it on every new chunk.
//! The clock is a parameter so expiry needs no sleeping.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::PayloadError;
use crate::frame::{FLAG_RSR, Frame, FrameError, MessageType};

/// Bytes before the chunk in a fragment payload: ID, index, total, type.
pub const HEADER_LEN: usize = 13;
/// Chunk size upstream uses on BLE unless the link limit is lower.
pub const DEFAULT_CHUNK_SIZE: usize = 469;
/// Smallest chunk upstream's sender will use.
pub const MIN_CHUNK_SIZE: usize = 64;
/// Largest chunk whose fragment frame upstream's decoder still accepts: it
/// caps a fragment frame's payload at 1,280 bytes.
pub const MAX_CHUNK_SIZE: usize = 1280 - HEADER_LEN;
/// Most fragments one set may have: the ceiling upstream's receivers enforce.
pub const MAX_FRAGMENTS: usize = 10_000;
/// How long an incomplete set is kept, as upstream.
pub const DEFAULT_LIFETIME: Duration = Duration::from_secs(30);

/// Why a frame could not be fragmented, or a fragment was refused.
///
/// A refused fragment never disturbs the sets already being assembled.
#[derive(Debug, Error)]
pub enum FragmentError {
    #[error(
        "chunk size {chunk_size} is outside {}..={}",
        MIN_CHUNK_SIZE,
        MAX_CHUNK_SIZE
    )]
    InvalidChunkSize { chunk_size: usize },
    #[error("frame needs {needed} fragments, at most {limit} are allowed")]
    TooManyFragments { needed: usize, limit: usize },
    #[error("a fragment cannot carry another fragment")]
    NestedFragment,
    #[error("frame of type {0:#04x} is not a fragment")]
    NotFragment(u8),
    #[error(
        "fragment payload of {len} bytes lacks its {} byte header or any data",
        HEADER_LEN
    )]
    Truncated { len: usize },
    #[error("set of {total} fragments is outside 1..={limit}")]
    InvalidTotal { total: u16, limit: usize },
    #[error("fragment index {index} is outside a set of {total}")]
    IndexOutOfRange { index: u16, total: u16 },
    #[error("fragment disagrees with its set on size, type or addressing")]
    Inconsistent,
    #[error("fragment {index} repeats with different bytes")]
    ConflictingDuplicate { index: u16 },
    #[error("set would hold {bytes} bytes, over the {limit} byte limit")]
    SetTooLarge { bytes: usize, limit: usize },
    #[error("{limit} sets are already being assembled")]
    TooManySets { limit: usize },
    #[error("buffers would hold {bytes} bytes, over the {limit} byte limit")]
    BufferFull { bytes: usize, limit: usize },
    #[error("fragments claimed type {claimed:#04x} but carry type {actual:#04x}")]
    TypeMismatch { claimed: u8, actual: u8 },
    #[error("reassembled frame is invalid: {0}")]
    Frame(#[from] FrameError),
    #[error("fragment payload is invalid: {0}")]
    Payload(#[from] PayloadError),
}

/// Splits `frame` into fragment frames of at most `chunk_size` data bytes.
///
/// The frame is carried as [`Frame::encode`] writes it, unpadded; a receiver
/// strips padding either way. Fragments inherit the frame's sender, recipient,
/// route, timestamp, TTL and RSR bit, and are unsigned. A frame that is itself
/// a fragment is refused, as upstream's receivers drop nested fragments.
pub fn fragment(
    frame: &Frame,
    chunk_size: usize,
    fragment_id: [u8; 8],
) -> Result<Vec<Frame>, FragmentError> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(FragmentError::InvalidChunkSize { chunk_size });
    }
    if matches!(frame.message_type, MessageType::Fragment) {
        return Err(FragmentError::NestedFragment);
    }
    let wire = frame.encode(false)?;
    let needed = wire.len().div_ceil(chunk_size);
    let total = u16::try_from(needed)
        .ok()
        .filter(|total| usize::from(*total) <= MAX_FRAGMENTS)
        .ok_or(FragmentError::TooManyFragments {
            needed,
            limit: MAX_FRAGMENTS,
        })?;

    let original_type = u8::from(frame.message_type);
    let version = if frame.route.is_empty() { 1 } else { 2 };
    Ok(wire
        .chunks(chunk_size)
        .zip(0u16..)
        .map(|(chunk, index)| {
            let mut payload = Vec::with_capacity(HEADER_LEN + chunk.len());
            payload.extend_from_slice(&fragment_id);
            payload.extend_from_slice(&index.to_be_bytes());
            payload.extend_from_slice(&total.to_be_bytes());
            payload.push(original_type);
            payload.extend_from_slice(chunk);
            Frame {
                version,
                message_type: MessageType::Fragment,
                ttl: frame.ttl,
                timestamp_ms: frame.timestamp_ms,
                flags: frame.flags & FLAG_RSR,
                sender_id: frame.sender_id,
                recipient_id: frame.recipient_id,
                route: frame.route.clone(),
                payload,
                signature: None,
            }
        })
        .collect())
}

/// Bounds on what a [`Reassembler`] buffers.
///
/// Worst-case memory is about `max_total_bytes` of data plus
/// `max_sets * max_set_fragments` small map entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Incomplete sets held at once.
    pub max_sets: usize,
    /// Fragments one set may declare.
    pub max_set_fragments: usize,
    /// Data bytes one set may hold.
    pub max_set_bytes: usize,
    /// Data bytes all sets may hold together.
    pub max_total_bytes: usize,
    /// How long an incomplete set is kept after its first fragment.
    pub lifetime: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_sets: 32,
            max_set_fragments: 1024,
            max_set_bytes: 256 * 1024,
            max_total_bytes: 4 * 1024 * 1024,
            lifetime: DEFAULT_LIFETIME,
        }
    }
}

/// A set is one sender's fragment train. The sender is the fragment frame's
/// claimed sender, which nothing authenticates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    sender: [u8; 8],
    id: [u8; 8],
}

struct Set {
    total: u16,
    original_type: u8,
    broadcast: bool,
    started: Instant,
    bytes: usize,
    /// Sparse: only chunks that arrived, never sized by the declared total.
    chunks: BTreeMap<u16, Vec<u8>>,
}

impl Set {
    fn new(header: &Header<'_>, broadcast: bool, now: Instant) -> Self {
        Self {
            total: header.total,
            original_type: header.original_type,
            broadcast,
            started: now,
            bytes: header.data.len(),
            chunks: BTreeMap::from([(header.index, header.data.to_vec())]),
        }
    }

    fn agrees_with(&self, header: &Header<'_>, broadcast: bool) -> bool {
        self.total == header.total
            && self.original_type == header.original_type
            && self.broadcast == broadcast
    }

    fn is_complete(&self) -> bool {
        self.chunks.len() == usize::from(self.total)
    }

    fn assemble(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.bytes);
        for chunk in self.chunks.values() {
            out.extend_from_slice(chunk);
        }
        out
    }
}

struct Header<'a> {
    id: [u8; 8],
    index: u16,
    total: u16,
    original_type: u8,
    data: &'a [u8],
}

impl<'a> Header<'a> {
    fn parse(payload: &'a [u8], max_total: usize) -> Result<Self, FragmentError> {
        let split = |payload: &'a [u8]| {
            let (id, rest) = payload.split_first_chunk::<8>()?;
            let (index, rest) = rest.split_first_chunk::<2>()?;
            let (total, rest) = rest.split_first_chunk::<2>()?;
            let (original_type, data) = rest.split_first()?;
            // Upstream rejects empty chunks: a set of them would bypass byte limits.
            (!data.is_empty()).then_some((*id, *index, *total, *original_type, data))
        };
        let Some((id, index, total, original_type, data)) = split(payload) else {
            return Err(FragmentError::Truncated { len: payload.len() });
        };
        let index = u16::from_be_bytes(index);
        let total = u16::from_be_bytes(total);
        if total == 0 || usize::from(total) > max_total {
            return Err(FragmentError::InvalidTotal {
                total,
                limit: max_total,
            });
        }
        if index >= total {
            return Err(FragmentError::IndexOutOfRange { index, total });
        }
        if original_type == u8::from(MessageType::Fragment) {
            return Err(FragmentError::NestedFragment);
        }
        Ok(Self {
            id,
            index,
            total,
            original_type,
            data,
        })
    }
}

/// Collects fragments, in any order, back into the frames they carry.
///
/// See the [module documentation](self) for what is bounded and how.
pub struct Reassembler {
    limits: Limits,
    pending: HashMap<Key, Set>,
    /// Sets finished within the lifetime, so a repeated fragment train does
    /// not yield its frame again. Holds at most `max_sets` entries.
    completed: HashMap<Key, Instant>,
    buffered_bytes: usize,
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new(Limits::default())
    }
}

impl Reassembler {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            pending: HashMap::new(),
            completed: HashMap::new(),
            buffered_bytes: 0,
        }
    }

    /// Incomplete sets currently held.
    pub fn pending_sets(&self) -> usize {
        self.pending.len()
    }

    /// Data bytes held by incomplete sets.
    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    /// Discards incomplete sets whose lifetime has passed and returns how many
    /// were dropped. [`accept`](Self::accept) does this first on every call.
    pub fn purge_expired(&mut self, now: Instant) -> usize {
        let lifetime = self.limits.lifetime;
        let before = self.pending.len();
        let mut freed = 0;
        self.pending.retain(|_, set| {
            let live = now.saturating_duration_since(set.started) < lifetime;
            if !live {
                freed += set.bytes;
            }
            live
        });
        self.buffered_bytes -= freed;
        self.completed
            .retain(|_, done| now.saturating_duration_since(*done) < lifetime);
        before - self.pending.len()
    }

    /// Takes one fragment frame received at `now`.
    ///
    /// Returns the original frame when this fragment completes its set, and
    /// `None` when more are needed or the fragment repeats one already held or
    /// a set already delivered. The frame is returned as sent, with its
    /// original TTL; the fragments themselves are what relays forward, so a
    /// caller should not relay the result (upstream zeroes its TTL).
    ///
    /// The first copy of a chunk wins; a repeat with other bytes is an error
    /// and changes nothing, so injected data cannot corrupt a set.
    pub fn accept(&mut self, frame: &Frame, now: Instant) -> Result<Option<Frame>, FragmentError> {
        self.purge_expired(now);
        if !matches!(frame.message_type, MessageType::Fragment) {
            return Err(FragmentError::NotFragment(u8::from(frame.message_type)));
        }
        let payload = frame.decoded_payload()?;
        let header = Header::parse(&payload, self.limits.max_set_fragments)?;
        let key = Key {
            sender: frame.sender_id,
            id: header.id,
        };
        if self.completed.contains_key(&key) {
            return Ok(None);
        }
        let broadcast = frame.recipient_id.is_none_or(|id| id == [0xFF; 8]);
        let data_len = header.data.len();
        let at_set_capacity = self.pending.len() >= self.limits.max_sets;

        let inner = match self.pending.entry(key) {
            Entry::Occupied(mut slot) => {
                let set = slot.get_mut();
                if !set.agrees_with(&header, broadcast) {
                    return Err(FragmentError::Inconsistent);
                }
                if let Some(held) = set.chunks.get(&header.index) {
                    return if held.as_slice() == header.data {
                        Ok(None)
                    } else {
                        Err(FragmentError::ConflictingDuplicate {
                            index: header.index,
                        })
                    };
                }
                check_set_bytes(&self.limits, set.bytes, data_len)?;
                check_total_bytes(&self.limits, self.buffered_bytes, data_len)?;
                set.chunks.insert(header.index, header.data.to_vec());
                set.bytes += data_len;
                self.buffered_bytes += data_len;
                if !set.is_complete() {
                    return Ok(None);
                }
                let set = slot.remove();
                self.buffered_bytes -= set.bytes;
                Frame::decode(&set.assemble())?
            }
            Entry::Vacant(slot) => {
                check_set_bytes(&self.limits, 0, data_len)?;
                if header.total > 1 {
                    if at_set_capacity {
                        return Err(FragmentError::TooManySets {
                            limit: self.limits.max_sets,
                        });
                    }
                    check_total_bytes(&self.limits, self.buffered_bytes, data_len)?;
                    self.buffered_bytes += data_len;
                    slot.insert(Set::new(&header, broadcast, now));
                    return Ok(None);
                }
                // A lone fragment is never stored.
                Frame::decode(header.data)?
            }
        };

        let actual = u8::from(inner.message_type);
        if actual != header.original_type {
            return Err(FragmentError::TypeMismatch {
                claimed: header.original_type,
                actual,
            });
        }
        if inner.sender_id != key.sender {
            return Err(FragmentError::Inconsistent);
        }
        self.remember(key, now);
        Ok(Some(inner))
    }

    fn remember(&mut self, key: Key, now: Instant) {
        if self.limits.max_sets == 0 {
            return;
        }
        if self.completed.len() >= self.limits.max_sets {
            let oldest = self
                .completed
                .iter()
                .min_by_key(|(_, done)| **done)
                .map(|(key, _)| *key);
            if let Some(oldest) = oldest {
                self.completed.remove(&oldest);
            }
        }
        self.completed.insert(key, now);
    }
}

fn check_set_bytes(limits: &Limits, held: usize, adding: usize) -> Result<(), FragmentError> {
    let bytes = held + adding;
    if bytes > limits.max_set_bytes {
        return Err(FragmentError::SetTooLarge {
            bytes,
            limit: limits.max_set_bytes,
        });
    }
    Ok(())
}

fn check_total_bytes(limits: &Limits, held: usize, adding: usize) -> Result<(), FragmentError> {
    let bytes = held + adding;
    if bytes > limits.max_total_bytes {
        return Err(FragmentError::BufferFull {
            bytes,
            limit: limits.max_total_bytes,
        });
    }
    Ok(())
}
