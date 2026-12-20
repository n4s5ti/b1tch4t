//! Fragmentation against the golden vector, and the bounds, ordering, expiry
//! and validation rules of the reassembler.

use std::time::{Duration, Instant};

use mesh_codec::fragment::{
    DEFAULT_CHUNK_SIZE, DEFAULT_LIFETIME, FragmentError, HEADER_LEN, Limits, MAX_CHUNK_SIZE,
    MAX_FRAGMENTS, MIN_CHUNK_SIZE, Reassembler, fragment,
};
use mesh_codec::frame::{
    FLAG_HAS_RECIPIENT, FLAG_HAS_ROUTE, FLAG_HAS_SIGNATURE, FLAG_RSR, Frame, MessageType,
};
use proptest::prelude::*;

use crate::support::load;

const SENDER: [u8; 8] = [0x11; 8];
const MESSAGE: u8 = 0x02;
const TIMESTAMP_MS: u64 = 1_764_460_800_000;

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s)
        .expect("valid hex")
        .try_into()
        .expect("expected length")
}

fn message(sender: [u8; 8], payload_len: usize) -> Frame {
    Frame {
        version: 1,
        message_type: MessageType::Message,
        ttl: 5,
        timestamp_ms: TIMESTAMP_MS,
        flags: 0,
        sender_id: sender,
        recipient_id: None,
        route: Vec::new(),
        payload: (0..=250u8).cycle().take(payload_len).collect(),
        signature: None,
    }
}

/// A fragment frame built by hand, so malformed headers can be made.
fn raw(sender: [u8; 8], id: [u8; 8], index: u16, total: u16, original: u8, data: &[u8]) -> Frame {
    let mut payload = id.to_vec();
    payload.extend_from_slice(&index.to_be_bytes());
    payload.extend_from_slice(&total.to_be_bytes());
    payload.push(original);
    payload.extend_from_slice(data);
    Frame {
        version: 1,
        message_type: MessageType::Fragment,
        ttl: 5,
        timestamp_ms: TIMESTAMP_MS,
        flags: 0,
        sender_id: sender,
        recipient_id: None,
        route: Vec::new(),
        payload,
        signature: None,
    }
}

/// Four fragments of 64, 64, 64 and 30 data bytes.
fn train(id: u8) -> (Frame, Vec<Frame>) {
    let inner = message(SENDER, 200);
    let fragments = fragment(&inner, MIN_CHUNK_SIZE, [id; 8]).expect("fragments");
    assert_eq!(fragments.len(), 4);
    (inner, fragments)
}

fn data_len(fragment: &Frame) -> usize {
    fragment.payload.len() - HEADER_LEN
}

fn vector_inner() -> (Frame, Vec<Frame>) {
    let v = load().fragmentation;
    let inner = Frame::decode(&hex::decode(&v.inner_frame_hex).expect("valid hex"))
        .expect("inner frame decodes");
    let fragments = fragment(&inner, v.chunk_size, unhex(&v.fragment_id_hex)).expect("fragments");
    (inner, fragments)
}

fn shuffle<T>(items: &mut [T], seed: u64) {
    let mut state = seed | 1;
    for i in (1..items.len()).rev() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let j = (state % (i as u64 + 1)) as usize;
        items.swap(i, j);
    }
}

fn refusal(result: Result<Option<Frame>, FragmentError>) -> FragmentError {
    result.expect_err("fragment is refused")
}

#[test]
fn vector_fragments_match() {
    let v = load().fragmentation;
    let wire = hex::decode(&v.inner_frame_hex).expect("valid hex");
    let inner = Frame::decode(&wire).expect("inner frame decodes");
    assert_eq!(u8::from(inner.message_type), v.original_type);
    assert_eq!(inner.ttl, v.ttl);
    assert_eq!(inner.timestamp_ms, v.timestamp_millis);
    assert_eq!(inner.sender_id, unhex::<8>(&v.sender_id));
    assert_eq!(hex::encode(&inner.payload), v.inner_payload_hex);
    assert_eq!(inner.encode(false).expect("encodes"), wire);

    let fragments = fragment(&inner, v.chunk_size, unhex(&v.fragment_id_hex)).expect("fragments");
    let payloads: Vec<String> = fragments.iter().map(|f| hex::encode(&f.payload)).collect();
    assert_eq!(payloads, v.fragment_payloads_hex);

    for f in &fragments {
        assert!(matches!(f.message_type, MessageType::Fragment));
        assert_eq!(f.version, 1);
        assert_eq!(f.ttl, v.ttl);
        assert_eq!(f.timestamp_ms, v.timestamp_millis);
        assert_eq!(f.sender_id, inner.sender_id);
        assert_eq!(f.recipient_id, None);
        assert!(f.route.is_empty());
        assert_eq!(f.signature, None);
        assert_eq!(f.flags, 0);
        for padded in [false, true] {
            let on_wire = f.encode(padded).expect("fragment encodes");
            assert_eq!(&Frame::decode(&on_wire).expect("fragment decodes"), f);
        }
    }
}

#[test]
fn default_chunk_size_splits_large_frames() {
    let inner = message(SENDER, 5000);
    let wire_len = inner.encode(false).expect("encodes").len();
    let fragments = fragment(&inner, DEFAULT_CHUNK_SIZE, [3; 8]).expect("fragments");
    assert_eq!(fragments.len(), wire_len.div_ceil(DEFAULT_CHUNK_SIZE));
    let (last, rest) = fragments.split_last().expect("not empty");
    assert!(rest.iter().all(|f| data_len(f) == DEFAULT_CHUNK_SIZE));
    assert!(data_len(last) <= DEFAULT_CHUNK_SIZE);
}

#[test]
fn routed_frame_keeps_addressing_in_every_fragment() {
    let inner = Frame {
        version: 2,
        message_type: MessageType::Message,
        ttl: 7,
        timestamp_ms: TIMESTAMP_MS,
        flags: FLAG_RSR | FLAG_HAS_RECIPIENT | FLAG_HAS_SIGNATURE | FLAG_HAS_ROUTE,
        sender_id: SENDER,
        recipient_id: Some([0x99; 8]),
        route: vec![[0xaa; 8], [0xbb; 8]],
        payload: (0..=250u8).cycle().take(300).collect(),
        signature: Some([0x5c; 64]),
    };
    let fragments = fragment(&inner, MIN_CHUNK_SIZE, [4; 8]).expect("fragments");
    assert!(fragments.len() > 1);
    for f in &fragments {
        assert_eq!(f.version, 2);
        assert_eq!(f.ttl, 7);
        assert_eq!(f.recipient_id, Some([0x99; 8]));
        assert_eq!(f.route, inner.route);
        assert_eq!(f.flags, FLAG_RSR);
        assert_eq!(f.signature, None);
    }

    let now = Instant::now();
    let mut reassembler = Reassembler::default();
    let mut out = None;
    for f in &fragments {
        let wire = f.encode(false).expect("fragment encodes");
        let received = Frame::decode(&wire).expect("fragment decodes");
        out = reassembler.accept(&received, now).expect("accepted");
    }
    assert_eq!(out, Some(inner));
}

#[test]
fn chunk_size_must_be_one_a_receiver_accepts() {
    let inner = message(SENDER, 500);
    for chunk_size in [0, MIN_CHUNK_SIZE - 1, MAX_CHUNK_SIZE + 1, usize::MAX] {
        assert!(matches!(
            fragment(&inner, chunk_size, [1; 8]),
            Err(FragmentError::InvalidChunkSize { chunk_size: c }) if c == chunk_size
        ));
    }
    for chunk_size in [MIN_CHUNK_SIZE, MAX_CHUNK_SIZE] {
        let fragments = fragment(&inner, chunk_size, [1; 8]).expect("fragments");
        for f in &fragments {
            f.encode(false).expect("fragment encodes");
            assert!(data_len(f) <= chunk_size);
        }
    }
}

#[test]
fn a_fragment_cannot_be_fragmented() {
    let (_, fragments) = train(1);
    assert!(matches!(
        fragment(&fragments[0], MIN_CHUNK_SIZE, [2; 8]),
        Err(FragmentError::NestedFragment)
    ));
}

#[test]
fn set_larger_than_the_fragment_ceiling_is_not_sent() {
    let inner = Frame {
        version: 2,
        payload: vec![0; MIN_CHUNK_SIZE * MAX_FRAGMENTS],
        ..message(SENDER, 0)
    };
    assert!(matches!(
        fragment(&inner, MIN_CHUNK_SIZE, [1; 8]),
        Err(FragmentError::TooManyFragments {
            limit: MAX_FRAGMENTS,
            ..
        })
    ));
}

#[test]
fn frame_that_fits_one_chunk_is_one_fragment_and_is_never_stored() {
    let inner = message(SENDER, 20);
    let fragments = fragment(&inner, DEFAULT_CHUNK_SIZE, [6; 8]).expect("fragments");
    assert_eq!(fragments.len(), 1);

    let now = Instant::now();
    let mut reassembler = Reassembler::default();
    assert_eq!(
        reassembler.accept(&fragments[0], now).expect("accepted"),
        Some(inner)
    );
    assert_eq!(reassembler.pending_sets(), 0);
    assert_eq!(reassembler.buffered_bytes(), 0);
    assert_eq!(
        reassembler.accept(&fragments[0], now).expect("accepted"),
        None
    );
}

#[test]
fn every_order_with_duplicates_yields_the_frame_once() {
    let (inner, fragments) = vector_inner();
    assert_eq!(fragments.len(), 3);
    let now = Instant::now();
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        // Each fragment twice before the set completes, then the whole train
        // again once it has.
        let doubled = order.iter().flat_map(|&i| [i, i]);
        let sequence: Vec<usize> = doubled.chain(order).collect();
        let mut reassembler = Reassembler::default();
        let yielded: Vec<Frame> = sequence
            .iter()
            .filter_map(|&i| reassembler.accept(&fragments[i], now).expect("accepted"))
            .collect();
        assert_eq!(yielded, vec![inner.clone()], "order {order:?}");
        assert_eq!(reassembler.pending_sets(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }
}

#[test]
fn duplicate_does_not_change_a_set() {
    let (inner, fragments) = vector_inner();
    let now = Instant::now();
    let mut reassembler = Reassembler::default();
    assert_eq!(reassembler.accept(&fragments[0], now).expect("ok"), None);
    let held = reassembler.buffered_bytes();
    assert_eq!(reassembler.accept(&fragments[0], now).expect("ok"), None);
    assert_eq!(reassembler.buffered_bytes(), held);
    assert_eq!(reassembler.pending_sets(), 1);
    assert_eq!(reassembler.accept(&fragments[1], now).expect("ok"), None);
    assert_eq!(
        reassembler.accept(&fragments[2], now).expect("ok"),
        Some(inner)
    );
}

#[test]
fn conflicting_duplicate_is_refused_and_first_copy_wins() {
    let (inner, fragments) = vector_inner();
    let now = Instant::now();
    let mut reassembler = Reassembler::default();
    reassembler.accept(&fragments[0], now).expect("accepted");

    let mut forged = fragments[0].clone();
    *forged.payload.last_mut().expect("has data") ^= 0xFF;
    assert!(matches!(
        refusal(reassembler.accept(&forged, now)),
        FragmentError::ConflictingDuplicate { index: 0 }
    ));

    reassembler.accept(&fragments[1], now).expect("accepted");
    assert_eq!(
        reassembler.accept(&fragments[2], now).expect("accepted"),
        Some(inner)
    );
}

#[test]
fn sets_are_keyed_by_sender_and_fragment_id() {
    let other_sender = [0x22; 8];
    let a = message(SENDER, 150);
    let b = Frame {
        payload: vec![0xEE; 150],
        ..message(other_sender, 0)
    };
    // Same fragment ID from two senders: two independent sets.
    let from_a = fragment(&a, MIN_CHUNK_SIZE, [9; 8]).expect("fragments");
    let from_b = fragment(&b, MIN_CHUNK_SIZE, [9; 8]).expect("fragments");
    assert_eq!(from_a.len(), from_b.len());

    let now = Instant::now();
    let mut reassembler = Reassembler::default();
    let mut yielded = Vec::new();
    for (x, y) in from_a.iter().zip(&from_b) {
        yielded.extend(reassembler.accept(x, now).expect("accepted"));
        yielded.extend(reassembler.accept(y, now).expect("accepted"));
    }
    assert_eq!(yielded, vec![a, b]);

    // The same sender with another ID is another set too.
    let first = fragment(&message(SENDER, 150), MIN_CHUNK_SIZE, [1; 8]).expect("fragments");
    let second = fragment(&message(SENDER, 150), MIN_CHUNK_SIZE, [2; 8]).expect("fragments");
    reassembler.accept(&first[0], now).expect("accepted");
    reassembler.accept(&second[0], now).expect("accepted");
    assert_eq!(reassembler.pending_sets(), 2);
}

#[test]
fn incomplete_set_expires_and_late_fragment_yields_nothing() {
    let (inner, fragments) = vector_inner();
    let t0 = Instant::now();
    let mut reassembler = Reassembler::default();
    reassembler.accept(&fragments[0], t0).expect("accepted");
    reassembler.accept(&fragments[1], t0).expect("accepted");
    assert_eq!(reassembler.pending_sets(), 1);

    let late = t0 + DEFAULT_LIFETIME + Duration::from_secs(1);
    assert_eq!(reassembler.accept(&fragments[2], late).expect("ok"), None);
    // Only the late fragment is held, in a fresh set.
    assert_eq!(reassembler.pending_sets(), 1);
    assert_eq!(reassembler.buffered_bytes(), data_len(&fragments[2]));

    // The expired chunks are gone: they must be sent again to finish.
    reassembler.accept(&fragments[0], late).expect("accepted");
    assert_eq!(
        reassembler.accept(&fragments[1], late).expect("accepted"),
        Some(inner)
    );
}

#[test]
fn purge_discards_exactly_the_expired_sets() {
    let lifetime = Duration::from_secs(10);
    let limits = Limits {
        lifetime,
        ..Limits::default()
    };
    let (_, old) = train(1);
    let (_, young) = train(2);
    let t0 = Instant::now();
    let mut reassembler = Reassembler::new(limits);
    reassembler.accept(&old[0], t0).expect("accepted");
    reassembler
        .accept(&young[0], t0 + Duration::from_secs(6))
        .expect("accepted");

    assert_eq!(
        reassembler.purge_expired(t0 + lifetime - Duration::from_millis(1)),
        0
    );
    assert_eq!(reassembler.pending_sets(), 2);
    assert_eq!(reassembler.purge_expired(t0 + lifetime), 1);
    assert_eq!(reassembler.pending_sets(), 1);
    assert_eq!(reassembler.buffered_bytes(), data_len(&young[0]));
    assert_eq!(reassembler.purge_expired(t0 + Duration::from_secs(16)), 1);
    assert_eq!(reassembler.pending_sets(), 0);
    assert_eq!(reassembler.buffered_bytes(), 0);
}

#[test]
fn new_fragments_do_not_extend_a_sets_lifetime() {
    let (_, fragments) = train(1);
    let t0 = Instant::now();
    let mut reassembler = Reassembler::default();
    reassembler.accept(&fragments[0], t0).expect("accepted");
    reassembler
        .accept(&fragments[1], t0 + Duration::from_secs(20))
        .expect("accepted");
    reassembler
        .accept(&fragments[2], t0 + Duration::from_secs(29))
        .expect("accepted");
    // The set started at t0, so at t0 + 30 s it is gone and this starts anew.
    reassembler
        .accept(&fragments[3], t0 + DEFAULT_LIFETIME)
        .expect("accepted");
    assert_eq!(reassembler.pending_sets(), 1);
    assert_eq!(reassembler.buffered_bytes(), data_len(&fragments[3]));
}

#[test]
fn delivered_set_can_be_delivered_again_after_the_lifetime() {
    let (inner, fragments) = vector_inner();
    let t0 = Instant::now();
    let mut reassembler = Reassembler::default();
    let deliver = |reassembler: &mut Reassembler, at: Instant| {
        fragments
            .iter()
            .filter_map(|f| reassembler.accept(f, at).expect("accepted"))
            .collect::<Vec<_>>()
    };
    assert_eq!(deliver(&mut reassembler, t0), vec![inner.clone()]);
    assert!(deliver(&mut reassembler, t0 + Duration::from_secs(1)).is_empty());
    let later = t0 + DEFAULT_LIFETIME + Duration::from_secs(1);
    assert_eq!(deliver(&mut reassembler, later), vec![inner]);
}

#[test]
fn concurrent_sets_are_capped_and_refusal_keeps_existing_sets() {
    let limits = Limits {
        max_sets: 2,
        ..Limits::default()
    };
    let (inner, first) = train(1);
    let (_, second) = train(2);
    let (_, third) = train(3);
    let now = Instant::now();
    let mut reassembler = Reassembler::new(limits);
    reassembler.accept(&first[0], now).expect("accepted");
    reassembler.accept(&second[0], now).expect("accepted");

    assert!(matches!(
        refusal(reassembler.accept(&third[0], now)),
        FragmentError::TooManySets { limit: 2 }
    ));
    assert_eq!(reassembler.pending_sets(), 2);

    // A frame that fits one fragment needs no slot.
    let lone = fragment(&message(SENDER, 20), DEFAULT_CHUNK_SIZE, [7; 8]).expect("fragments");
    assert!(
        reassembler
            .accept(&lone[0], now)
            .expect("accepted")
            .is_some()
    );

    // Existing sets still finish, and finishing frees a slot.
    let mut done = None;
    for f in &first[1..] {
        done = reassembler.accept(f, now).expect("accepted");
    }
    assert_eq!(done, Some(inner));
    reassembler.accept(&third[0], now).expect("accepted");
    assert_eq!(reassembler.pending_sets(), 2);
}

#[test]
fn set_size_is_capped_and_refusal_keeps_the_set() {
    let limits = Limits {
        max_set_bytes: 100,
        ..Limits::default()
    };
    let (_, fragments) = train(1);
    let now = Instant::now();
    let mut reassembler = Reassembler::new(limits);
    reassembler.accept(&fragments[0], now).expect("accepted");
    assert!(matches!(
        refusal(reassembler.accept(&fragments[1], now)),
        FragmentError::SetTooLarge {
            bytes: 128,
            limit: 100
        }
    ));
    assert_eq!(reassembler.buffered_bytes(), 64);
    // A smaller chunk still fits under the cap.
    reassembler.accept(&fragments[3], now).expect("accepted");
    assert_eq!(reassembler.buffered_bytes(), 64 + 30);
    assert_eq!(reassembler.pending_sets(), 1);
}

#[test]
fn first_fragment_over_the_set_cap_creates_no_set() {
    let limits = Limits {
        max_set_bytes: 50,
        ..Limits::default()
    };
    let (_, fragments) = train(1);
    let mut reassembler = Reassembler::new(limits);
    assert!(matches!(
        refusal(reassembler.accept(&fragments[0], Instant::now())),
        FragmentError::SetTooLarge {
            bytes: 64,
            limit: 50
        }
    ));
    assert_eq!(reassembler.pending_sets(), 0);
    assert_eq!(reassembler.buffered_bytes(), 0);
}

#[test]
fn total_buffered_bytes_are_capped_and_expiry_frees_them() {
    let limits = Limits {
        max_total_bytes: 130,
        ..Limits::default()
    };
    let (_, a) = train(1);
    let (_, b) = train(2);
    let t0 = Instant::now();
    let mut reassembler = Reassembler::new(limits);
    reassembler.accept(&a[0], t0).expect("accepted");
    reassembler.accept(&b[0], t0).expect("accepted");
    assert_eq!(reassembler.buffered_bytes(), 128);

    assert!(matches!(
        refusal(reassembler.accept(&a[1], t0)),
        FragmentError::BufferFull {
            bytes: 192,
            limit: 130
        }
    ));
    assert_eq!(reassembler.buffered_bytes(), 128);
    assert_eq!(reassembler.pending_sets(), 2);

    let later = t0 + DEFAULT_LIFETIME;
    reassembler.accept(&a[1], later).expect("accepted");
    assert_eq!(reassembler.pending_sets(), 1);
    assert_eq!(reassembler.buffered_bytes(), 64);
}

#[test]
fn declared_total_is_bounded_and_costs_only_received_bytes() {
    let now = Instant::now();
    let mut reassembler = Reassembler::default();
    let limit = Limits::default().max_set_fragments;
    let total = u16::try_from(limit).expect("default limit fits u16");

    reassembler
        .accept(&raw(SENDER, [1; 8], 0, total, MESSAGE, b"x"), now)
        .expect("accepted");
    assert_eq!(reassembler.buffered_bytes(), 1);

    for over in [total + 1, u16::MAX] {
        assert!(matches!(
            refusal(reassembler.accept(&raw(SENDER, [2; 8], 0, over, MESSAGE, b"x"), now)),
            FragmentError::InvalidTotal { total, .. } if total == over
        ));
    }
    assert_eq!(reassembler.pending_sets(), 1);
    assert_eq!(reassembler.buffered_bytes(), 1);
}

#[test]
fn fragment_count_limit_is_configurable() {
    let limits = Limits {
        max_set_fragments: 4,
        ..Limits::default()
    };
    let now = Instant::now();
    let mut reassembler = Reassembler::new(limits);
    reassembler
        .accept(&raw(SENDER, [1; 8], 0, 4, MESSAGE, b"x"), now)
        .expect("accepted");
    assert!(matches!(
        refusal(reassembler.accept(&raw(SENDER, [2; 8], 0, 5, MESSAGE, b"x"), now)),
        FragmentError::InvalidTotal { total: 5, limit: 4 }
    ));
}

#[test]
fn malformed_fragments_are_refused_without_a_trace() {
    let now = Instant::now();
    let mut reassembler = Reassembler::default();
    let mut refused = |frame: Frame| refusal(reassembler.accept(&frame, now));

    let not_fragment = message(SENDER, 10);
    assert!(matches!(
        refused(not_fragment),
        FragmentError::NotFragment(MESSAGE)
    ));

    for len in [0, 8, 12, 13] {
        let mut frame = raw(SENDER, [1; 8], 0, 2, MESSAGE, b"x");
        frame.payload.truncate(len);
        assert!(
            matches!(refused(frame), FragmentError::Truncated { len: l } if l == len),
            "{len} byte payload"
        );
    }
    assert!(matches!(
        refused(raw(SENDER, [1; 8], 0, 0, MESSAGE, b"x")),
        FragmentError::InvalidTotal { total: 0, .. }
    ));
    assert!(matches!(
        refused(raw(SENDER, [1; 8], 2, 2, MESSAGE, b"x")),
        FragmentError::IndexOutOfRange { index: 2, total: 2 }
    ));
    assert!(matches!(
        refused(raw(SENDER, [1; 8], u16::MAX, 2, MESSAGE, b"x")),
        FragmentError::IndexOutOfRange { .. }
    ));
    assert!(matches!(
        refused(raw(SENDER, [1; 8], 0, 2, 0x20, b"x")),
        FragmentError::NestedFragment
    ));

    assert_eq!(reassembler.pending_sets(), 0);
    assert_eq!(reassembler.buffered_bytes(), 0);
}

#[test]
fn fragment_must_agree_with_its_set() {
    let now = Instant::now();
    let mut reassembler = Reassembler::default();
    reassembler
        .accept(&raw(SENDER, [1; 8], 0, 3, MESSAGE, b"aa"), now)
        .expect("accepted");

    let other_total = raw(SENDER, [1; 8], 1, 4, MESSAGE, b"bb");
    let other_type = raw(SENDER, [1; 8], 1, 3, 0x01, b"bb");
    let mut directed = raw(SENDER, [1; 8], 1, 3, MESSAGE, b"bb");
    directed.recipient_id = Some([0x77; 8]);
    for frame in [other_total, other_type, directed] {
        assert!(matches!(
            refusal(reassembler.accept(&frame, now)),
            FragmentError::Inconsistent
        ));
    }
    assert_eq!(reassembler.buffered_bytes(), 2);

    // An all-0xFF recipient is a broadcast, like no recipient.
    let mut broadcast = raw(SENDER, [1; 8], 1, 3, MESSAGE, b"bb");
    broadcast.recipient_id = Some([0xFF; 8]);
    assert_eq!(reassembler.accept(&broadcast, now).expect("accepted"), None);
    assert_eq!(reassembler.buffered_bytes(), 4);
}

#[test]
fn reassembled_type_must_match_the_claimed_type() {
    let (_, mut fragments) = train(1);
    for f in &mut fragments {
        f.payload[12] = 0x01;
    }
    let now = Instant::now();
    let mut reassembler = Reassembler::default();
    for f in &fragments[..3] {
        reassembler.accept(f, now).expect("accepted");
    }
    assert!(matches!(
        refusal(reassembler.accept(&fragments[3], now)),
        FragmentError::TypeMismatch {
            claimed: 0x01,
            actual: MESSAGE
        }
    ));
    assert_eq!(reassembler.pending_sets(), 0);
    assert_eq!(reassembler.buffered_bytes(), 0);
}

#[test]
fn undecodable_reassembly_is_an_error_and_frees_the_set() {
    let now = Instant::now();
    let mut reassembler = Reassembler::default();
    reassembler
        .accept(&raw(SENDER, [1; 8], 0, 2, MESSAGE, &[0xFF; 20]), now)
        .expect("accepted");
    assert!(matches!(
        refusal(reassembler.accept(&raw(SENDER, [1; 8], 1, 2, MESSAGE, &[0xFF; 20]), now)),
        FragmentError::Frame(_)
    ));
    assert_eq!(reassembler.pending_sets(), 0);
    assert_eq!(reassembler.buffered_bytes(), 0);
}

#[test]
fn mismatched_sender_does_not_block_a_valid_retry() {
    let inner = message(SENDER, 20);
    let mut frame = fragment(&inner, DEFAULT_CHUNK_SIZE, [1; 8])
        .unwrap()
        .remove(0);
    let now = Instant::now();
    let mut reassembler = Reassembler::default();
    // First sender byte in the enclosed v1 header.
    frame.payload[HEADER_LEN + 14] ^= 1;
    assert!(matches!(
        reassembler.accept(&frame, now),
        Err(FragmentError::Inconsistent)
    ));
    frame.payload[HEADER_LEN + 14] ^= 1;
    assert_eq!(reassembler.accept(&frame, now).unwrap(), Some(inner));
}

proptest! {
    #[test]
    fn shuffled_fragments_reassemble(
        payload in proptest::collection::vec(any::<u8>(), 1..3000),
        chunk_size in MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE,
        seed in any::<u64>(),
        id in any::<[u8; 8]>(),
    ) {
        let inner = Frame { payload, ..message(SENDER, 0) };
        let mut fragments = fragment(&inner, chunk_size, id).expect("fragments");
        shuffle(&mut fragments, seed);

        let now = Instant::now();
        let mut reassembler = Reassembler::default();
        let mut yielded = Vec::new();
        for f in &fragments {
            yielded.extend(reassembler.accept(f, now).expect("accepted"));
        }
        prop_assert_eq!(yielded, vec![inner]);
        prop_assert_eq!(reassembler.pending_sets(), 0);
        prop_assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn accept_never_panics_and_stays_within_limits(
        fragments in proptest::collection::vec(
            (
                0u8..3,
                0u8..3,
                0u16..6,
                0u16..6,
                prop_oneof![Just(MESSAGE), Just(0x01), Just(0x20), any::<u8>()],
                proptest::collection::vec(any::<u8>(), 0..40),
            ),
            1..60,
        ),
    ) {
        let limits = Limits {
            max_sets: 3,
            max_set_fragments: 5,
            max_set_bytes: 64,
            max_total_bytes: 100,
            lifetime: DEFAULT_LIFETIME,
        };
        let mut reassembler = Reassembler::new(limits);
        let now = Instant::now();
        for (sender, id, index, total, original, data) in fragments {
            let frame = raw([sender; 8], [id; 8], index, total, original, &data);
            let _ = reassembler.accept(&frame, now);
            prop_assert!(reassembler.pending_sets() <= limits.max_sets);
            prop_assert!(reassembler.buffered_bytes() <= limits.max_total_bytes);
        }
    }
}
