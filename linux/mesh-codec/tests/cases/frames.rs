//! Frame codec tests: golden vectors, signing bytes, padding, peer IDs,
//! malformed input and property tests.
//!
//! Two kinds of signature appear in the vectors. The `binaryProtocol` frames
//! carry a synthetic signature (the bytes 0x00..0x3f) that only exercises the
//! codec and must NOT verify. The `wirePayloadInterop` cases carry real
//! Ed25519 signatures made with `inputs.signingSeed` over upstream's signing
//! preimage, so they are the authoritative signing vectors.

use std::sync::LazyLock;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use mesh_codec::frame::{
    FLAG_COMPRESSED, FLAG_HAS_RECIPIENT, FLAG_HAS_ROUTE, FLAG_HAS_SIGNATURE, FLAG_RSR, Frame,
    FrameError, MessageType, PayloadError, fingerprint, pad, peer_id, signing_block_size, unpad,
    wire_block_size,
};
use proptest::prelude::*;

use crate::support::load;

const FIXED_HUFFMAN_TEXT: &str = "hello hello hello hello hello hello";
const FIXED_HUFFMAN_STREAM: &str = "cb48cdc9c957c8c0470200";
const DYNAMIC_HUFFMAN_TEXT: &str = "signal up mesh up node the is up node up gate gate relay up is mesh node signal relay north node relay signal north node north gate the the the node relay signal north signal mesh relay signal the up ";
const DYNAMIC_HUFFMAN_STREAM: &str = "754d5b0ec02008bb0a57231951138746f4c3db4fc02ddbc73e78b4a5455260cc302a9c2451279783a04782240f5c3360276f8d324ea5d68199ec443cc8452ead6fde89adbe785f2d509fddf5e7d9c0fe7d64358d0a17";

fn bytes(hex_str: &str) -> Vec<u8> {
    hex::decode(hex_str).expect("vector hex decodes")
}

fn array<const N: usize>(hex_str: &str) -> [u8; N] {
    bytes(hex_str)
        .try_into()
        .expect("vector hex has the expected length")
}

fn route_of(route: Option<&[String]>) -> Vec<[u8; 8]> {
    route
        .unwrap_or_default()
        .iter()
        .map(|hop| array::<8>(hop))
        .collect()
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&array::<32>(&load().inputs.signing_seed))
}

fn verifying_key() -> VerifyingKey {
    VerifyingKey::from_bytes(&array::<32>(&load().inputs.signing_public_key))
        .expect("vector public key is valid")
}

fn verifies(key: &VerifyingKey, message: &[u8], signature: &[u8; 64]) -> bool {
    key.verify(message, &Signature::from_bytes(signature))
        .is_ok()
}

/// Swift's signing preimage worked out by hand from an *unpadded* wire frame,
/// without using the codec: TTL zero, no signature, no RSR bit, then padded to
/// the pre-256-stride signing block (256/512/1024/2048 with 16 spare bytes).
/// Padding is skipped when it would need more than 255 bytes, as upstream does.
fn reference_signing_bytes(unpadded_wire: &[u8]) -> Vec<u8> {
    let mut out = unpadded_wire.to_vec();
    out[2] = 0;
    let had_signature = out[11] & 0x02 != 0;
    out[11] &= !0x12;
    if had_signature {
        out.truncate(out.len() - 64);
    }
    let total = out.len() + 16;
    let target = [256usize, 512, 1024, 2048]
        .into_iter()
        .find(|&block| total <= block)
        .unwrap_or(out.len());
    let needed = target - out.len();
    if (1..=255).contains(&needed) {
        out.resize(target, u8::try_from(needed).expect("at most 255"));
    }
    out
}

fn raw_v1(message_type: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![1, message_type, 3];
    out.extend_from_slice(&1_764_460_800_000u64.to_be_bytes());
    out.push(flags);
    out.extend_from_slice(
        &u16::try_from(payload.len())
            .expect("payload fits")
            .to_be_bytes(),
    );
    out.extend_from_slice(&[0x11; 8]);
    out.extend_from_slice(payload);
    out
}

fn compressed(original_len: u16, stream: &[u8]) -> Vec<u8> {
    let mut out = original_len.to_be_bytes().to_vec();
    out.extend_from_slice(stream);
    out
}

/// Wire payload for a compressed frame: size prefix plus one stored DEFLATE block.
fn stored_deflate(version: u8, body: &[u8]) -> Vec<u8> {
    let len = u16::try_from(body.len()).expect("small body");
    let mut out = if version == 2 {
        u32::from(len).to_be_bytes().to_vec()
    } else {
        len.to_be_bytes().to_vec()
    };
    out.push(0x01);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(!len).to_le_bytes());
    out.extend_from_slice(body);
    out
}

fn blank_frame() -> Frame {
    Frame {
        version: 1,
        message_type: MessageType::Message,
        ttl: 1,
        timestamp_ms: 1,
        flags: 0,
        sender_id: [7; 8],
        recipient_id: None,
        route: Vec::new(),
        payload: b"abc".to_vec(),
        signature: None,
    }
}

// --- Golden vectors -------------------------------------------------------

#[test]
fn binary_protocol_vectors_decode_and_reencode_exactly() {
    let vectors = load();
    assert!(!vectors.binary_protocol.frames.is_empty());
    for case in &vectors.binary_protocol.frames {
        let unpadded = bytes(&case.unpadded_hex);
        let padded = bytes(&case.padded_hex);
        for (label, wire) in [("unpadded", &unpadded), ("padded", &padded)] {
            let frame = Frame::decode(wire)
                .unwrap_or_else(|err| panic!("{} {label} does not decode: {err}", case.name));
            let name = format!("{} {label}", case.name);
            assert_eq!(frame.version, case.version, "{name}");
            assert_eq!(u8::from(frame.message_type), case.message_type, "{name}");
            assert_eq!(frame.ttl, case.ttl, "{name}");
            assert_eq!(frame.timestamp_ms, case.timestamp_millis, "{name}");
            assert_eq!(frame.sender_id, array::<8>(&case.sender_id), "{name}");
            assert_eq!(
                frame.recipient_id,
                case.recipient_id.as_deref().map(array::<8>),
                "{name}"
            );
            assert_eq!(frame.route, route_of(case.route.as_deref()), "{name}");
            assert_eq!(frame.flags & FLAG_RSR != 0, case.is_rsr, "{name}");
            assert_eq!(frame.flags, unpadded[11], "{name} complete wire flags");
            assert_eq!(frame.payload, bytes(&case.payload_hex), "{name}");
            assert_eq!(
                frame.signature,
                case.signature_hex.as_deref().map(array::<64>),
                "{name}"
            );

            assert_eq!(
                frame.encode(false).as_deref(),
                Ok(unpadded.as_slice()),
                "{name}"
            );
            assert_eq!(
                frame.encode(true).as_deref(),
                Ok(padded.as_slice()),
                "{name}"
            );
        }
    }
}

#[test]
fn v2_routed_vector_keeps_route_hops_and_flags() {
    let vectors = load();
    let case = vectors
        .binary_protocol
        .frames
        .iter()
        .find(|case| case.name == "v2_routed_rsr_signed")
        .expect("vector exists");
    let frame = Frame::decode(&bytes(&case.padded_hex)).expect("decodes");
    let hops: Vec<[u8; 8]> = vectors
        .inputs
        .route_hops
        .iter()
        .map(|hop| array::<8>(hop))
        .collect();
    assert_eq!(frame.route, hops);
    assert_eq!(
        frame.flags,
        FLAG_HAS_RECIPIENT | FLAG_HAS_SIGNATURE | FLAG_HAS_ROUTE | FLAG_RSR
    );
    assert_eq!(
        frame.recipient_id,
        Some(array::<8>(&vectors.inputs.recipient_id))
    );
    assert_eq!(frame.sender_id, array::<8>(&vectors.inputs.sender_id));
    assert_eq!(frame.timestamp_ms, vectors.inputs.timestamp_millis);
}

#[test]
fn synthetic_vector_signatures_round_trip_but_do_not_verify() {
    let vectors = load();
    let key = verifying_key();
    let mut checked = 0;
    for case in &vectors.binary_protocol.frames {
        let Some(signature_hex) = &case.signature_hex else {
            continue;
        };
        let synthetic: [u8; 64] = array(signature_hex);
        assert_eq!(
            synthetic.to_vec(),
            (0u8..64).collect::<Vec<_>>(),
            "{} uses the 00..3f placeholder",
            case.name
        );
        let unpadded = bytes(&case.unpadded_hex);
        let frame = Frame::decode(&unpadded).expect("decodes");
        assert_eq!(frame.signature, Some(synthetic), "{}", case.name);

        // The signing bytes are still well defined and match the reference.
        let signing = frame.signing_bytes().expect("signing bytes");
        assert_eq!(signing, reference_signing_bytes(&unpadded), "{}", case.name);
        assert!(
            !verifies(&key, &signing, &synthetic),
            "{} placeholder signature must not verify",
            case.name
        );
        checked += 1;
    }
    assert_eq!(checked, 2);
}

#[test]
fn wire_payload_interop_vectors_preserve_bytes_and_verify() {
    let vectors = load();
    let key = verifying_key();
    let signer = signing_key();
    assert_eq!(
        signer.verifying_key().to_bytes(),
        array::<32>(&vectors.inputs.signing_public_key),
        "seed derives the vector public key"
    );
    assert_eq!(vectors.wire_payload_interop.cases.len(), 3);

    for case in &vectors.wire_payload_interop.cases {
        let name = &case.name;
        let wire = bytes(&case.wire_frame_hex);
        let frame = Frame::decode(&wire).unwrap_or_else(|err| panic!("{name}: {err}"));

        assert_eq!(frame.version, case.version, "{name}");
        assert_eq!(u8::from(frame.message_type), case.message_type, "{name}");
        assert_eq!(frame.ttl, case.ttl, "{name}");
        assert_eq!(frame.timestamp_ms, case.timestamp_millis, "{name}");
        assert_eq!(frame.sender_id, array::<8>(&case.sender_id), "{name}");
        assert_eq!(
            frame.recipient_id,
            case.recipient_id.as_deref().map(array::<8>),
            "{name}"
        );
        assert_eq!(frame.route, route_of(case.route.as_deref()), "{name}");
        let signature: [u8; 64] = array(&case.signature_hex);
        assert_eq!(frame.signature, Some(signature), "{name}");

        // The payload is held as received; decoding inflates on demand.
        let plain = case.payload_utf8.as_bytes();
        assert_eq!(
            frame.flags & FLAG_COMPRESSED != 0,
            case.is_compressed_on_wire,
            "{name}"
        );
        assert_eq!(
            &*frame.decoded_payload().expect("inflates"),
            plain,
            "{name}"
        );
        if case.is_compressed_on_wire {
            let prefix_len = if case.version == 2 { 4 } else { 2 };
            let declared = frame.payload[..prefix_len]
                .iter()
                .fold(0usize, |acc, &byte| (acc << 8) | usize::from(byte));
            assert_eq!(declared, plain.len(), "{name} original-size prefix");
            assert_ne!(frame.payload, plain, "{name} keeps compressed bytes");
        } else {
            assert_eq!(frame.payload, plain, "{name}");
        }

        // Re-encoding reproduces the received bytes.
        assert_eq!(
            frame.encode(false).as_deref(),
            Ok(wire.as_slice()),
            "{name}"
        );

        // Signing bytes: the codec, the hand-derived reference and the vector agree.
        let preimage = bytes(&case.signing_preimage_hex);
        assert_eq!(reference_signing_bytes(&wire), preimage, "{name} reference");
        assert_eq!(frame.signing_bytes().as_ref(), Ok(&preimage), "{name}");
        assert!(
            frame
                .signing_preimages()
                .expect("preimages")
                .contains(&preimage),
            "{name}"
        );

        // As in WireFormatVectorTests.swift, compare the exact preimage and
        // verify the published signature. A different signer can produce
        // different valid bytes for the same key and message.
        assert!(verifies(&key, &preimage, &signature), "{name} verifies");
        let local = signer.sign(&frame.signing_bytes().unwrap()).to_bytes();
        assert!(verifies(&key, &preimage, &local), "{name} local signature");

        // Relay: new TTL and RSR bit give the vector's relayed frame, which
        // still verifies against the same signature.
        let mut relayed = frame.clone();
        relayed.ttl = case.relay_ttl;
        if case.relay_is_rsr {
            relayed.flags |= FLAG_RSR;
        } else {
            relayed.flags &= !FLAG_RSR;
        }
        let relayed_wire = bytes(&case.relayed_wire_frame_hex);
        assert_eq!(
            relayed.encode(false).as_deref(),
            Ok(relayed_wire.as_slice()),
            "{name} relay"
        );
        let next_hop = Frame::decode(&relayed_wire).expect("relayed frame decodes");
        assert_eq!(
            &*next_hop.decoded_payload().expect("inflates"),
            plain,
            "{name}"
        );
        let next_preimage = next_hop.signing_bytes().expect("signing bytes");
        assert_eq!(next_preimage, preimage, "{name} relay keeps preimage");
        assert!(
            verifies(&key, &next_preimage, &signature),
            "{name} relay verifies"
        );
        let mut modified = next_preimage;
        modified[3] ^= 1; // Timestamp is covered, unlike TTL and RSR.
        assert!(
            !verifies(&key, &modified, &signature),
            "{name} changed timestamp"
        );
    }
}

#[test]
fn signing_bytes_ignore_ttl_signature_and_rsr() {
    let vectors = load();
    let case = vectors
        .binary_protocol
        .frames
        .iter()
        .find(|case| case.name == "v2_routed_rsr_signed")
        .expect("vector exists");
    let frame = Frame::decode(&bytes(&case.unpadded_hex)).expect("decodes");
    let expected = frame.signing_bytes().expect("signing bytes");

    let mut changed = frame;
    changed.ttl = 0xee;
    changed.flags &= !FLAG_RSR;
    changed.signature = None;
    assert_eq!(changed.signing_bytes().as_ref(), Ok(&expected));
}

#[test]
fn signing_padding_is_skipped_when_it_would_exceed_255_bytes() {
    // 22 byte header and sender + 1078 payload = 1100 bytes. The signing block
    // is 2048, 948 away, so upstream leaves the preimage unpadded; the wire
    // block is 1280, so a verifier also accepts the wire-padded form.
    let mut frame = blank_frame();
    frame.payload = vec![0x5a; 1078];
    let unpadded = frame.encode(false).expect("encodes");
    assert_eq!(unpadded.len(), 1100);
    assert_eq!(frame.encode(true).expect("encodes").len(), 1280);

    let signing = frame.signing_bytes().expect("signing bytes");
    assert_eq!(signing.len(), 1100);
    assert_eq!(signing, reference_signing_bytes(&unpadded));
    let preimages = frame.signing_preimages().expect("preimages");
    assert_eq!(preimages.len(), 2);
    assert_eq!(preimages[0], signing);
    assert_eq!(preimages[1].len(), 1280);
}

// --- Padding and peer IDs -------------------------------------------------

#[test]
fn padding_block_sizes_match_vectors() {
    let vectors = load();
    assert!(!vectors.padding.wire_block_sizes.is_empty());
    for entry in &vectors.padding.wire_block_sizes {
        assert_eq!(
            wire_block_size(entry.input_length),
            entry.target_length,
            "wire block for {}",
            entry.input_length
        );
    }
    assert!(!vectors.padding.signing_block_sizes.is_empty());
    for entry in &vectors.padding.signing_block_sizes {
        assert_eq!(
            signing_block_size(entry.input_length),
            entry.target_length,
            "signing block for {}",
            entry.input_length
        );
    }
}

#[test]
fn pkcs7_padding_matches_vectors() {
    let vectors = load();
    assert!(!vectors.padding.pkcs7_samples.is_empty());
    for sample in &vectors.padding.pkcs7_samples {
        let input = bytes(&sample.input_hex);
        let expected = bytes(&sample.padded_hex);
        let padded = pad(&input, sample.target_length);
        assert_eq!(padded, expected);
        assert_eq!(unpad(&padded), input.as_slice());
    }
}

#[test]
fn padding_edges_follow_upstream() {
    // More than 255 bytes of padding is not applied.
    assert_eq!(pad(&[1, 2, 3], 300), vec![1, 2, 3]);
    assert_eq!(pad(&[1, 2, 3], 258).len(), 258);
    // Invalid padding is not stripped.
    assert_eq!(unpad(&[1, 2, 3, 2]), &[1, 2, 3, 2]);
    assert_eq!(unpad(&[1, 2, 3, 0]), &[1, 2, 3, 0]);
    assert_eq!(unpad(&[]), &[] as &[u8]);
}

#[test]
fn peer_id_derivation_matches_vector() {
    let vectors = load();
    let key: [u8; 32] = array(&vectors.peer_id.public_key_hex);
    assert_eq!(
        vectors.peer_id.public_key_hex,
        vectors.inputs.noise_public_key
    );
    assert_eq!(
        hex::encode(fingerprint(&key)),
        vectors.peer_id.fingerprint_hex
    );
    assert_eq!(hex::encode(peer_id(&key)), vectors.peer_id.short_peer_id);
    assert_eq!(hex::encode(peer_id(&key)), vectors.peer_id.routing_data_hex);
    assert_eq!(peer_id(&key).to_vec(), fingerprint(&key)[..8].to_vec());
}

// --- Message types and unknown values -------------------------------------

#[test]
fn message_type_values_and_names() {
    let known = [
        (0x01, "announce"),
        (0x02, "message"),
        (0x03, "leave"),
        (0x04, "courierEnvelope"),
        (0x10, "noiseHandshake"),
        (0x11, "noiseEncrypted"),
        (0x20, "fragment"),
        (0x21, "requestSync"),
        (0x22, "fileTransfer"),
        (0x23, "boardPost"),
        (0x24, "prekeyBundle"),
        (0x25, "groupMessage"),
        (0x26, "ping"),
        (0x27, "pong"),
        (0x28, "nostrCarrier"),
        (0x29, "voiceFrame"),
        (0x2c, "announceV2"),
    ];
    for (value, name) in known {
        let message_type = MessageType::from(value);
        assert_eq!(message_type.name(), name);
        assert_eq!(u8::from(message_type), value);
    }
    assert_eq!(MessageType::from(0x01), MessageType::Announce);
    assert_eq!(MessageType::from(0x20), MessageType::Fragment);

    for value in 0..=u8::MAX {
        let message_type = MessageType::from(value);
        assert_eq!(u8::from(message_type), value);
        let named = known.iter().any(|&(known_value, _)| known_value == value);
        assert_eq!(matches!(message_type, MessageType::Unknown(_)), !named);
        if !named {
            assert_eq!(message_type, MessageType::Unknown(value));
            assert_eq!(message_type.name(), "unknown");
        }
    }
}

#[test]
fn unknown_message_types_survive_decode_and_reencode() {
    for value in [0x00, 0x05, 0x2a, 0x2b, 0x2d, 0x7f, 0xff] {
        let wire = raw_v1(value, FLAG_RSR | 0xe0, b"future payload");
        let frame = Frame::decode(&wire).expect("unknown types decode");
        assert_eq!(frame.message_type, MessageType::Unknown(value));
        assert_eq!(frame.encode(false).as_deref(), Ok(wire.as_slice()));
        assert_eq!(Frame::decode(&frame.encode(true).expect("pads")), Ok(frame));
    }
}

// --- Flags and layout details ---------------------------------------------

#[test]
fn reserved_and_inapplicable_flag_bits_survive_reencode() {
    // Version 1 ignores the route bit and reserved bits, but a relay must not
    // change them.
    let v1 = raw_v1(0x02, FLAG_HAS_ROUTE | FLAG_RSR | 0xe0, b"abc");
    let frame = Frame::decode(&v1).expect("decodes");
    assert!(frame.route.is_empty());
    assert_eq!(frame.flags, FLAG_HAS_ROUTE | FLAG_RSR | 0xe0);
    assert_eq!(frame.encode(false).as_deref(), Ok(v1.as_slice()));

    // Version 2 with the route bit and zero hops.
    let mut v2 = vec![2, 0x02, 5];
    v2.extend_from_slice(&9u64.to_be_bytes());
    v2.push(FLAG_HAS_ROUTE);
    v2.extend_from_slice(&3u32.to_be_bytes());
    v2.extend_from_slice(&[0x11; 8]);
    v2.push(0);
    v2.extend_from_slice(b"abc");
    let frame = Frame::decode(&v2).expect("decodes");
    assert!(frame.route.is_empty());
    assert_eq!(frame.flags, FLAG_HAS_ROUTE);
    assert_eq!(frame.encode(false).as_deref(), Ok(v2.as_slice()));
    // Upstream drops the empty route from the signing form.
    assert_eq!(
        frame.signing_bytes().expect("signing bytes"),
        reference_signing_bytes(&{
            let mut stripped = v2.clone();
            stripped[11] = 0;
            stripped.remove(v2.len() - 4);
            stripped
        })
    );
}

#[test]
fn encode_derives_presence_bits_from_fields() {
    let mut frame = blank_frame();
    frame.flags = FLAG_HAS_RECIPIENT | FLAG_HAS_SIGNATURE;
    let wire = frame.encode(false).expect("encodes");
    assert_eq!(wire[11], 0, "stale presence bits are not written");

    frame.recipient_id = Some([1; 8]);
    frame.signature = Some([2; 64]);
    let wire = frame.encode(false).expect("encodes");
    assert_eq!(wire[11], FLAG_HAS_RECIPIENT | FLAG_HAS_SIGNATURE);
    let decoded = Frame::decode(&wire).expect("decodes");
    assert_eq!(decoded.recipient_id, Some([1; 8]));
    assert_eq!(decoded.signature, Some([2; 64]));
}

#[test]
fn encode_rejects_unrepresentable_frames() {
    let mut frame = blank_frame();
    frame.version = 3;
    assert_eq!(frame.encode(false), Err(FrameError::UnsupportedVersion(3)));
    assert_eq!(
        frame.signing_bytes(),
        Err(FrameError::UnsupportedVersion(3))
    );

    let mut frame = blank_frame();
    frame.route = vec![[1; 8]];
    assert_eq!(frame.encode(false), Err(FrameError::RouteNotSupported));

    let mut frame = blank_frame();
    frame.version = 2;
    frame.route = vec![[1; 8]; 256];
    assert_eq!(frame.encode(false), Err(FrameError::RouteTooLong(256)));

    let mut frame = blank_frame();
    frame.payload = vec![0; 65_536];
    assert_eq!(
        frame.encode(false),
        Err(FrameError::PayloadTooLong {
            length: 65_536,
            max: 65_535
        })
    );
    frame.version = 2;
    assert!(frame.encode(false).is_ok(), "version 2 has a 32-bit length");
}

// --- Malformed input ------------------------------------------------------

static VECTOR_WIRES: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
    let vectors = load();
    let mut wires = Vec::new();
    for case in &vectors.binary_protocol.frames {
        wires.push(bytes(&case.unpadded_hex));
        wires.push(bytes(&case.padded_hex));
    }
    for case in &vectors.wire_payload_interop.cases {
        wires.push(bytes(&case.wire_frame_hex));
        wires.push(bytes(&case.relayed_wire_frame_hex));
    }
    wires
});

#[test]
fn short_and_empty_input_is_truncated() {
    assert!(matches!(
        Frame::decode(&[]),
        Err(FrameError::Truncated { .. })
    ));
    assert!(matches!(
        Frame::decode(&[1]),
        Err(FrameError::Truncated { .. })
    ));
    assert!(matches!(
        Frame::decode(&[1, 2, 3, 4, 5]),
        Err(FrameError::Truncated { .. })
    ));
}

#[test]
fn unsupported_versions_are_rejected() {
    for version in [0u8, 3, 4, 0x7f, 0xff] {
        let mut wire = raw_v1(0x02, 0, b"x");
        wire[0] = version;
        assert_eq!(
            Frame::decode(&wire),
            Err(FrameError::UnsupportedVersion(version))
        );
    }
}

#[test]
fn every_strict_prefix_of_a_valid_frame_is_rejected() {
    let vectors = load();
    let mut unpadded: Vec<Vec<u8>> = vectors
        .binary_protocol
        .frames
        .iter()
        .map(|case| bytes(&case.unpadded_hex))
        .collect();
    unpadded.extend(
        vectors
            .wire_payload_interop
            .cases
            .iter()
            .map(|case| bytes(&case.wire_frame_hex)),
    );
    for wire in &unpadded {
        assert!(Frame::decode(wire).is_ok());
        for len in 0..wire.len() {
            assert!(
                Frame::decode(&wire[..len]).is_err(),
                "prefix of {len} of {} bytes decoded",
                wire.len()
            );
        }
    }
}

#[test]
fn frames_with_trailing_bytes_are_rejected() {
    let mut wire = raw_v1(0x02, 0, b"abc");
    wire.extend_from_slice(&[0xaa, 0xbb]);
    assert_eq!(Frame::decode(&wire), Err(FrameError::TrailingBytes(2)));
}

#[test]
fn declared_lengths_beyond_the_input_or_the_type_limit_are_rejected() {
    // Declares 65535 payload bytes, carries 3.
    let mut wire = raw_v1(0x02, 0, b"abc");
    wire[12] = 0xff;
    wire[13] = 0xff;
    assert!(matches!(
        Frame::decode(&wire),
        Err(FrameError::Truncated { .. })
    ));

    // A fragment may carry at most 1280 bytes.
    let wire = raw_v1(0x20, 0, &[0u8; 1281]);
    assert_eq!(
        Frame::decode(&wire),
        Err(FrameError::PayloadLimitExceeded {
            length: 1281,
            limit: 1280
        })
    );
    assert!(Frame::decode(&raw_v1(0x20, 0, &[0u8; 1280])).is_ok());

    // Version 2 declares 4 GiB - 1.
    let mut wire = vec![2, 0x02, 5];
    wire.extend_from_slice(&1u64.to_be_bytes());
    wire.push(0);
    wire.extend_from_slice(&u32::MAX.to_be_bytes());
    wire.extend_from_slice(&[0x11; 8]);
    assert!(matches!(
        Frame::decode(&wire),
        Err(FrameError::PayloadLimitExceeded { .. })
    ));
}

#[test]
fn route_and_recipient_beyond_the_input_are_rejected() {
    let mut wire = vec![2, 0x02, 5];
    wire.extend_from_slice(&1u64.to_be_bytes());
    wire.push(FLAG_HAS_ROUTE);
    wire.extend_from_slice(&0u32.to_be_bytes());
    wire.extend_from_slice(&[0x11; 8]);
    wire.push(255);
    wire.extend_from_slice(&[0x22; 16]);
    assert!(matches!(
        Frame::decode(&wire),
        Err(FrameError::Truncated { .. })
    ));
}

#[test]
fn compressed_payload_bounds_follow_upstream() {
    let decode = |message_type: u8, payload: &[u8]| {
        Frame::decode(&raw_v1(message_type, FLAG_COMPRESSED, payload))
    };

    assert_eq!(
        decode(0x02, &[0x00]),
        Err(FrameError::Payload(PayloadError::MissingOriginalSize))
    );
    assert_eq!(
        decode(0x02, &compressed(0, &[0x01, 0x00])),
        Err(FrameError::Payload(PayloadError::EmptyOriginal))
    );
    assert_eq!(
        decode(0x02, &compressed(10, &[])),
        Err(FrameError::Payload(PayloadError::EmptyStream))
    );
    // 60000 bytes cannot come from 1 byte of DEFLATE.
    assert_eq!(
        decode(0x02, &compressed(60_000, &[0x00])),
        Err(FrameError::Payload(PayloadError::ImpossibleRatio {
            declared: 60_000,
            compressed: 1
        }))
    );
    // Media-class frames are held to a 32x ceiling.
    assert!(matches!(
        decode(0x22, &compressed(100, &[0x01, 0x00, 0x00])),
        Err(FrameError::Payload(PayloadError::ImpossibleRatio { .. }))
    ));
    // The declared size is checked against the type cap before inflating.
    assert_eq!(
        decode(0x20, &compressed(2000, &[0xaa, 0x00])),
        Err(FrameError::Payload(PayloadError::SizeLimit {
            declared: 2000,
            limit: 1280
        }))
    );
    // Not a DEFLATE stream (block type 3).
    assert!(matches!(
        decode(0x02, &compressed(4, &[0x07, 0x00])),
        Err(FrameError::Payload(PayloadError::Inflate(_)))
    ));
    // A valid stored block that inflates to fewer bytes than declared.
    assert_eq!(
        decode(
            0x02,
            &compressed(10, &[0x01, 5, 0, 0xfa, 0xff, 0x61, 0x62, 0x63, 0x64, 0x00])
        ),
        Err(FrameError::Payload(PayloadError::SizeMismatch {
            declared: 10,
            actual: 5
        }))
    );
    // ... and to more bytes than declared.
    assert!(matches!(
        decode(
            0x02,
            &compressed(3, &[0x01, 5, 0, 0xfa, 0xff, 0x61, 0x62, 0x63, 0x64, 0x00])
        ),
        Err(FrameError::Payload(PayloadError::Inflate(_)))
    ));
}

#[test]
fn compressed_payloads_inflate_and_relay_unchanged() {
    for (text, stream_hex) in [
        (FIXED_HUFFMAN_TEXT, FIXED_HUFFMAN_STREAM),
        (DYNAMIC_HUFFMAN_TEXT, DYNAMIC_HUFFMAN_STREAM),
    ] {
        let payload = compressed(
            u16::try_from(text.len()).expect("short text"),
            &bytes(stream_hex),
        );
        let wire = raw_v1(0x02, FLAG_COMPRESSED, &payload);
        let frame = Frame::decode(&wire).expect("valid compressed frame decodes");
        assert_eq!(frame.payload, payload);
        assert_eq!(
            &*frame.decoded_payload().expect("inflates"),
            text.as_bytes()
        );
        assert_eq!(frame.encode(false).as_deref(), Ok(wire.as_slice()));
    }
}

#[test]
fn decoded_payload_borrows_uncompressed_and_rejects_bad_compressed() {
    let frame = blank_frame();
    assert_eq!(&*frame.decoded_payload().expect("plain"), b"abc");

    let mut bad = blank_frame();
    bad.flags = FLAG_COMPRESSED;
    bad.payload = compressed(4, &[0x07, 0x00]);
    assert!(matches!(
        bad.decoded_payload(),
        Err(PayloadError::Inflate(_))
    ));
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..700)) {
        if let Ok(frame) = Frame::decode(&data) {
            let again = frame.encode(false).expect("a decoded frame re-encodes");
            prop_assert_eq!(Frame::decode(&again), Ok(frame));
        }
    }

    #[test]
    fn arbitrary_bytes_with_a_valid_header_never_panic(
        version in 1u8..=2,
        flags in any::<u8>(),
        tail in proptest::collection::vec(any::<u8>(), 0..400),
    ) {
        let mut data = vec![version, 0x02, 5];
        data.extend_from_slice(&1u64.to_be_bytes());
        data.push(flags);
        data.extend_from_slice(&tail);
        let _ = Frame::decode(&data);
    }

    #[test]
    fn mutated_vector_frames_never_panic_and_stay_consistent(
        which in any::<proptest::sample::Index>(),
        position in any::<proptest::sample::Index>(),
        byte in any::<u8>(),
        cut in any::<proptest::sample::Index>(),
        truncate in any::<bool>(),
    ) {
        let mut wire = which.get(VECTOR_WIRES.as_slice()).clone();
        let at = position.index(wire.len());
        wire[at] = byte;
        if truncate {
            wire.truncate(cut.index(wire.len()));
        }
        if let Ok(frame) = Frame::decode(&wire) {
            let again = frame.encode(false).expect("a decoded frame re-encodes");
            prop_assert_eq!(Frame::decode(&again), Ok(frame));
        }
    }
}

// --- Round trip -----------------------------------------------------------

fn arb_frame() -> impl Strategy<Value = Frame> {
    (
        prop_oneof![Just(1u8), Just(2u8)],
        any::<u8>(),
        any::<u8>(),
        any::<u64>(),
        any::<u8>(),
        any::<[u8; 8]>(),
        proptest::option::of(any::<[u8; 8]>()),
        proptest::collection::vec(any::<[u8; 8]>(), 0..4),
        proptest::option::of(proptest::collection::vec(any::<u8>(), 64)),
        proptest::collection::vec(any::<u8>(), 0..300),
        any::<bool>(),
    )
        .prop_map(
            |(
                version,
                message_type,
                ttl,
                timestamp_ms,
                extra_flags,
                sender_id,
                recipient_id,
                route,
                signature,
                body,
                compress,
            )| {
                let route = if version == 2 { route } else { Vec::new() };
                let compressed = compress && !body.is_empty();
                let payload = if compressed {
                    stored_deflate(version, &body)
                } else {
                    body
                };
                // Reserved and RSR bits and the route bit are free; presence
                // bits must agree with the fields, as they do after decoding.
                let mut flags = extra_flags & 0xf8;
                if recipient_id.is_some() {
                    flags |= FLAG_HAS_RECIPIENT;
                }
                if signature.is_some() {
                    flags |= FLAG_HAS_SIGNATURE;
                }
                if compressed {
                    flags |= FLAG_COMPRESSED;
                }
                if version == 2 {
                    flags &= !FLAG_HAS_ROUTE;
                    if !route.is_empty() || extra_flags & FLAG_HAS_ROUTE != 0 {
                        flags |= FLAG_HAS_ROUTE;
                    }
                }
                Frame {
                    version,
                    message_type: MessageType::from(message_type),
                    ttl,
                    timestamp_ms,
                    flags,
                    sender_id,
                    recipient_id,
                    route,
                    payload,
                    signature: signature
                        .map(|bytes| <[u8; 64]>::try_from(bytes).expect("64 bytes")),
                }
            },
        )
}

proptest! {
    #[test]
    fn valid_frames_round_trip(frame in arb_frame()) {
        let unpadded = frame.encode(false).expect("encodes");
        prop_assert_eq!(Frame::decode(&unpadded), Ok(frame.clone()));

        let padded = frame.encode(true).expect("encodes");
        prop_assert_eq!(padded.len(), wire_block_size(unpadded.len()));
        prop_assert_eq!(Frame::decode(&padded), Ok(frame.clone()));
        prop_assert_eq!(&padded[..unpadded.len()], unpadded.as_slice());

        // What a relay may change does not change what is signed.
        let mut relayed = frame.clone();
        relayed.ttl = relayed.ttl.wrapping_add(1);
        relayed.flags ^= FLAG_RSR;
        prop_assert_eq!(frame.signing_bytes(), relayed.signing_bytes());
    }

    #[test]
    fn pad_then_unpad_restores_the_input(
        data in proptest::collection::vec(any::<u8>(), 1..300),
        extra in 1usize..=255,
    ) {
        let target = data.len() + extra;
        let padded = pad(&data, target);
        prop_assert_eq!(padded.len(), target);
        prop_assert_eq!(unpad(&padded), data.as_slice());
    }
}
