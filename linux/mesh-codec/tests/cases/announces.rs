//! Announce payload and capability tests against the golden vectors, upstream's
//! lenient non-key fields and strict key/length handling.

use mesh_codec::Announcement;
use mesh_codec::announcement::{
    AnnouncementError, MAX_BRIDGE_GEOHASH_LEN, MAX_ENCODED_NEIGHBORS, TAG_BRIDGE_GEOHASH,
    TAG_CAPABILITIES, TAG_DIRECT_NEIGHBORS, TAG_NICKNAME, TAG_NOISE_PUBLIC_KEY,
    TAG_SIGNING_PUBLIC_KEY, decode_capabilities, encode_capabilities,
};
use proptest::prelude::*;

use crate::support::load;

const NOISE: [u8; 32] = [0xa1; 32];
const SIGNING: [u8; 32] = [0xb2; 32];

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s)
        .expect("valid hex")
        .try_into()
        .expect("expected length")
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let len = u8::try_from(value.len()).expect("test field fits one length byte");
    let mut out = vec![tag, len];
    out.extend_from_slice(value);
    out
}

fn nickname() -> Vec<u8> {
    tlv(TAG_NICKNAME, b"alice")
}

fn noise() -> Vec<u8> {
    tlv(TAG_NOISE_PUBLIC_KEY, &NOISE)
}

fn signing() -> Vec<u8> {
    tlv(TAG_SIGNING_PUBLIC_KEY, &SIGNING)
}

fn minimal() -> Vec<u8> {
    [nickname(), noise(), signing()].concat()
}

fn sample() -> Announcement {
    Announcement {
        nickname: "alice".to_owned(),
        noise_public_key: NOISE,
        signing_public_key: SIGNING,
        direct_neighbors: None,
        capabilities: None,
        bridge_geohash: None,
    }
}

#[test]
fn vectors_decode_and_reencode() {
    let vectors = load();
    assert!(!vectors.announcement_packet.cases.is_empty());
    for case in &vectors.announcement_packet.cases {
        let wire = hex::decode(&case.encoded_hex).expect("valid hex");
        let decoded = Announcement::decode(&wire).unwrap_or_else(|e| panic!("{}: {e}", case.name));

        assert_eq!(decoded.nickname, case.nickname, "{}", case.name);
        assert_eq!(
            decoded.noise_public_key,
            unhex::<32>(&case.noise_public_key),
            "{}",
            case.name
        );
        assert_eq!(
            decoded.signing_public_key,
            unhex::<32>(&case.signing_public_key),
            "{}",
            case.name
        );
        let neighbors = case
            .direct_neighbors
            .as_ref()
            .map(|list| list.iter().map(|n| unhex::<8>(n)).collect::<Vec<_>>());
        assert_eq!(decoded.direct_neighbors, neighbors, "{}", case.name);
        assert_eq!(
            decoded.capabilities, case.capabilities_raw_value,
            "{}",
            case.name
        );
        assert_eq!(decoded.bridge_geohash, case.bridge_geohash, "{}", case.name);

        assert_eq!(decoded.encode().expect("encodes"), wire, "{}", case.name);
    }
}

#[test]
fn capability_vectors_match() {
    let vectors = load();
    assert!(!vectors.peer_capabilities.cases.is_empty());
    for case in &vectors.peer_capabilities.cases {
        let wire = hex::decode(&case.encoded_hex).expect("valid hex");
        assert_eq!(encode_capabilities(case.raw_value), wire, "{}", case.name);
        assert_eq!(decode_capabilities(&wire), case.raw_value, "{}", case.name);
    }
}

#[test]
fn capabilities_decode_any_length_keeping_low_64_bits() {
    assert_eq!(decode_capabilities(&[]), 0);
    assert_eq!(decode_capabilities(&[0x01, 0x00]), 1);
    assert_eq!(decode_capabilities(&[0xff; 8]), u64::MAX);
    assert_eq!(
        decode_capabilities(&[1, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]),
        1
    );
    assert_eq!(encode_capabilities(u64::MAX), vec![0xff; 8]);
    assert_eq!(encode_capabilities(0), vec![0]);
}

#[test]
fn capabilities_field_of_any_length_decodes() {
    let cases: [(&[u8], u64); 3] = [
        (&[], 0),
        (&[0x80, 0x03], 0x0380),
        (&[1, 0, 0, 0, 0, 0, 0, 0, 9], 1),
    ];
    for (value, raw) in cases {
        let wire = [minimal(), tlv(TAG_CAPABILITIES, value)].concat();
        let decoded = Announcement::decode(&wire).expect("decodes");
        assert_eq!(decoded.capabilities, Some(raw), "{value:?}");
    }
}

#[test]
fn minimal_payload_has_no_optional_fields() {
    let decoded = Announcement::decode(&minimal()).expect("decodes");
    assert_eq!(decoded.nickname, "alice");
    assert_eq!(decoded.noise_public_key, NOISE);
    assert_eq!(decoded.signing_public_key, SIGNING);
    assert_eq!(decoded.direct_neighbors, None);
    assert_eq!(decoded.capabilities, None);
    assert_eq!(decoded.bridge_geohash, None);
}

#[test]
fn empty_payload_misses_nickname_first() {
    assert_eq!(
        Announcement::decode(&[]),
        Err(AnnouncementError::MissingField { tag: TAG_NICKNAME })
    );
}

#[test]
fn each_required_field_missing_is_rejected() {
    let cases = [
        (TAG_NICKNAME, [noise(), signing()].concat()),
        (TAG_NOISE_PUBLIC_KEY, [nickname(), signing()].concat()),
        (TAG_SIGNING_PUBLIC_KEY, [nickname(), noise()].concat()),
    ];
    for (tag, wire) in cases {
        assert_eq!(
            Announcement::decode(&wire),
            Err(AnnouncementError::MissingField { tag }),
            "tag 0x{tag:02x}"
        );
    }
}

#[test]
fn wrong_size_keys_are_rejected() {
    for tag in [TAG_NOISE_PUBLIC_KEY, TAG_SIGNING_PUBLIC_KEY] {
        for len in [0usize, 1, 31, 33, 64] {
            let bad = tlv(tag, &vec![0x55; len]);
            let wire = if tag == TAG_NOISE_PUBLIC_KEY {
                [nickname(), bad, signing()].concat()
            } else {
                [nickname(), noise(), bad].concat()
            };
            assert_eq!(
                Announcement::decode(&wire),
                Err(AnnouncementError::InvalidLength { tag, len }),
                "tag 0x{tag:02x} len {len}"
            );
        }
    }
}

#[test]
fn duplicate_keys_are_rejected() {
    for (tag, field) in [
        (TAG_NOISE_PUBLIC_KEY, noise()),
        (TAG_SIGNING_PUBLIC_KEY, signing()),
    ] {
        let wire = [minimal(), field].concat();
        assert_eq!(
            Announcement::decode(&wire),
            Err(AnnouncementError::DuplicateField { tag }),
            "tag 0x{tag:02x}"
        );
    }
}

#[test]
fn last_valid_non_key_fields_win() {
    let wire = [
        tlv(TAG_NICKNAME, b"alice"),
        noise(),
        tlv(TAG_NICKNAME, b"bob"),
        signing(),
        tlv(TAG_DIRECT_NEIGHBORS, &[7; 8]),
        tlv(TAG_DIRECT_NEIGHBORS, &[9; 16]),
        tlv(TAG_CAPABILITIES, &[1]),
        tlv(TAG_CAPABILITIES, &[2]),
        tlv(TAG_BRIDGE_GEOHASH, b"u4pru"),
        tlv(TAG_BRIDGE_GEOHASH, b"9q8yy"),
    ]
    .concat();
    let decoded = Announcement::decode(&wire).expect("duplicates of non-key fields are tolerated");
    assert_eq!(decoded.nickname, "bob");
    assert_eq!(decoded.direct_neighbors, Some(vec![[9; 8], [9; 8]]));
    assert_eq!(decoded.capabilities, Some(2));
    assert_eq!(decoded.bridge_geohash.as_deref(), Some("9q8yy"));
}

#[test]
fn duplicate_key_with_conflicting_value_is_rejected_not_overridden() {
    let wire = [minimal(), tlv(TAG_NOISE_PUBLIC_KEY, &[0xee; 32])].concat();
    assert_eq!(
        Announcement::decode(&wire),
        Err(AnnouncementError::DuplicateField {
            tag: TAG_NOISE_PUBLIC_KEY
        })
    );
}

#[test]
fn field_running_past_end_is_rejected() {
    let mut wire = minimal();
    wire.extend_from_slice(&[TAG_BRIDGE_GEOHASH, 5, b'u', b'4']);
    assert_eq!(
        Announcement::decode(&wire),
        Err(AnnouncementError::FieldOverrun {
            tag: TAG_BRIDGE_GEOHASH,
            declared: 5,
            remaining: 2
        })
    );

    let mut cut = [nickname(), noise()].concat();
    cut.extend_from_slice(&[TAG_SIGNING_PUBLIC_KEY, 32]);
    cut.extend_from_slice(&SIGNING[..31]);
    assert_eq!(
        Announcement::decode(&cut),
        Err(AnnouncementError::FieldOverrun {
            tag: TAG_SIGNING_PUBLIC_KEY,
            declared: 32,
            remaining: 31
        })
    );

    let mut unknown = minimal();
    unknown.extend_from_slice(&[0x7f, 4, 1]);
    assert!(matches!(
        Announcement::decode(&unknown),
        Err(AnnouncementError::FieldOverrun { tag: 0x7f, .. })
    ));
}

#[test]
fn dangling_header_byte_ends_the_payload() {
    let expected = Announcement::decode(&minimal()).expect("decodes");
    for tag in [TAG_CAPABILITIES, 0x7f, 0x00] {
        let mut wire = minimal();
        wire.push(tag);
        assert_eq!(Announcement::decode(&wire), Ok(expected.clone()));
    }

    // The dangling byte does not hide a missing field.
    assert_eq!(
        Announcement::decode(&[TAG_NICKNAME]),
        Err(AnnouncementError::MissingField { tag: TAG_NICKNAME })
    );

    // A complete two-byte header with a zero length is a real, empty field, and
    // a header whose length is one more than what is left is an overrun.
    let mut wire = minimal();
    wire.extend_from_slice(&[TAG_CAPABILITIES, 0]);
    assert_eq!(
        Announcement::decode(&wire).expect("decodes").capabilities,
        Some(0)
    );
    let mut wire = minimal();
    wire.extend_from_slice(&[TAG_CAPABILITIES, 1]);
    assert_eq!(
        Announcement::decode(&wire),
        Err(AnnouncementError::FieldOverrun {
            tag: TAG_CAPABILITIES,
            declared: 1,
            remaining: 0
        })
    );
}

#[test]
fn unknown_fields_are_skipped() {
    let wire = [
        tlv(0x00, &[1, 2, 3]),
        nickname(),
        tlv(0x7f, &[9; 40]),
        noise(),
        tlv(0x7f, &[]),
        signing(),
        tlv(0xff, &[0xaa]),
    ]
    .concat();
    let decoded = Announcement::decode(&wire).expect("unknown fields tolerated");
    assert_eq!(decoded.nickname, "alice");
    assert_eq!(decoded.noise_public_key, NOISE);
    assert_eq!(decoded.signing_public_key, SIGNING);
    assert_eq!(decoded.encode().expect("encodes"), minimal());
}

#[test]
fn partial_or_empty_neighbors_are_skipped() {
    for len in [0usize, 1, 7, 9, 15] {
        let bad = tlv(TAG_DIRECT_NEIGHBORS, &vec![3; len]);

        let alone = Announcement::decode(&[minimal(), bad.clone()].concat()).expect("decodes");
        assert_eq!(alone.direct_neighbors, None, "len {len}");

        let keeps_earlier = [minimal(), tlv(TAG_DIRECT_NEIGHBORS, &[5; 8]), bad.clone()].concat();
        let decoded = Announcement::decode(&keeps_earlier).expect("decodes");
        assert_eq!(decoded.direct_neighbors, Some(vec![[5; 8]]), "len {len}");

        let replaced_later = [minimal(), bad, tlv(TAG_DIRECT_NEIGHBORS, &[5; 8])].concat();
        let decoded = Announcement::decode(&replaced_later).expect("decodes");
        assert_eq!(decoded.direct_neighbors, Some(vec![[5; 8]]), "len {len}");
    }
}

#[test]
fn more_than_ten_inbound_neighbors_are_kept() {
    let count = 31;
    let wire = [minimal(), tlv(TAG_DIRECT_NEIGHBORS, &vec![3; count * 8])].concat();
    let decoded = Announcement::decode(&wire).expect("decodes");
    assert_eq!(decoded.direct_neighbors, Some(vec![[3; 8]; count]));
}

#[test]
fn empty_neighbors_field_decodes_as_absent() {
    let wire = [minimal(), tlv(TAG_DIRECT_NEIGHBORS, &[])].concat();
    let decoded = Announcement::decode(&wire).expect("decodes");
    assert_eq!(decoded.direct_neighbors, None);
}

#[test]
fn invalid_utf8_nickname_clears_earlier_nickname() {
    let bad = tlv(TAG_NICKNAME, &[0xff, 0xfe]);
    let invalid = Err(AnnouncementError::InvalidUtf8 { tag: TAG_NICKNAME });

    let alone = [bad.clone(), noise(), signing()].concat();
    assert_eq!(Announcement::decode(&alone), invalid);

    let after_valid = [nickname(), bad.clone(), noise(), signing()].concat();
    assert_eq!(Announcement::decode(&after_valid), invalid);

    let before_valid = [bad, nickname(), noise(), signing()].concat();
    let decoded = Announcement::decode(&before_valid).expect("later valid nickname wins");
    assert_eq!(decoded.nickname, "alice");
}

#[test]
fn invalid_utf8_geohash_clears_earlier_geohash() {
    let good = tlv(TAG_BRIDGE_GEOHASH, b"u4pru");
    let bad = tlv(TAG_BRIDGE_GEOHASH, &[0xc0, 0x80]);

    let alone = Announcement::decode(&[minimal(), bad.clone()].concat()).expect("decodes");
    assert_eq!(alone.bridge_geohash, None);

    let after_valid =
        Announcement::decode(&[minimal(), good.clone(), bad.clone()].concat()).expect("decodes");
    assert_eq!(after_valid.bridge_geohash, None);

    let before_valid = Announcement::decode(&[minimal(), bad, good].concat()).expect("decodes");
    assert_eq!(before_valid.bridge_geohash.as_deref(), Some("u4pru"));
}

#[test]
fn geohash_is_capped_at_twelve_bytes_on_decode() {
    let at_cap = "u".repeat(MAX_BRIDGE_GEOHASH_LEN);
    let wire = [minimal(), tlv(TAG_BRIDGE_GEOHASH, at_cap.as_bytes())].concat();
    let decoded = Announcement::decode(&wire).expect("decodes");
    assert_eq!(decoded.bridge_geohash.as_deref(), Some(at_cap.as_str()));

    let over = "u".repeat(MAX_BRIDGE_GEOHASH_LEN + 1);
    let wire = [minimal(), tlv(TAG_BRIDGE_GEOHASH, over.as_bytes())].concat();
    let decoded = Announcement::decode(&wire).expect("oversized geohash is ignored");
    assert_eq!(decoded.bridge_geohash, None);

    // An oversized field, even invalid UTF-8, is skipped without touching an
    // earlier valid geohash.
    let wire = [
        minimal(),
        tlv(TAG_BRIDGE_GEOHASH, b"u4pru"),
        tlv(TAG_BRIDGE_GEOHASH, &[0xff; MAX_BRIDGE_GEOHASH_LEN + 1]),
    ]
    .concat();
    let decoded = Announcement::decode(&wire).expect("decodes");
    assert_eq!(decoded.bridge_geohash.as_deref(), Some("u4pru"));

    // An empty geohash is a valid empty string, as upstream decodes it.
    let wire = [minimal(), tlv(TAG_BRIDGE_GEOHASH, &[])].concat();
    let decoded = Announcement::decode(&wire).expect("decodes");
    assert_eq!(decoded.bridge_geohash.as_deref(), Some(""));
}

#[test]
fn encode_omits_empty_and_overlong_optionals() {
    let announcement = Announcement {
        direct_neighbors: Some(Vec::new()),
        bridge_geohash: Some(String::new()),
        ..sample()
    };
    assert_eq!(announcement.encode().expect("encodes"), minimal());

    let announcement = Announcement {
        bridge_geohash: Some("u".repeat(MAX_BRIDGE_GEOHASH_LEN + 1)),
        ..sample()
    };
    assert_eq!(announcement.encode().expect("encodes"), minimal());
}

#[test]
fn encode_sends_only_first_ten_neighbors() {
    let neighbors: Vec<[u8; 8]> = (0..12u8).map(|i| [i; 8]).collect();
    let announcement = Announcement {
        direct_neighbors: Some(neighbors.clone()),
        ..sample()
    };
    let wire = announcement.encode().expect("encodes");
    let decoded = Announcement::decode(&wire).expect("decodes");
    assert_eq!(
        decoded.direct_neighbors.as_deref(),
        Some(&neighbors[..MAX_ENCODED_NEIGHBORS])
    );
}

#[test]
fn encode_rejects_oversized_nickname() {
    let long = Announcement {
        nickname: "x".repeat(256),
        ..sample()
    };
    assert_eq!(
        long.encode(),
        Err(AnnouncementError::FieldTooLong {
            tag: TAG_NICKNAME,
            len: 256
        })
    );
    let max_nick = Announcement {
        nickname: "x".repeat(255),
        ..sample()
    };
    let wire = max_nick.encode().expect("255 bytes fits");
    assert_eq!(Announcement::decode(&wire), Ok(max_nick));
}

#[test]
fn encode_orders_fields_like_upstream() {
    let full = Announcement {
        direct_neighbors: Some(vec![[1; 8]]),
        capabilities: Some(0x0380),
        bridge_geohash: Some("u4pru".to_owned()),
        ..sample()
    };
    let expected = [
        nickname(),
        noise(),
        signing(),
        tlv(TAG_DIRECT_NEIGHBORS, &[1; 8]),
        tlv(TAG_CAPABILITIES, &[0x80, 0x03]),
        tlv(TAG_BRIDGE_GEOHASH, b"u4pru"),
    ]
    .concat();
    assert_eq!(full.encode().expect("encodes"), expected);
}

proptest! {
    #[test]
    fn round_trips(
        nick in "\\PC{0,50}",
        noise_key in any::<[u8; 32]>(),
        signing_key in any::<[u8; 32]>(),
        neighbors in proptest::option::of(
            proptest::collection::vec(any::<[u8; 8]>(), 1..=MAX_ENCODED_NEIGHBORS),
        ),
        capabilities in any::<Option<u64>>(),
        geohash in proptest::option::of("[0-9a-z]{1,12}"),
    ) {
        let announcement = Announcement {
            nickname: nick,
            noise_public_key: noise_key,
            signing_public_key: signing_key,
            direct_neighbors: neighbors,
            capabilities,
            bridge_geohash: geohash,
        };
        let wire = announcement.encode().expect("within limits");
        prop_assert_eq!(Announcement::decode(&wire), Ok(announcement));
    }

    #[test]
    fn decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        let _ = Announcement::decode(&bytes);
    }

    #[test]
    fn capabilities_round_trip(raw in any::<u64>()) {
        let wire = encode_capabilities(raw);
        prop_assert!((1..=8).contains(&wire.len()));
        prop_assert_eq!(decode_capabilities(&wire), raw);
    }
}
