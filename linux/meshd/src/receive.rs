//! Only report self-signed announcements whose sender ID matches the supplied
//! Noise key. This does not prove possession of that key or rule out replay.

use std::time::Instant;

use ed25519_dalek::{Signature, VerifyingKey};
use mesh_codec::announcement::AnnouncementError;
use mesh_codec::fragment::{FragmentError, HEADER_LEN, Reassembler};
use mesh_codec::frame::FrameError;
use mesh_codec::{Announcement, Frame, MessageType, PayloadError, fingerprint};
use meshd::roster::Roster;
use thiserror::Error;

/// Position of the original message type in a fragment payload: it is the last
/// byte of the header.
const ORIGINAL_TYPE_OFFSET: usize = HEADER_LEN - 1;

/// An announce whose signature and sender ID checked out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Verified {
    /// Chosen by the peer; untrusted text.
    pub nickname: String,
    /// SHA-256 of the peer's Noise static public key.
    pub fingerprint: [u8; 32],
}

/// Why received bytes did not yield a verified announce.
#[derive(Debug, Error)]
pub(crate) enum ReceiveError {
    #[error("frame is invalid: {0}")]
    Frame(#[from] FrameError),
    #[error("fragment is invalid: {0}")]
    Fragment(#[from] FragmentError),
    #[error("payload is invalid: {0}")]
    Payload(#[from] PayloadError),
    #[error("announce payload is invalid: {0}")]
    Announcement(#[from] AnnouncementError),
    #[error("announce is unsigned")]
    Unsigned,
    #[error("announce sender ID does not match its Noise key")]
    SenderMismatch,
    #[error("announce signing key is not a valid Ed25519 key")]
    InvalidSigningKey,
    #[error("announce signature does not verify")]
    BadSignature,
    #[error("announce cannot be re-encoded for verification: {0}")]
    Preimage(FrameError),
    #[error("announce sender is not an admitted device")]
    NotAdmitted,
}

/// Turns link bytes into verified announces, reassembling fragmented ones.
#[derive(Default)]
pub(crate) struct Receiver {
    reassembler: Reassembler,
    roster: Option<Roster>,
}

impl Receiver {
    /// `roster` is the signed device list to admit from; `None` denies everyone.
    pub(crate) fn new(roster: Option<Roster>) -> Self {
        Self {
            reassembler: Reassembler::default(),
            roster,
        }
    }

    /// Takes one packet received at `now`.
    ///
    /// Returns the announce when this packet is, or completes, a verified one.
    /// `Ok(None)` means nothing to report yet: a packet of another type, a
    /// fragment that leaves its set incomplete, or a repeat of a delivered set.
    /// Incomplete sets whose lifetime has passed are discarded first.
    pub(crate) fn receive(
        &mut self,
        bytes: &[u8],
        now: Instant,
    ) -> Result<Option<Verified>, ReceiveError> {
        self.reassembler.purge_expired(now);
        // Ignore unrelated traffic before allocating or inflating its payload.
        if let [1 | 2, kind, ..] = bytes
            && !matches!(
                MessageType::from(*kind),
                MessageType::Announce | MessageType::Fragment
            )
        {
            return Ok(None);
        }
        let frame = Frame::decode(bytes)?;
        let announce = match frame.message_type {
            MessageType::Announce => frame,
            MessageType::Fragment => match self.accept_fragment(&frame, now)? {
                Some(inner) => inner,
                None => return Ok(None),
            },
            _ => return Ok(None),
        };
        verify(&announce, self.roster.as_ref()).map(Some)
    }

    /// Discards incomplete fragment sets whose lifetime has passed. Call it
    /// from a timer so a quiet link does not hold their memory.
    pub fn purge_expired(&mut self, now: Instant) {
        self.reassembler.purge_expired(now);
    }

    /// Buffers a fragment of an announce. Fragments of any other type are
    /// dropped without being stored.
    fn accept_fragment(
        &mut self,
        frame: &Frame,
        now: Instant,
    ) -> Result<Option<Frame>, ReceiveError> {
        let payload = frame.decoded_payload()?;
        let carries_other_type = payload
            .get(ORIGINAL_TYPE_OFFSET)
            .is_some_and(|&byte| MessageType::from(byte) != MessageType::Announce);
        if carries_other_type {
            return Ok(None);
        }
        self.reassembler
            .accept_ble(frame, now)
            .map_err(ReceiveError::from)
    }
}

/// Checks an announce frame's payload, sender ID, signature and roster admission.
fn verify(frame: &Frame, roster: Option<&Roster>) -> Result<Verified, ReceiveError> {
    let signature = frame.signature.ok_or(ReceiveError::Unsigned)?;
    let announcement = Announcement::decode(&frame.decoded_payload()?)?;
    let fingerprint = fingerprint(&announcement.noise_public_key);
    if fingerprint[..8] != frame.sender_id {
        return Err(ReceiveError::SenderMismatch);
    }
    let key = VerifyingKey::from_bytes(&announcement.signing_public_key)
        .map_err(|_| ReceiveError::InvalidSigningKey)?;
    let signature = Signature::from_bytes(&signature);
    let preimages = frame.signing_preimages().map_err(ReceiveError::Preimage)?;
    if !preimages
        .iter()
        .any(|preimage| key.verify_strict(preimage, &signature).is_ok())
    {
        return Err(ReceiveError::BadSignature);
    }
    if !roster.is_some_and(|r| {
        r.admits(
            &announcement.noise_public_key,
            &announcement.signing_public_key,
        )
    }) {
        return Err(ReceiveError::NotAdmitted);
    }
    Ok(Verified {
        nickname: announcement.nickname,
        fingerprint,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::time::Duration;

    use ed25519_dalek::{Signer, SigningKey};
    use mesh_codec::fragment::{self, DEFAULT_LIFETIME, MIN_CHUNK_SIZE};
    use mesh_codec::frame::FLAG_COMPRESSED;
    use mesh_codec::peer_id;
    use serde_json::Value;

    use super::*;

    const VECTORS: &str =
        include_str!("../../mesh-codec/tests/fixtures/wire-format-test-vectors.json");

    /// A value from the published vectors' `inputs` section.
    fn input(name: &str) -> [u8; 32] {
        static VECTORS_JSON: std::sync::LazyLock<Value> =
            std::sync::LazyLock::new(|| serde_json::from_str(VECTORS).expect("fixture is JSON"));
        let vectors = &*VECTORS_JSON;
        let text = vectors["inputs"][name].as_str().expect("input is present");
        hex::decode(text)
            .expect("input is hex")
            .try_into()
            .expect("input is 32 bytes")
    }

    /// The peer the published vectors describe: its seed and Noise key.
    struct Peer {
        signing: SigningKey,
        noise: [u8; 32],
    }

    impl Peer {
        fn published() -> Self {
            Self {
                signing: SigningKey::from_bytes(&input("signingSeed")),
                noise: input("noisePublicKey"),
            }
        }

        fn id(&self) -> [u8; 8] {
            peer_id(&self.noise)
        }

        fn announcement(&self, nickname: &str) -> Announcement {
            Announcement {
                nickname: nickname.to_owned(),
                noise_public_key: self.noise,
                signing_public_key: self.signing.verifying_key().to_bytes(),
                direct_neighbors: None,
                capabilities: None,
                bridge_geohash: None,
            }
        }

        /// An unsigned announce frame from this peer.
        fn frame(&self, nickname: &str) -> Frame {
            let payload = self.announcement(nickname).encode().expect("encodes");
            Frame {
                version: 1,
                message_type: MessageType::Announce,
                ttl: 3,
                timestamp_ms: 1_764_460_800_000,
                flags: 0,
                sender_id: self.id(),
                recipient_id: None,
                route: Vec::new(),
                payload,
                signature: None,
            }
        }

        fn signed(&self, nickname: &str) -> Frame {
            sign(self.frame(nickname), &self.signing)
        }
    }

    /// Signs the preimage the signing form of the frame defines.
    fn sign(mut frame: Frame, key: &SigningKey) -> Frame {
        let preimage = frame.signing_bytes().expect("signing bytes");
        frame.signature = Some(key.sign(&preimage).to_bytes());
        frame
    }

    fn wire(frame: &Frame) -> Vec<u8> {
        frame.encode(false).expect("encodes")
    }

    fn fragments(frame: &Frame, chunk_size: usize) -> Vec<Vec<u8>> {
        fragment::fragment(frame, chunk_size, [7; 8])
            .expect("fragments")
            .iter()
            .map(wire)
            .collect()
    }

    fn start() -> Instant {
        Instant::now()
    }

    fn device(peer: &Peer, revoked: bool) -> meshd::roster::Device {
        meshd::roster::Device {
            name: "peer".to_owned(),
            role: "phone".to_owned(),
            noise_public_key: hex::encode(peer.noise),
            signing_public_key: hex::encode(peer.signing.verifying_key().to_bytes()),
            fingerprint: hex::encode(fingerprint(&peer.noise)),
            revoked,
            added_at: "2026-01-01T00:00:00Z".to_owned(),
        }
    }

    fn roster_of(entries: Vec<meshd::roster::Device>) -> Roster {
        Roster {
            version: 1,
            mesh_id: uuid::Uuid::nil(),
            serial: 1,
            issued_at: "2026-01-01T00:00:00Z".to_owned(),
            expires_at: "2027-01-01T00:00:00Z".to_owned(),
            entries,
        }
    }

    /// A receiver whose roster enrolls the published peer.
    fn enrolled() -> Receiver {
        Receiver::new(Some(roster_of(vec![device(&Peer::published(), false)])))
    }

    fn receive_one(bytes: &[u8]) -> Result<Option<Verified>, ReceiveError> {
        enrolled().receive(bytes, start())
    }

    #[test]
    fn no_roster_denies_a_valid_announce() {
        let bytes = wire(&Peer::published().signed("alice"));
        assert!(matches!(
            Receiver::new(None).receive(&bytes, start()),
            Err(ReceiveError::NotAdmitted)
        ));
        assert!(matches!(
            Receiver::default().receive(&bytes, start()),
            Err(ReceiveError::NotAdmitted)
        ));
    }

    #[test]
    fn revoked_device_is_denied() {
        let peer = Peer::published();
        let mut receiver = Receiver::new(Some(roster_of(vec![device(&peer, true)])));
        assert!(matches!(
            receiver.receive(&wire(&peer.signed("alice")), start()),
            Err(ReceiveError::NotAdmitted)
        ));
    }

    #[test]
    fn key_mismatch_is_denied() {
        let peer = Peer::published();
        let mut entry = device(&peer, false);
        entry.signing_public_key = hex::encode(
            SigningKey::from_bytes(&[0x43; 32])
                .verifying_key()
                .to_bytes(),
        );
        let mut receiver = Receiver::new(Some(roster_of(vec![entry])));
        assert!(matches!(
            receiver.receive(&wire(&peer.signed("alice")), start()),
            Err(ReceiveError::NotAdmitted)
        ));
    }

    #[test]
    fn unlisted_device_is_denied() {
        let peer = Peer::published();
        let mut receiver = Receiver::new(Some(roster_of(Vec::new())));
        assert!(matches!(
            receiver.receive(&wire(&peer.signed("alice")), start()),
            Err(ReceiveError::NotAdmitted)
        ));
    }

    fn expect_verified(result: Result<Option<Verified>, ReceiveError>) -> Verified {
        result
            .expect("receives")
            .expect("a verified announce is returned")
    }

    /// An in-memory stand-in for a BLE link: packets are queued in the order
    /// the test chooses and delivered 10 ms apart to one receiver.
    #[derive(Default)]
    struct Link(VecDeque<Vec<u8>>);

    impl Link {
        fn send(&mut self, bytes: Vec<u8>) {
            self.0.push_back(bytes);
        }

        fn deliver(
            &mut self,
            receiver: &mut Receiver,
            from: Instant,
        ) -> Vec<Result<Option<Verified>, ReceiveError>> {
            let mut at = from;
            self.0
                .drain(..)
                .map(|bytes| {
                    at += Duration::from_millis(10);
                    receiver.receive(&bytes, at)
                })
                .collect()
        }
    }

    /// Delivers `packets` in order and returns what verified.
    fn pump(receiver: &mut Receiver, packets: Vec<Vec<u8>>, from: Instant) -> Vec<Verified> {
        let mut link = Link::default();
        for packet in packets {
            link.send(packet);
        }
        link.deliver(receiver, from)
            .into_iter()
            .filter_map(|result| result.expect("every packet is accepted"))
            .collect()
    }

    fn long_announce(peer: &Peer) -> (Frame, String) {
        let nickname = "n".repeat(200);
        (peer.signed(&nickname), nickname)
    }

    /// Raw DEFLATE in one stored block, so no compressor is needed.
    fn stored_deflate(raw: &[u8]) -> Vec<u8> {
        let len = u16::try_from(raw.len()).expect("small payload");
        let mut out = vec![0x01];
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(raw);
        out
    }

    fn compressed(mut frame: Frame, key: &SigningKey) -> Frame {
        let len = u16::try_from(frame.payload.len()).expect("small payload");
        let mut payload = len.to_be_bytes().to_vec();
        payload.extend(stored_deflate(&frame.payload));
        frame.payload = payload;
        frame.flags |= FLAG_COMPRESSED;
        sign(frame, key)
    }

    fn assert_signature_rejected(result: Result<Option<Verified>, ReceiveError>) {
        assert!(
            matches!(
                result,
                Err(ReceiveError::BadSignature | ReceiveError::InvalidSigningKey)
            ),
            "got {result:?}"
        );
    }

    #[test]
    fn published_seed_derives_the_published_signing_key() {
        let peer = Peer::published();
        assert_eq!(
            peer.signing.verifying_key().to_bytes(),
            input("signingPublicKey")
        );
    }

    #[test]
    fn direct_announce_verifies() {
        let peer = Peer::published();
        let verified = expect_verified(receive_one(&wire(&peer.signed("alice"))));
        assert_eq!(
            verified,
            Verified {
                nickname: "alice".to_owned(),
                fingerprint: fingerprint(&peer.noise),
            }
        );
    }

    #[test]
    fn padded_and_version_two_announces_verify() {
        let peer = Peer::published();
        let frame = peer.signed("alice");
        let padded = frame.encode(true).expect("encodes");
        assert_eq!(expect_verified(receive_one(&padded)).nickname, "alice");

        let mut v2 = peer.frame("alice");
        v2.version = 2;
        let v2 = sign(v2, &peer.signing);
        assert_eq!(expect_verified(receive_one(&wire(&v2))).nickname, "alice");
    }

    #[test]
    fn relay_changes_to_ttl_do_not_break_the_signature() {
        let peer = Peer::published();
        let mut frame = peer.signed("alice");
        frame.ttl = 0;
        assert_eq!(
            expect_verified(receive_one(&wire(&frame))).nickname,
            "alice"
        );
        frame.ttl = 200;
        assert_eq!(
            expect_verified(receive_one(&wire(&frame))).nickname,
            "alice"
        );
    }

    #[test]
    fn compressed_announce_verifies() {
        let peer = Peer::published();
        let frame = compressed(peer.frame("alice"), &peer.signing);
        assert_ne!(frame.flags & FLAG_COMPRESSED, 0);
        let verified = expect_verified(receive_one(&wire(&frame)));
        assert_eq!(verified.nickname, "alice");
        assert_eq!(verified.fingerprint, fingerprint(&peer.noise));
    }

    #[test]
    fn signature_over_the_wire_padded_preimage_verifies() {
        let peer = Peer::published();
        let (frame, preimages) = (1..=255)
            .map(|len| peer.frame(&"n".repeat(len)))
            .filter_map(|frame| {
                let preimages = frame.signing_preimages().ok()?;
                Some((frame, preimages))
            })
            .find(|(_, preimages)| preimages.len() == 2)
            .expect("some announce size has two accepted preimages");
        for preimage in &preimages {
            let mut signed = frame.clone();
            signed.signature = Some(peer.signing.sign(preimage).to_bytes());
            assert!(
                expect_verified(receive_one(&wire(&signed)))
                    .nickname
                    .starts_with('n')
            );
        }
    }

    #[test]
    fn tampered_announce_is_rejected() {
        let peer = Peer::published();
        let good = wire(&peer.signed("alice"));
        // Version 1 header (14) + sender (8) + tag/length (2) put the nickname at 24.
        let mut nickname = good.clone();
        nickname[24] ^= 0x01;
        let mut signature = good.clone();
        *signature.last_mut().expect("not empty") ^= 0x80;
        let mut timestamp = good.clone();
        timestamp[5] ^= 0x01;

        for bytes in [nickname, signature, timestamp] {
            assert!(matches!(
                receive_one(&bytes),
                Err(ReceiveError::BadSignature)
            ));
        }
        assert!(receive_one(&good).is_ok());
    }

    #[test]
    fn unsigned_announce_is_rejected() {
        let peer = Peer::published();
        assert!(matches!(
            receive_one(&wire(&peer.frame("alice"))),
            Err(ReceiveError::Unsigned)
        ));
    }

    #[test]
    fn signature_by_another_key_is_rejected() {
        let peer = Peer::published();
        let other = SigningKey::from_bytes(&[0x43; 32]);
        let forged = sign(peer.frame("alice"), &other);
        assert!(matches!(
            receive_one(&wire(&forged)),
            Err(ReceiveError::BadSignature)
        ));
    }

    #[test]
    fn weak_signing_key_is_rejected() {
        let peer = Peer::published();
        let mut announcement = peer.announcement("alice");
        let mut identity = [0u8; 32];
        identity[0] = 1;
        announcement.signing_public_key = identity;
        let mut frame = peer.frame("alice");
        frame.payload = announcement.encode().expect("encodes");
        // The all-zero signature is what an attacker would offer for a small-order key.
        frame.signature = Some([0; 64]);
        assert_signature_rejected(receive_one(&wire(&frame)));
    }

    #[test]
    fn sender_id_must_come_from_the_noise_key() {
        let peer = Peer::published();
        let mut frame = peer.frame("alice");
        frame.sender_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let frame = sign(frame, &peer.signing);
        assert!(matches!(
            receive_one(&wire(&frame)),
            Err(ReceiveError::SenderMismatch)
        ));
    }

    #[test]
    fn malformed_input_is_an_error_not_a_panic() {
        let peer = Peer::published();
        assert!(matches!(
            receive_one(&[]),
            Err(ReceiveError::Frame(FrameError::Truncated { .. }))
        ));
        assert!(matches!(
            receive_one(&[0xFF; 40]),
            Err(ReceiveError::Frame(FrameError::UnsupportedVersion(0xFF)))
        ));
        let good = wire(&peer.signed("alice"));
        for cut in 0..good.len() {
            assert!(receive_one(&good[..cut]).is_err(), "cut at {cut}");
        }

        let mut overrun = peer.frame("alice");
        overrun.payload = vec![0x01, 0x09, b'x'];
        overrun.signature = Some([0; 64]);
        assert!(matches!(
            receive_one(&wire(&overrun)),
            Err(ReceiveError::Announcement(
                AnnouncementError::FieldOverrun { .. }
            ))
        ));

        let mut nickname_only = peer.frame("alice");
        nickname_only.payload = vec![0x01, 0x01, b'a'];
        nickname_only.signature = Some([0; 64]);
        assert!(matches!(
            receive_one(&wire(&nickname_only)),
            Err(ReceiveError::Announcement(
                AnnouncementError::MissingField { .. }
            ))
        ));
    }

    #[test]
    fn other_packet_types_are_ignored() {
        let peer = Peer::published();
        let mut receiver = enrolled();
        for message_type in [
            MessageType::Message,
            MessageType::Leave,
            MessageType::NoiseEncrypted,
            MessageType::AnnounceV2,
            MessageType::Unknown(0xEE),
        ] {
            let mut frame = peer.frame("alice");
            frame.message_type = message_type;
            frame.payload = b"not an announce".to_vec();
            assert!(matches!(receiver.receive(&wire(&frame), start()), Ok(None)));
        }
    }

    #[test]
    fn fragmented_announce_verifies_in_any_order() {
        let peer = Peer::published();
        let (frame, nickname) = long_announce(&peer);
        let in_order = fragments(&frame, MIN_CHUNK_SIZE);
        assert!(in_order.len() >= 4, "the announce spans several fragments");

        let mut reversed = in_order.clone();
        reversed.reverse();
        let odd_then_even: Vec<_> = in_order
            .iter()
            .skip(1)
            .step_by(2)
            .chain(in_order.iter().step_by(2))
            .cloned()
            .collect();

        for order in [in_order, reversed, odd_then_even] {
            let mut receiver = enrolled();
            let mut link = Link::default();
            for packet in order {
                link.send(packet);
            }
            let results = link.deliver(&mut receiver, start());
            let (last, earlier) = results.split_last().expect("packets were sent");
            assert!(earlier.iter().all(|result| matches!(result, Ok(None))));
            let verified = last
                .as_ref()
                .expect("accepted")
                .as_ref()
                .expect("completes");
            assert_eq!(verified.nickname, nickname);
            assert_eq!(verified.fingerprint, fingerprint(&peer.noise));
            assert_eq!(receiver.reassembler.pending_sets(), 0);
        }
    }

    #[test]
    fn fragmented_compressed_announce_verifies() {
        let peer = Peer::published();
        let frame = compressed(peer.frame(&"n".repeat(200)), &peer.signing);
        let mut packets = fragments(&frame, MIN_CHUNK_SIZE);
        packets.reverse();
        let verified = pump(&mut enrolled(), packets, start());
        assert_eq!(verified.len(), 1);
        assert_eq!(verified[0].nickname.len(), 200);
    }

    #[test]
    fn delivered_train_is_not_reported_twice() {
        let peer = Peer::published();
        let (frame, _) = long_announce(&peer);
        let packets = fragments(&frame, MIN_CHUNK_SIZE);
        let mut receiver = enrolled();
        let t0 = start();
        assert_eq!(pump(&mut receiver, packets.clone(), t0).len(), 1);
        assert!(pump(&mut receiver, packets, t0).is_empty());
    }

    #[test]
    fn fragments_interleave_with_direct_announces() {
        let peer = Peer::published();
        let (frame, nickname) = long_announce(&peer);
        let mut packets = fragments(&frame, MIN_CHUNK_SIZE);
        packets.insert(2, wire(&peer.signed("direct")));
        let verified = pump(&mut enrolled(), packets, start());
        let names: Vec<_> = verified.iter().map(|v| v.nickname.as_str()).collect();
        assert_eq!(names, ["direct", nickname.as_str()]);
    }

    #[test]
    fn tampered_fragment_fails_the_signature_of_the_whole() {
        let peer = Peer::published();
        let (frame, _) = long_announce(&peer);
        let mut packets = fragments(&frame, MIN_CHUNK_SIZE);
        // Version 1 header (14) + sender (8) + fragment header (13) + a few chunk bytes.
        packets[1][14 + 8 + HEADER_LEN + 5] ^= 0x01;
        let mut link = Link::default();
        for packet in packets {
            link.send(packet);
        }
        let results = link.deliver(&mut enrolled(), start());
        assert!(matches!(
            results.last(),
            Some(Err(ReceiveError::BadSignature))
        ));
        assert!(
            results[..results.len() - 1]
                .iter()
                .all(|result| matches!(result, Ok(None)))
        );
    }

    #[test]
    fn fragments_of_other_types_are_dropped_unbuffered() {
        let peer = Peer::published();
        let mut message = peer.frame("alice");
        message.message_type = MessageType::Message;
        message.payload = vec![b'x'; 300];
        let packets = fragments(&message, MIN_CHUNK_SIZE);
        assert!(packets.len() > 2);

        let mut receiver = enrolled();
        for packet in &packets {
            assert!(matches!(receiver.receive(packet, start()), Ok(None)));
        }
        assert_eq!(receiver.reassembler.pending_sets(), 0);
        assert_eq!(receiver.reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn malformed_fragment_is_an_error() {
        let peer = Peer::published();
        let mut frame = peer.frame("alice");
        frame.message_type = MessageType::Fragment;
        frame.payload = vec![0; 5];
        assert!(matches!(
            receive_one(&wire(&frame)),
            Err(ReceiveError::Fragment(FragmentError::Truncated { .. }))
        ));
    }

    #[test]
    fn stale_sets_expire_on_the_timer_and_on_later_packets() {
        let peer = Peer::published();
        let (frame, _) = long_announce(&peer);
        let packets = fragments(&frame, MIN_CHUNK_SIZE);
        let (last, head) = packets.split_last().expect("fragments");
        let t0 = start();
        let late = t0 + DEFAULT_LIFETIME + Duration::from_secs(1);

        let mut receiver = enrolled();
        assert!(pump(&mut receiver, head.to_vec(), t0).is_empty());
        assert_eq!(receiver.reassembler.pending_sets(), 1);
        receiver.purge_expired(t0 + Duration::from_secs(1));
        assert_eq!(receiver.reassembler.pending_sets(), 1);
        receiver.purge_expired(late);
        assert_eq!(receiver.reassembler.pending_sets(), 0);
        assert_eq!(receiver.reassembler.buffered_bytes(), 0);
        // The set is gone, so the last fragment cannot complete it.
        assert!(matches!(receiver.receive(last, late), Ok(None)));

        let mut receiver = enrolled();
        assert!(pump(&mut receiver, head.to_vec(), t0).is_empty());
        let unrelated = wire(&peer.signed("direct"));
        assert_eq!(
            expect_verified(receiver.receive(&unrelated, late)).nickname,
            "direct"
        );
        assert_eq!(receiver.reassembler.pending_sets(), 0);
    }

    #[test]
    fn train_resent_after_expiry_verifies_through_the_same_receiver() {
        let peer = Peer::published();
        let (frame, nickname) = long_announce(&peer);
        let packets = fragments(&frame, MIN_CHUNK_SIZE);
        let t0 = start();
        let later = t0 + DEFAULT_LIFETIME + Duration::from_secs(5);

        let mut receiver = enrolled();
        assert!(pump(&mut receiver, packets[..packets.len() - 1].to_vec(), t0).is_empty());

        let mut resent = packets;
        resent.reverse();
        let verified = pump(&mut receiver, resent, later);
        assert_eq!(verified.len(), 1);
        assert_eq!(verified[0].nickname, nickname);
    }
}
