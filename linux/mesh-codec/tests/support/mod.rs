//! Typed loader for the vendored upstream wire-format golden vectors.
//!
//! One struct per JSON group. `deny_unknown_fields` plus required fields make
//! any unknown or missing key, at any depth, a deserialisation error that names
//! it. Hex values stay as `String`; tests decode them.

use serde::{Deserialize, Deserializer, de::Error};

/// The only `schemaVersion` this loader was written for.
pub const SCHEMA_VERSION: u64 = 1;

const FIXTURE: &str = include_str!("../fixtures/wire-format-test-vectors.json");

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Vectors {
    #[serde(rename = "_comment")]
    pub comment: Vec<String>,
    pub announcement_packet: AnnouncementPacket,
    pub authenticated_peer_state_packet: AuthenticatedPeerStatePacket,
    pub binary_protocol: BinaryProtocol,
    pub file_packet: FilePacket,
    pub fragmentation: Fragmentation,
    pub inputs: Inputs,
    pub noise_payload: NoisePayload,
    pub padding: Padding,
    pub peer_capabilities: PeerCapabilities,
    #[serde(rename = "peerID")]
    pub peer_id: PeerIdVector,
    pub private_message_packet: PrivateMessagePacket,
    #[serde(deserialize_with = "supported_schema_version")]
    pub schema_version: u64,
    pub wire_payload_interop: WirePayloadInterop,
}

fn supported_schema_version<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let found = u64::deserialize(d)?;
    if found == SCHEMA_VERSION {
        Ok(found)
    } else {
        Err(D::Error::custom(format!(
            "schemaVersion is {found}, loader supports only {SCHEMA_VERSION}"
        )))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnnouncementPacket {
    pub cases: Vec<AnnouncementCase>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnnouncementCase {
    pub name: String,
    pub nickname: String,
    pub noise_public_key: String,
    pub signing_public_key: String,
    pub encoded_hex: String,
    pub direct_neighbors: Option<Vec<String>>,
    pub capabilities_raw_value: Option<u64>,
    pub bridge_geohash: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthenticatedPeerStatePacket {
    pub capabilities_raw_value: u64,
    pub encoded_hex: String,
    pub signing_public_key: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BinaryProtocol {
    pub frames: Vec<FrameCase>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FrameCase {
    pub name: String,
    pub version: u8,
    #[serde(rename = "type")]
    pub message_type: u8,
    pub ttl: u8,
    pub timestamp_millis: u64,
    #[serde(rename = "isRSR")]
    pub is_rsr: bool,
    #[serde(rename = "senderID")]
    pub sender_id: String,
    #[serde(rename = "recipientID")]
    pub recipient_id: Option<String>,
    pub route: Option<Vec<String>>,
    pub signature_hex: Option<String>,
    pub payload_hex: String,
    pub unpadded_hex: String,
    pub padded_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FilePacket {
    pub content_hex: String,
    pub encoded_hex: String,
    pub file_name: String,
    pub file_size: u64,
    pub mime_type: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Fragmentation {
    pub chunk_size: usize,
    #[serde(rename = "fragmentIDHex")]
    pub fragment_id_hex: String,
    pub fragment_payloads_hex: Vec<String>,
    pub inner_frame_hex: String,
    pub inner_payload_hex: String,
    pub original_type: u8,
    #[serde(rename = "senderID")]
    pub sender_id: String,
    pub timestamp_millis: u64,
    pub ttl: u8,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Inputs {
    pub noise_public_key: String,
    #[serde(rename = "recipientID")]
    pub recipient_id: String,
    pub route_hops: Vec<String>,
    #[serde(rename = "senderID")]
    pub sender_id: String,
    pub signing_public_key: String,
    pub signing_seed: String,
    pub timestamp_millis: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NoisePayload {
    pub cases: Vec<NoisePayloadCase>,
    pub legacy_private_file_alias_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NoisePayloadCase {
    pub name: String,
    pub type_byte: u8,
    pub body_hex: String,
    pub encoded_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Padding {
    pub pkcs7_samples: Vec<Pkcs7Sample>,
    pub signing_block_sizes: Vec<BlockSize>,
    pub wire_block_sizes: Vec<BlockSize>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Pkcs7Sample {
    pub input_hex: String,
    pub padded_hex: String,
    pub target_length: usize,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BlockSize {
    pub input_length: usize,
    pub target_length: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerCapabilities {
    pub cases: Vec<PeerCapabilitiesCase>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PeerCapabilitiesCase {
    pub name: String,
    pub raw_value: u64,
    pub encoded_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PeerIdVector {
    pub fingerprint_hex: String,
    pub public_key_hex: String,
    pub routing_data_hex: String,
    #[serde(rename = "shortPeerID")]
    pub short_peer_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrivateMessagePacket {
    pub content: String,
    pub encoded_hex: String,
    #[serde(rename = "messageID")]
    pub message_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WirePayloadInterop {
    pub cases: Vec<InteropCase>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InteropCase {
    pub name: String,
    pub version: u8,
    #[serde(rename = "type")]
    pub message_type: u8,
    pub ttl: u8,
    pub timestamp_millis: u64,
    #[serde(rename = "senderID")]
    pub sender_id: String,
    #[serde(rename = "recipientID")]
    pub recipient_id: Option<String>,
    pub route: Option<Vec<String>>,
    #[serde(rename = "payloadUTF8")]
    pub payload_utf8: String,
    pub signature_hex: String,
    pub signing_preimage_hex: String,
    pub is_compressed_on_wire: bool,
    pub wire_frame_hex: String,
    pub relayed_wire_frame_hex: String,
    #[serde(rename = "relayTTL")]
    pub relay_ttl: u8,
    #[serde(rename = "relayIsRSR")]
    pub relay_is_rsr: bool,
}

/// Parses vectors JSON; unknown, missing or mistyped keys and an unsupported
/// `schemaVersion` are errors that name the offender.
pub fn load_from_str(json: &str) -> Result<Vectors, serde_json::Error> {
    serde_json::from_str(json)
}

/// Loads the vendored vectors, panicking with the cause on failure.
pub fn load() -> Vectors {
    load_from_str(FIXTURE).unwrap_or_else(|err| panic!("cannot load wire-format vectors: {err}"))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    /// Error text from loading the vendored JSON after `edit`, empty if it loaded.
    fn drift_error(edit: impl FnOnce(&mut Value)) -> String {
        let mut value: Value = serde_json::from_str(FIXTURE).unwrap_or_default();
        edit(&mut value);
        load_from_str(&value.to_string())
            .err()
            .map(|err| err.to_string())
            .unwrap_or_default()
    }

    fn remove(value: &mut Value, key: &str) {
        if let Some(object) = value.as_object_mut() {
            object.remove(key);
        }
    }

    #[test]
    fn loads_every_group() {
        let v = load();
        assert_eq!(v.schema_version, SCHEMA_VERSION);
        assert!(!v.comment.is_empty());
        assert_eq!(v.announcement_packet.cases.len(), 2);
        assert_eq!(v.binary_protocol.frames.len(), 3);
        assert_eq!(v.wire_payload_interop.cases.len(), 3);
        assert_eq!(v.noise_payload.cases.len(), 5);
        assert_eq!(v.peer_capabilities.cases.len(), 4);
        assert_eq!(v.fragmentation.fragment_payloads_hex.len(), 3);
        assert_eq!(v.padding.pkcs7_samples.len(), 2);
        assert_eq!(v.padding.signing_block_sizes.len(), 15);
        assert_eq!(v.padding.wire_block_sizes.len(), 14);
        assert_eq!(v.inputs.route_hops.len(), 2);
        assert_eq!(v.peer_id.short_peer_id, v.peer_id.routing_data_hex);
        assert_eq!(v.file_packet.file_name, "photo.jpg");
        assert_eq!(v.private_message_packet.message_id, "msg-vec-0001");
        assert_eq!(
            v.authenticated_peer_state_packet.capabilities_raw_value,
            896
        );
        assert_eq!(v.noise_payload.legacy_private_file_alias_hex, "09deadbeef");

        let optional: Vec<_> = v
            .binary_protocol
            .frames
            .iter()
            .map(|f| {
                (
                    f.recipient_id.is_some(),
                    f.route.is_some(),
                    f.signature_hex.is_some(),
                )
            })
            .collect();
        assert_eq!(
            optional,
            [
                (false, false, false),
                (true, false, true),
                (true, true, true)
            ]
        );
        let full = &v.announcement_packet.cases[1];
        assert_eq!(full.capabilities_raw_value, Some(896));
        assert_eq!(full.bridge_geohash.as_deref(), Some("u4pru"));
        assert_eq!(full.direct_neighbors.as_ref().map(Vec::len), Some(2));
    }

    #[test]
    fn rejects_wrong_schema_version() {
        let msg = drift_error(|v| v["schemaVersion"] = json!(2));
        assert!(msg.contains("schemaVersion is 2"), "{msg}");
    }

    #[test]
    fn rejects_unknown_group() {
        let msg = drift_error(|v| v["bogusGroup"] = json!({}));
        assert!(msg.contains("bogusGroup"), "{msg}");
    }

    #[test]
    fn rejects_missing_group() {
        let msg = drift_error(|v| remove(v, "padding"));
        assert!(msg.contains("padding"), "{msg}");
    }

    #[test]
    fn rejects_unknown_nested_field() {
        let msg = drift_error(|v| v["binaryProtocol"]["frames"][0]["surprise"] = json!(1));
        assert!(msg.contains("surprise"), "{msg}");
    }

    #[test]
    fn rejects_missing_nested_field() {
        let msg = drift_error(|v| remove(&mut v["fragmentation"], "chunkSize"));
        assert!(msg.contains("chunkSize"), "{msg}");
    }
}
