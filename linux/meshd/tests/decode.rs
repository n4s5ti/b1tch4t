//! Command-line tests for `meshd decode`, run against the vendored vectors.

use std::io::Write;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

const VECTORS: &str = include_str!("../../mesh-codec/tests/fixtures/wire-format-test-vectors.json");
const SOURCE: &str = include_str!("../../mesh-codec/tests/fixtures/SOURCE.md");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).expect("fixture is valid JSON")
}

fn named(section: &Value, name: &str) -> Value {
    section
        .as_array()
        .expect("section is an array")
        .iter()
        .find(|entry| entry["name"] == name)
        .unwrap_or_else(|| panic!("no vector named {name}"))
        .clone()
}

fn run(args: &[&str], stdin: Option<&str>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_meshd"))
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn meshd");
    if let Some(text) = stdin {
        child
            .stdin
            .take()
            .expect("piped stdin")
            .write_all(text.as_bytes())
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait for meshd")
}

fn decode_ok(args: &[&str], stdin: Option<&str>) -> Value {
    let output = run(args, stdin);
    assert!(
        output.status.success(),
        "meshd {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty(), "unexpected output on stderr");
    serde_json::from_slice(&output.stdout).expect("stdout is one JSON document")
}

fn assert_clean_failure(args: &[&str], stdin: Option<&str>) {
    let output = run(args, stdin);
    assert!(!output.status.success(), "meshd {args:?} should fail");
    assert!(output.stdout.is_empty(), "nothing may reach stdout");
    let message = String::from_utf8(output.stderr).expect("stderr is UTF-8");
    let message = message
        .strip_suffix('\n')
        .expect("message ends in a newline");
    assert!(!message.is_empty(), "message is not empty");
    assert!(!message.contains('\n'), "message is one line: {message:?}");
}

#[test]
fn frame_decodes_to_json() {
    let frame = named(&vectors()["binaryProtocol"]["frames"], "v1_public_message");
    let out = decode_ok(&["decode", frame["unpaddedHex"].as_str().unwrap()], None);

    assert_eq!(out["version"], frame["version"]);
    assert_eq!(out["message_type"], "message");
    assert_eq!(out["message_type_value"], frame["type"]);
    assert_eq!(out["ttl"], frame["ttl"]);
    assert_eq!(out["timestamp_ms"], frame["timestampMillis"]);
    assert_eq!(out["flags"], 0);
    assert_eq!(out["sender_id"], frame["senderID"]);
    assert_eq!(out["payload_hex"], frame["payloadHex"]);
    assert_eq!(out["payload_length"], 10);
    assert_eq!(out["has_signature"], false);
    assert!(out.get("recipient_id").is_none());
    assert!(out.get("route").is_none());
    assert!(out.get("announcement").is_none());
}

#[test]
fn every_vector_frame_decodes_and_padding_changes_nothing() {
    for frame in vectors()["binaryProtocol"]["frames"].as_array().unwrap() {
        let unpadded = decode_ok(&["decode", frame["unpaddedHex"].as_str().unwrap()], None);
        let padded = decode_ok(&["decode", frame["paddedHex"].as_str().unwrap()], None);
        assert_eq!(padded, unpadded, "{}", frame["name"]);

        assert_eq!(unpadded["version"], frame["version"], "{}", frame["name"]);
        assert_eq!(unpadded["message_type_value"], frame["type"]);
        assert_eq!(unpadded["ttl"], frame["ttl"]);
        assert_eq!(unpadded["timestamp_ms"], frame["timestampMillis"]);
        assert_eq!(unpadded["sender_id"], frame["senderID"]);
        assert_eq!(unpadded["payload_hex"], frame["payloadHex"]);
        assert_eq!(
            unpadded["payload_length"].as_u64().unwrap(),
            frame["payloadHex"].as_str().unwrap().len() as u64 / 2
        );
        assert_eq!(
            unpadded["has_signature"],
            frame.get("signatureHex").is_some()
        );
        assert_eq!(
            unpadded["flags"].as_u64().unwrap() & 0x10 != 0,
            frame["isRSR"].as_bool().unwrap()
        );
        assert_eq!(
            unpadded.get("recipient_id").cloned().unwrap_or(Value::Null),
            frame["recipientID"]
        );
        assert_eq!(
            unpadded.get("route").cloned().unwrap_or(Value::Null),
            frame["route"]
        );
    }
}

#[test]
fn announce_payload_is_shown() {
    let vectors = vectors();
    let peer = &vectors["peerID"];
    for case in vectors["announcementPacket"]["cases"].as_array().unwrap() {
        let out = decode_ok(
            &[
                "decode",
                "--payload",
                "announce",
                case["encodedHex"].as_str().unwrap(),
            ],
            None,
        );
        let announcement = &out["announcement"];

        assert_eq!(announcement["nickname"], case["nickname"]);
        assert_eq!(announcement["noise_public_key"], case["noisePublicKey"]);
        assert_eq!(announcement["signing_public_key"], case["signingPublicKey"]);
        assert_eq!(case["noisePublicKey"], peer["publicKeyHex"]);
        assert_eq!(announcement["fingerprint"], peer["fingerprintHex"]);
        assert_eq!(announcement["peer_id"], peer["shortPeerID"]);
        for (output_key, vector_key) in [
            ("direct_neighbors", "directNeighbors"),
            ("capabilities", "capabilitiesRawValue"),
            ("bridge_geohash", "bridgeGeohash"),
        ] {
            assert_eq!(
                announcement.get(output_key).cloned().unwrap_or(Value::Null),
                case.get(vector_key).cloned().unwrap_or(Value::Null),
                "{} {output_key}",
                case["name"]
            );
        }
        assert_eq!(out["payload_hex"], case["encodedHex"]);
    }
}

#[test]
fn minimal_announce_names_alice() {
    let case = named(&vectors()["announcementPacket"]["cases"], "minimal");
    let out = decode_ok(
        &[
            "decode",
            "--payload",
            "announce",
            case["encodedHex"].as_str().unwrap(),
        ],
        None,
    );
    assert_eq!(out["announcement"]["nickname"], "alice");
    for absent in ["direct_neighbors", "capabilities", "bridge_geohash"] {
        assert!(out["announcement"].get(absent).is_none(), "{absent}");
    }
}

#[test]
fn announce_frame_embeds_the_decoded_announcement() {
    let case = named(
        &vectors()["announcementPacket"]["cases"],
        "full_with_neighbors_capabilities_bridge",
    );
    let payload = case["encodedHex"].as_str().unwrap();
    let frame = format!(
        "0101070000019ad20f280000{:04x}1122334455667788{payload}",
        payload.len() / 2
    );

    let out = decode_ok(&["decode", &frame], None);
    let bare = decode_ok(&["decode", "--payload", "announce", payload], None);

    assert_eq!(out["message_type"], "announce");
    assert_eq!(out["message_type_value"], 1);
    assert_eq!(out["announcement"], bare["announcement"]);
    assert_eq!(out["announcement"]["bridge_geohash"], "u4pru");
}

#[test]
fn compressed_payload_is_shown_uncompressed() {
    // Original size 5, then a raw DEFLATE stored block holding "hello".
    let frame = "0102070000019ad20f280004000c\
                 1122334455667788\
                 0005010500faff68656c6c6f";
    let out = decode_ok(&["decode", frame], None);

    assert_eq!(out["flags"], 4);
    assert_eq!(out["payload_hex"], "68656c6c6f");
    assert_eq!(out["payload_length"], 5);
}

#[test]
fn standard_input_matches_argument() {
    let frame = named(&vectors()["binaryProtocol"]["frames"], "v1_public_message");
    let hex = frame["unpaddedHex"].as_str().unwrap();

    let from_argument = decode_ok(&["decode", hex], None);
    let from_stdin = decode_ok(&["decode", "-"], Some(&format!("  {hex}\n\n")));
    let spaced_argument = decode_ok(&["decode", &format!(" {hex}\t")], None);

    assert_eq!(from_stdin, from_argument);
    assert_eq!(spaced_argument, from_argument);
}

#[test]
fn invalid_input_fails_with_one_line_on_stderr() {
    assert_clean_failure(&["decode", "not hex"], None);
    assert_clean_failure(&["decode", "abc"], None);
    assert_clean_failure(&["decode", ""], None);
    // Valid hex that is not a frame: an unsupported version byte, then truncation.
    assert_clean_failure(&["decode", "ff"], None);
    assert_clean_failure(&["decode", "0102"], None);
    assert_clean_failure(&["decode", "-"], Some("zz\n"));
    // Valid hex that is not an announce payload.
    assert_clean_failure(&["decode", "--payload", "announce", "0105"], None);
    assert_clean_failure(&["decode", "--payload", "announce", "00"], None);
}

#[test]
fn announce_frame_with_bad_payload_fails() {
    // A well-formed announce frame whose payload lacks the required keys.
    assert_clean_failure(
        &["decode", "0101070000019ad20f280000000211223344556677880100"],
        None,
    );
}

#[test]
fn version_names_the_pinned_vector_commit() {
    let commit = SOURCE
        .split('`')
        .find(|token| token.len() == 40 && token.bytes().all(|b| b.is_ascii_hexdigit()))
        .expect("SOURCE.md records the upstream commit");

    let output = run(&["--version"], None);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("version is UTF-8");
    assert!(text.starts_with("meshd "), "{text}");
    assert!(text.contains(commit), "{text}");
}
