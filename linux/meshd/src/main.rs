//! Offline packet decoding and a receive-only BitChat Bluetooth test bench.

mod admin;
mod radio;
mod receive;

use std::io::{self, Read};
use std::process::ExitCode;
use std::sync::LazyLock;

use clap::{Args, Parser, Subcommand, ValueEnum};
use mesh_codec::{Announcement, Frame, MessageType, VECTOR_COMMIT, fingerprint};
use serde_json::{Map, Value};

/// `--version` text: the crate version and the vector revision the codec is pinned to.
static VERSION: LazyLock<String> =
    LazyLock::new(|| format!("{} (vectors {VECTOR_COMMIT})", env!("CARGO_PKG_VERSION")));

#[derive(Debug, Parser)]
#[command(name = "b1t", version = VERSION.as_str(), about = "BitChat mesh tooling")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Decode a hex-encoded frame and print it as JSON
    Decode(DecodeArgs),
    /// Read local BlueZ adapter capabilities without starting the radio
    Doctor {
        /// Use a specific adapter, for example hci0
        #[arg(long)]
        adapter: Option<String>,
    },
    /// Verify and atomically install a newer signed roster
    InstallRoster {
        #[arg(long)]
        profile: std::path::PathBuf,
        #[arg(long)]
        input: std::path::PathBuf,
    },
    /// Advertise and listen for signed announcements on a BitChat test bench
    Sniff {
        /// Use a specific adapter, for example hci0
        #[arg(long)]
        adapter: Option<String>,
        /// JSON file with service_uuid, characteristic_uuid and mesh_id (random UUIDv4s)
        #[arg(long)]
        profile: std::path::PathBuf,
    },
    #[command(flatten)]
    Admin(admin::Command),
}

#[derive(Debug, Args)]
struct DecodeArgs {
    /// Decode a bare payload of this kind instead of a frame
    #[arg(long, value_enum)]
    payload: Option<PayloadKind>,

    /// Hex to decode, or `-` to read it from standard input
    #[arg(value_name = "HEX")]
    hex: String,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PayloadKind {
    /// An announce payload without an enclosing frame
    Announce,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Decode(args) => decode(args).map(|output| println!("{output}")),
        Command::Doctor { adapter } => radio::doctor(adapter.as_deref()).await,
        Command::InstallRoster { profile, input } => radio::install(&profile, &input),
        Command::Sniff { adapter, profile } => radio::sniff(adapter.as_deref(), &profile).await,
        Command::Admin(command) => admin::run(command).map_err(|error| error.to_string()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("b1t: {message}");
            ExitCode::FAILURE
        }
    }
}

/// Decodes the input of `b1t decode`. Errors are one-line messages.
fn decode(args: DecodeArgs) -> Result<Value, String> {
    let input = if args.hex == "-" {
        let mut text = String::new();
        io::stdin()
            .read_to_string(&mut text)
            .map_err(|e| format!("cannot read standard input: {e}"))?;
        text
    } else {
        args.hex
    };
    let bytes = hex::decode(input.trim()).map_err(|e| format!("invalid hex: {e}"))?;

    match args.payload {
        Some(PayloadKind::Announce) => {
            let mut out = Map::new();
            put(&mut out, "payload_length", bytes.len());
            put(&mut out, "payload_hex", hex::encode(&bytes));
            put(&mut out, "announcement", announcement_json(&bytes)?);
            Ok(Value::Object(out))
        }
        None => {
            let frame = Frame::decode(&bytes).map_err(|e| format!("invalid frame: {e}"))?;
            frame_json(&frame).map(Value::Object)
        }
    }
}

/// Output shape for a frame, kept separate from the wire types. The payload is
/// shown uncompressed.
fn frame_json(frame: &Frame) -> Result<Map<String, Value>, String> {
    let payload = frame
        .decoded_payload()
        .map_err(|e| format!("invalid payload: {e}"))?;

    let mut out = Map::new();
    put(&mut out, "version", frame.version);
    put(&mut out, "message_type", frame.message_type.name());
    put(&mut out, "message_type_value", u8::from(frame.message_type));
    put(&mut out, "ttl", frame.ttl);
    put(&mut out, "timestamp_ms", frame.timestamp_ms);
    put(&mut out, "flags", frame.flags);
    put(&mut out, "sender_id", hex::encode(frame.sender_id));
    if let Some(recipient) = &frame.recipient_id {
        put(&mut out, "recipient_id", hex::encode(recipient));
    }
    if !frame.route.is_empty() {
        let route: Vec<Value> = frame
            .route
            .iter()
            .map(|hop| hex::encode(hop).into())
            .collect();
        put(&mut out, "route", route);
    }
    put(&mut out, "payload_length", payload.len());
    put(&mut out, "has_signature", frame.signature.is_some());
    put(&mut out, "payload_hex", hex::encode(&payload));
    if frame.message_type == MessageType::Announce {
        put(&mut out, "announcement", announcement_json(&payload)?);
    }
    Ok(out)
}

fn announcement_json(payload: &[u8]) -> Result<Map<String, Value>, String> {
    let announcement =
        Announcement::decode(payload).map_err(|e| format!("invalid announce payload: {e}"))?;

    let mut out = Map::new();
    put(&mut out, "nickname", announcement.nickname);
    put(
        &mut out,
        "noise_public_key",
        hex::encode(announcement.noise_public_key),
    );
    put(
        &mut out,
        "signing_public_key",
        hex::encode(announcement.signing_public_key),
    );
    let digest = fingerprint(&announcement.noise_public_key);
    put(&mut out, "fingerprint", hex::encode(digest));
    put(&mut out, "peer_id", hex::encode(&digest[..8]));
    if let Some(neighbors) = &announcement.direct_neighbors {
        let neighbors: Vec<Value> = neighbors
            .iter()
            .map(|neighbor| hex::encode(neighbor).into())
            .collect();
        put(&mut out, "direct_neighbors", neighbors);
    }
    if let Some(capabilities) = announcement.capabilities {
        put(&mut out, "capabilities", capabilities);
    }
    if let Some(geohash) = announcement.bridge_geohash {
        put(&mut out, "bridge_geohash", geohash);
    }
    Ok(out)
}

fn put(out: &mut Map<String, Value>, key: &str, value: impl Into<Value>) {
    out.insert(key.to_owned(), value.into());
}
