//! One service-scoped listener. Neither role sends BitChat messages.

mod central;
mod peripheral;

use crate::receive::{ReceiveError, Receiver, Verified};
use bluer::{Adapter, Session, Uuid};
use dbus::blocking::{Connection, stdintf::org_freedesktop_dbus::Properties};
use serde::Deserialize;
use serde_json::json;
use std::path::Path;
use std::sync::{Arc, atomic::AtomicU64};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

#[derive(Default, serde::Serialize)]
struct Stats {
    matched: AtomicU64,
    connected: AtomicU64,
    subscribed: AtomicU64,
    notifications: AtomicU64,
    writes: AtomicU64,
    dropped: AtomicU64,
}

#[derive(Clone)]
struct Inbox {
    tx: mpsc::Sender<Vec<u8>>,
    stats: Arc<Stats>,
}

impl From<mpsc::Sender<Vec<u8>>> for Inbox {
    fn from(tx: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            tx,
            stats: Arc::default(),
        }
    }
}

impl std::ops::Deref for Inbox {
    type Target = mpsc::Sender<Vec<u8>>;
    fn deref(&self) -> &Self::Target {
        &self.tx
    }
}

#[derive(Default, serde::Serialize)]
struct Traffic {
    frames: u64,
    verified: u64,
    rejected: std::collections::BTreeMap<&'static str, u64>,
}

impl Traffic {
    fn record(&mut self, result: Result<Option<Verified>, ReceiveError>) -> Option<Verified> {
        self.frames += 1;
        match result {
            Ok(Some(peer)) => {
                self.verified += 1;
                Some(peer)
            }
            Ok(None) => None,
            Err(error) => {
                let kind = match error {
                    ReceiveError::Frame(_) => "frame",
                    ReceiveError::Fragment(_) => "fragment",
                    ReceiveError::Payload(_) => "payload",
                    ReceiveError::Announcement(_) => "announcement",
                    ReceiveError::Unsigned => "unsigned",
                    ReceiveError::SenderMismatch => "sender_mismatch",
                    ReceiveError::InvalidSigningKey => "invalid_signing_key",
                    ReceiveError::BadSignature => "bad_signature",
                    ReceiveError::Preimage(_) => "preimage",
                    ReceiveError::NotAdmitted => "not_admitted",
                };
                *self.rejected.entry(kind).or_default() += 1;
                None
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileFile {
    service_uuid: String,
    characteristic_uuid: String,
    mesh_id: String,
}

#[derive(Clone, Copy)]
struct Profile {
    service_uuid: Uuid,
    characteristic_uuid: Uuid,
    mesh_id: Uuid,
}

/// Public BitChat identifiers (debug service, release service, characteristic).
/// A private profile must not reuse any of them in any field.
const STOCK: [Uuid; 3] = [
    Uuid::from_u128(0xF47B5E2D_4A9E_4C5A_9B3F_8E1D2C3A4B5A),
    Uuid::from_u128(0xF47B5E2D_4A9E_4C5A_9B3F_8E1D2C3A4B5C),
    Uuid::from_u128(0xA1B2C3D4_E5F6_4A5B_8C9D_0E1F2A3B4C5D),
];

impl Profile {
    // Messages are fixed strings: never echo file contents or parser detail,
    // which could contain the identifiers.
    fn load(path: &Path) -> Result<Self, String> {
        let input = std::fs::read_to_string(path)
            .map_err(|error| format!("cannot read Bluetooth profile: {error}"))?;
        Self::parse(&input)
    }

    fn parse(input: &str) -> Result<Self, String> {
        let file: ProfileFile = serde_json::from_str(input).map_err(|_| {
            "invalid Bluetooth profile: expected a JSON object with exactly the string fields \
             service_uuid, characteristic_uuid and mesh_id"
        })?;
        let ids = [&file.service_uuid, &file.characteristic_uuid, &file.mesh_id].map(|text| {
            // Version 4 with the RFC 4122 variant, so never nil.
            Uuid::parse_str(text).ok().filter(|id| {
                text.len() == 36 && id.as_bytes()[6] >> 4 == 4 && id.as_bytes()[8] >> 6 == 0b10
            })
        });
        let [Some(service_uuid), Some(characteristic_uuid), Some(mesh_id)] = ids else {
            return Err(
                "invalid Bluetooth profile: identifiers must be canonical random UUIDv4 strings"
                    .into(),
            );
        };
        let ids = [service_uuid, characteristic_uuid, mesh_id];
        if ids.iter().any(|id| STOCK.contains(id)) {
            return Err(
                "invalid Bluetooth profile: stock BitChat identifiers are not allowed".into(),
            );
        }
        if ids[0] == ids[1] || ids[0] == ids[2] || ids[1] == ids[2] {
            return Err("invalid Bluetooth profile: identifiers must be distinct".into());
        }
        Ok(Self {
            service_uuid,
            characteristic_uuid,
            mesh_id,
        })
    }
}

async fn adapter(name: Option<&str>) -> Result<Adapter, String> {
    let session = Session::new()
        .await
        .map_err(|e| format!("cannot open BlueZ system bus: {e}"))?;
    let names = session
        .adapter_names()
        .await
        .map_err(|e| format!("cannot list BlueZ adapters: {e}"))?;
    let selected = match name {
        Some(name) => names
            .iter()
            .find(|n| n.as_str() == name)
            .ok_or("requested Bluetooth adapter not found")?,
        None => names
            .iter()
            .min()
            .ok_or("no Bluetooth adapter found in BlueZ")?,
    };
    session
        .adapter(selected)
        .map_err(|e| format!("cannot open adapter: {e}"))
}

// BlueR 0.17 does not expose Adapter1.Roles. Older BlueZ versions can omit it.
fn roles(name: String) -> Result<Vec<String>, dbus::Error> {
    Connection::new_system()?
        .with_proxy(
            "org.bluez",
            format!("/org/bluez/{name}"),
            Duration::from_secs(3),
        )
        .get("org.bluez.Adapter1", "Roles")
}

fn concurrent(roles: &[String]) -> &'static str {
    if roles.iter().any(|role| role == "central-peripheral") {
        "supported"
    } else if roles.is_empty()
        || (roles.iter().any(|r| r == "central") && roles.iter().any(|r| r == "peripheral"))
    {
        "unconfirmed"
    } else {
        "unsupported"
    }
}

pub async fn doctor(name: Option<&str>) -> Result<(), String> {
    let adapter = adapter(name).await?;
    let powered = adapter
        .is_powered()
        .await
        .map_err(|e| format!("cannot read adapter power: {e}"))?;
    let controller = adapter.name().to_owned();
    let roles = tokio::task::spawn_blocking(move || roles(controller))
        .await
        .map_err(|e| format!("adapter query failed: {e}"))?;
    let available = adapter.supported_advertising_instances().await.ok();
    let active = adapter.active_advertising_instances().await.ok();
    let report = json!({
        "adapter": adapter.name(),
        "powered": powered,
        "roles": roles.as_ref().ok(),
        "concurrent_central_peripheral": concurrent(roles.as_deref().unwrap_or_default()),
        "available_advertisements": available,
        "active_advertisements": active,
    });
    println!("{report}");
    Ok(())
}

fn report(verified: Verified) -> serde_json::Value {
    json!({
        "nickname": verified.nickname,
        "fingerprint": hex::encode(verified.fingerprint),
        "status": "signature valid",
    })
}

fn authority(path: &Path) -> Result<(std::path::PathBuf, ed25519_dalek::VerifyingKey), String> {
    let dir = path.with_file_name("roster");
    let key = meshd::store::read_root(&dir.join("root.pub"))
        .map_err(|e| format!("cannot load trusted roster/root.pub: {e}"))?;
    Ok((dir, key))
}

pub fn install(path: &Path, input: &Path) -> Result<(), String> {
    let profile = Profile::load(path)?;
    let (dir, key) = authority(path)?;
    let file = std::fs::File::open(input).map_err(|e| e.to_string())?;
    let signed: meshd::roster::SignedRoster =
        serde_json::from_reader(file).map_err(|_| "invalid signed roster")?;
    meshd::store::install(&dir, &signed, &key, profile.mesh_id).map_err(|e| e.to_string())?;
    println!("installed roster serial {}", signed.roster.serial);
    Ok(())
}

pub async fn sniff(name: Option<&str>, path: &Path) -> Result<(), String> {
    let profile = Profile::load(path)?;
    let (dir, root) = authority(path)?;
    let load = || {
        meshd::store::load(&dir, &root, profile.mesh_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "no roster installed".to_string())
    };
    let roster = load()?;
    let mut serial = roster.serial;
    let mut expired = roster.is_expired();
    if expired {
        eprintln!("warning: installed roster is expired");
    }
    let adapter = adapter(name).await?;
    if !adapter
        .is_powered()
        .await
        .map_err(|e| format!("cannot read adapter power: {e}"))?
    {
        return Err(format!("{} is powered off", adapter.name()));
    }
    let (tx, mut rx) = mpsc::channel(64);
    let tx = Inbox::from(tx);
    let stats = tx.stats.clone();
    let mut traffic = Traffic::default();
    let (_service, _advertisement) = peripheral::publish(&adapter, profile, tx.clone())
        .await
        .map_err(|e| format!("cannot publish BitChat GATT service and advertisement: {e}"))?;
    let listen = central::listen(&adapter, profile, tx);
    let stop = tokio::signal::ctrl_c();
    tokio::pin!(listen, stop);
    let mut receiver = Receiver::new(Some(roster));
    let mut sweep = tokio::time::interval(Duration::from_secs(1));
    eprintln!(
        "{}: advertising the private profile and listening for signed announcements. Ctrl-C to stop.",
        adapter.name()
    );
    let outcome = loop {
        tokio::select! {
            result = &mut stop => {
                rx.close();
                let _ = tokio::time::timeout(Duration::from_secs(6), &mut listen).await;
                break result.map_err(|e| format!("signal error: {e}"));
            }
            result = &mut listen => break match result {
                Err(e) => Err(format!("BlueZ discovery failed: {e}")),
                Ok(()) => Err("BlueZ discovery stopped".into()),
            },
            _ = sweep.tick() => {
                receiver.purge_expired(Instant::now());
                let current = load()?;
                if current.serial < serial {
                    return Err("roster rollback detected".into());
                }
                if current.is_expired() && !expired {
                    eprintln!("warning: installed roster is expired");
                }
                expired = current.is_expired();
                if current.serial > serial {
                    serial = current.serial;
                    receiver = Receiver::new(Some(current));
                }
            },
            Some(bytes) = rx.recv() => {
                // Ignore unrelated and invalid traffic without logging raw radio data.
                if let Some(verified) = traffic.record(receiver.receive(&bytes, Instant::now())) {
                    println!("{}", report(verified));
                }
            }
        }
    };
    eprintln!("{}", json!({"bluetooth": &*stats, "traffic": traffic}));
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_unfinished_frames_from_rejections_and_verified_announces() {
        let mut traffic = Traffic::default();
        traffic.record(Ok(None));
        traffic.record(Err(ReceiveError::BadSignature));
        traffic.record(Err(ReceiveError::Unsigned));
        traffic.record(Ok(Some(Verified {
            nickname: "private".into(),
            fingerprint: [0; 32],
        })));
        assert_eq!(
            json!(traffic),
            json!({
                "frames": 4, "verified": 1, "rejected": {"bad_signature": 1, "unsigned": 1}
            })
        );
    }

    #[test]
    fn separate_roles_do_not_establish_concurrency() {
        assert_eq!(
            concurrent(&["central".into(), "peripheral".into()]),
            "unconfirmed"
        );
        assert_eq!(concurrent(&[]), "unconfirmed");
        assert_eq!(concurrent(&["central".into()]), "unsupported");
        assert_eq!(concurrent(&["central-peripheral".into()]), "supported");
    }

    #[test]
    fn nickname_cannot_insert_extra_terminal_lines_or_escapes() {
        let output = report(Verified {
            nickname: "alice\n\x1b[31m".into(),
            fingerprint: [1; 32],
        })
        .to_string();
        assert_eq!(output.lines().count(), 1);
        assert!(!output.contains('\x1b'));
        let value: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(value["nickname"], "alice\n\x1b[31m");
        assert_eq!(value["fingerprint"], "01".repeat(32));
    }

    const SERVICE: &str = "6f1c2d3e-4a5b-4c6d-8e7f-0a1b2c3d4e5f";
    const CHARACTERISTIC: &str = "9d8c7b6a-5e4f-4a3b-9c2d-1e0f9a8b7c6d";
    const MESH: &str = "3b2a1f0e-9d8c-4b7a-a6f5-e4d3c2b1a098";

    fn file(service: &str, characteristic: &str, mesh: &str) -> String {
        json!({"service_uuid": service, "characteristic_uuid": characteristic, "mesh_id": mesh})
            .to_string()
    }

    #[test]
    fn accepts_distinct_random_identifiers_and_keeps_only_the_radio_pair() {
        let profile = Profile::parse(&file(SERVICE, CHARACTERISTIC, MESH))
            .ok()
            .unwrap();
        assert_eq!(profile.service_uuid, Uuid::parse_str(SERVICE).unwrap());
        assert_eq!(
            profile.characteristic_uuid,
            Uuid::parse_str(CHARACTERISTIC).unwrap()
        );
        let upper = file(&SERVICE.to_uppercase(), CHARACTERISTIC, MESH);
        assert!(Profile::parse(&upper).is_ok());
    }

    #[test]
    fn rejects_missing_extra_malformed_and_mistyped_fields() {
        let bad = [
            String::new(),
            "{".into(),
            "[]".into(),
            json!({"service_uuid": SERVICE, "characteristic_uuid": CHARACTERISTIC}).to_string(),
            json!({"service_uuid": SERVICE, "mesh_id": MESH}).to_string(),
            json!({"characteristic_uuid": CHARACTERISTIC, "mesh_id": MESH}).to_string(),
            json!({
                "service_uuid": SERVICE, "characteristic_uuid": CHARACTERISTIC,
                "mesh_id": MESH, "name": "x"
            })
            .to_string(),
            json!({"service_uuid": 5, "characteristic_uuid": CHARACTERISTIC, "mesh_id": MESH})
                .to_string(),
            json!({"service_uuid": null, "characteristic_uuid": CHARACTERISTIC, "mesh_id": MESH})
                .to_string(),
        ];
        for input in bad {
            let error = Profile::parse(&input).err().unwrap();
            assert!(
                error.starts_with("invalid Bluetooth profile: expected"),
                "{error}"
            );
        }
    }

    #[test]
    fn rejects_identifiers_that_are_not_canonical_random_uuids() {
        let nil = Uuid::nil().to_string();
        let v1 = "6f1c2d3e-4a5b-1c6d-8e7f-0a1b2c3d4e5f";
        let ncs_variant = "6f1c2d3e-4a5b-4c6d-4e7f-0a1b2c3d4e5f";
        let simple = SERVICE.replace('-', "");
        let braced = format!("{{{SERVICE}}}");
        let urn = format!("urn:uuid:{SERVICE}");
        let padded = format!(" {SERVICE}");
        let invalid = [
            "",
            "not-a-uuid",
            &nil,
            v1,
            ncs_variant,
            &simple,
            &braced,
            &urn,
            &padded,
        ];
        for text in invalid {
            for slot in 0..3 {
                let mut ids = [SERVICE, CHARACTERISTIC, MESH];
                ids[slot] = text;
                let error = Profile::parse(&file(ids[0], ids[1], ids[2])).err().unwrap();
                assert!(error.contains("canonical random UUIDv4"), "{text}: {error}");
            }
        }
    }

    #[test]
    fn rejects_stock_identifiers_in_any_field_and_case() {
        let stock = [
            "f47b5e2d-4a9e-4c5a-9b3f-8e1d2c3a4b5a",
            "F47B5E2D-4A9E-4C5A-9B3F-8E1D2C3A4B5C",
            "a1b2c3d4-e5f6-4a5b-8c9d-0e1f2a3b4c5d",
            "A1B2C3D4-E5F6-4A5B-8C9D-0E1F2A3B4C5D",
        ];
        for text in stock {
            for slot in 0..3 {
                let mut ids = [SERVICE, CHARACTERISTIC, MESH];
                ids[slot] = text;
                let error = Profile::parse(&file(ids[0], ids[1], ids[2])).err().unwrap();
                assert!(
                    error.contains("stock BitChat identifiers"),
                    "{text}: {error}"
                );
            }
        }
    }

    #[test]
    fn rejects_duplicates_between_any_two_fields() {
        for (s, c, m) in [
            (SERVICE, SERVICE, MESH),
            (SERVICE, CHARACTERISTIC, SERVICE),
            (SERVICE, CHARACTERISTIC, CHARACTERISTIC),
            (SERVICE, SERVICE, SERVICE),
        ] {
            let error = Profile::parse(&file(s, c, m)).err().unwrap();
            assert!(error.contains("must be distinct"), "{error}");
        }
        let upper = file(SERVICE, &SERVICE.to_uppercase(), MESH);
        assert!(Profile::parse(&upper).is_err());
    }

    #[test]
    fn errors_never_echo_identifiers() {
        let inputs = [
            file(SERVICE, SERVICE, MESH),
            file(
                SERVICE,
                CHARACTERISTIC,
                "f47b5e2d-4a9e-4c5a-9b3f-8e1d2c3a4b5c",
            ),
            file(SERVICE, CHARACTERISTIC, "secret-value"),
            json!({"service_uuid": SERVICE, "characteristic_uuid": 7, "mesh_id": MESH, "x": 1})
                .to_string(),
        ];
        for input in inputs {
            let error = Profile::parse(&input).err().unwrap().to_lowercase();
            for secret in [SERVICE, CHARACTERISTIC, MESH, "secret-value", "f47b5e2d"] {
                assert!(!error.contains(secret), "{error}");
            }
        }
    }
}
