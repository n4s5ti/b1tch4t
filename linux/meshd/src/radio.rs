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
                };
                *self.rejected.entry(kind).or_default() += 1;
                None
            }
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    service_uuid: Uuid,
    characteristic_uuid: Uuid,
}

impl Profile {
    fn load(path: Option<&Path>) -> Result<Self, String> {
        let file;
        let input = match path {
            Some(path) => {
                file = std::fs::read_to_string(path)
                    .map_err(|error| format!("cannot read Bluetooth profile: {error}"))?;
                &file[..]
            }
            None => include_str!("../../profiles/stock.json"),
        };
        let profile: Self = serde_json::from_str(input)
            .map_err(|error| format!("invalid Bluetooth profile: {error}"))?;
        if profile.service_uuid.is_nil()
            || profile.characteristic_uuid.is_nil()
            || profile.characteristic_uuid == profile.service_uuid
        {
            return Err("profile needs distinct nonzero service and characteristic UUIDs".into());
        }
        Ok(profile)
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

pub async fn sniff(name: Option<&str>, path: Option<&Path>) -> Result<(), String> {
    let profile = Profile::load(path)?;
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
    let mut receiver = Receiver::default();
    let mut sweep = tokio::time::interval(Duration::from_secs(1));
    eprintln!(
        "{}: advertising {} and listening for signed announcements. Ctrl-C to stop.",
        adapter.name(),
        profile.service_uuid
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
            _ = sweep.tick() => receiver.purge_expired(Instant::now()),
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
}
