//! LE central role: connect to peers that currently advertise the profile service
//! and forward whole notification values. Never writes, pairs or powers on.

use super::{Inbox, Profile};
use bluer::gatt::remote::Characteristic;
use bluer::{
    Adapter, AdapterEvent, Address, Device, DeviceEvent, DeviceProperty, DiscoveryFilter,
    DiscoveryTransport, Uuid,
};
use futures::{StreamExt, stream::FuturesUnordered};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::time::{MissedTickBehavior, interval_at, timeout};

const MAX_LINKS: usize = 3;
const RETRY_DELAY: Duration = Duration::from_secs(15);
const LIVENESS: Duration = Duration::from_secs(30);
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(15);

pub(super) async fn listen(adapter: &Adapter, profile: Profile, tx: Inbox) -> bluer::Result<()> {
    adapter
        .set_discovery_filter(DiscoveryFilter {
            uuids: HashSet::from([profile.service_uuid]),
            transport: DiscoveryTransport::Le,
            ..Default::default()
        })
        .await?;
    let events = adapter.discover_devices_with_changes().await?;
    let candidates = events.then(|event| async move {
        match event {
            AdapterEvent::DeviceAdded(address) => {
                candidate(adapter, address, profile.service_uuid).await
            }
            _ => None,
        }
    });
    tokio::pin!(candidates);
    let mut schedule = Schedule::default();
    let (shutdown, _) = watch::channel(());
    let mut links = FuturesUnordered::new();
    loop {
        tokio::select! {
            _ = tx.closed() => break,
            event = candidates.next(), if schedule.has_room() => {
                let Some(candidate) = event else { break };
                if let Some(device) = candidate {
                    tx.stats.matched.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let now = Instant::now();
                    schedule.prune(now);
                    if schedule.allowed(device.address(), now) {
                        schedule.start(device.address());
                        links.push(run_link(device, profile, &tx, shutdown.subscribe()));
                    }
                }
            }
            Some(address) = links.next() => schedule.finish(address, Instant::now()),
        }
    }
    // Stop on Ctrl-C or discovery loss and drain our disconnects concurrently.
    drop(shutdown);
    while links.next().await.is_some() {}
    Ok(())
}

/// Connection bookkeeping: no duplicate links, bounded concurrency, retry cooldown.
#[derive(Default)]
struct Schedule {
    active: HashSet<Address>,
    retry_at: HashMap<Address, Instant>,
}

impl Schedule {
    fn has_room(&self) -> bool {
        self.active.len() < MAX_LINKS
    }

    fn allowed(&self, address: Address, now: Instant) -> bool {
        self.has_room()
            && !self.active.contains(&address)
            && self.retry_at.get(&address).is_none_or(|&at| now >= at)
    }

    fn start(&mut self, address: Address) {
        self.active.insert(address);
    }

    fn finish(&mut self, address: Address, now: Instant) {
        self.active.remove(&address);
        self.retry_at.insert(address, now + RETRY_DELAY);
    }

    fn prune(&mut self, now: Instant) {
        self.retry_at.retain(|_, &mut at| now < at);
    }
}

/// Cached BlueZ records survive after a device leaves, so require the service UUID
/// and a current RSSI, and skip devices that already have a link.
fn matches(uuids: &HashSet<Uuid>, rssi: Option<i16>, connected: bool, service: Uuid) -> bool {
    rssi.is_some() && !connected && uuids.contains(&service)
}

async fn candidate(adapter: &Adapter, address: Address, service: Uuid) -> Option<Device> {
    let device = adapter.device(address).ok()?;
    let found = timeout(CALL_TIMEOUT, async {
        let uuids = device.uuids().await.ok()??;
        if !uuids.contains(&service) {
            return None;
        }
        let rssi = device.rssi().await.ok()?;
        let connected = device.is_connected().await.ok()?;
        Some(matches(&uuids, rssi, connected, service))
    })
    .await
    .ok()??;
    found.then_some(device)
}

async fn run_link(
    device: Device,
    profile: Profile,
    tx: &Inbox,
    mut stop: watch::Receiver<()>,
) -> Address {
    let address = device.address();
    let connected = tokio::select! {
        _ = stop.changed() => None,
        result = timeout(CONNECT_TIMEOUT, device.connect()) => result.ok(),
    };
    match connected {
        Some(Ok(())) => {
            tx.stats
                .connected
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tokio::select! {
                _ = stop.changed() => {},
                _ = session(&device, profile, tx) => {},
            }
        }
        // Do not disconnect a link another client established.
        Some(Err(_)) => return address,
        None => {} // Cancel the pending connection in BlueZ.
    }
    let _ = timeout(CALL_TIMEOUT, device.disconnect()).await;
    address
}

async fn session(device: &Device, profile: Profile, tx: &Inbox) {
    let Ok(Some(characteristic)) = timeout(RESOLVE_TIMEOUT, find(device, profile)).await else {
        return;
    };
    let Ok(Ok(notifications)) = timeout(CALL_TIMEOUT, characteristic.notify()).await else {
        return;
    };
    tx.stats
        .subscribed
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let Ok(Ok(changes)) = timeout(CALL_TIMEOUT, device.events()).await else {
        return;
    };
    tokio::pin!(notifications, changes);
    let mut alive = interval_at(tokio::time::Instant::now() + LIVENESS, LIVENESS);
    alive.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            value = notifications.next() => match value {
                // A full inbox drops the value rather than stalling the BLE link.
                Some(value) => {
                    deliver(tx, value);
                }
                None => return,
            },
            change = changes.next() => match change {
                Some(DeviceEvent::PropertyChanged(DeviceProperty::Connected(false))) | None => {
                    return;
                }
                Some(_) => {}
            },
            _ = alive.tick() => {
                if !matches!(timeout(CALL_TIMEOUT, device.is_connected()).await, Ok(Ok(true))) {
                    return;
                }
            },
        }
    }
}

/// Finds the configured characteristic inside the configured service only.
fn deliver(tx: &Inbox, value: Vec<u8>) {
    tx.stats
        .notifications
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if tx.try_send(value).is_err() {
        tx.stats
            .dropped
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

async fn find(device: &Device, profile: Profile) -> Option<Characteristic> {
    for service in device.services().await.ok()? {
        if !matches!(service.uuid().await, Ok(uuid) if uuid == profile.service_uuid) {
            continue;
        }
        for characteristic in service.characteristics().await.ok()? {
            if matches!(characteristic.uuid().await, Ok(uuid) if uuid == profile.characteristic_uuid)
            {
                let flags = characteristic.flags().await.ok()?;
                return (flags.notify || flags.indicate).then_some(characteristic);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVICE: Uuid = Uuid::from_u128(1);

    #[test]
    fn full_inbox_counts_notification_and_drop() {
        use std::sync::atomic::Ordering::Relaxed;
        let (sender, _rx) = tokio::sync::mpsc::channel(1);
        let tx = Inbox::from(sender);
        deliver(&tx, vec![1]);
        deliver(&tx, vec![2]);
        assert_eq!(tx.stats.notifications.load(Relaxed), 2);
        assert_eq!(tx.stats.dropped.load(Relaxed), 1);
    }

    fn address(last: u8) -> Address {
        Address::new([0, 0, 0, 0, 0, last])
    }

    #[test]
    fn only_fresh_unconnected_service_records_match() {
        let advertised = HashSet::from([SERVICE]);
        assert!(matches(&advertised, Some(-60), false, SERVICE));
        // Cached record: UUID known but no current RSSI.
        assert!(!matches(&advertised, None, false, SERVICE));
        assert!(!matches(&advertised, Some(-60), true, SERVICE));
        assert!(!matches(
            &HashSet::from([Uuid::from_u128(2)]),
            Some(-60),
            false,
            SERVICE
        ));
        assert!(!matches(&HashSet::new(), Some(-60), false, SERVICE));
    }

    #[test]
    fn links_are_unique_bounded_and_cool_down() {
        let now = Instant::now();
        let mut schedule = Schedule::default();
        schedule.start(address(1));
        assert!(!schedule.allowed(address(1), now));
        for last in 2..=MAX_LINKS as u8 {
            assert!(schedule.allowed(address(last), now));
            schedule.start(address(last));
        }
        assert!(!schedule.allowed(address(100), now));

        schedule.finish(address(1), now);
        assert!(schedule.has_room());
        assert!(!schedule.allowed(address(1), now));
        assert!(schedule.allowed(address(1), now + RETRY_DELAY));
        assert!(schedule.allowed(address(100), now));

        schedule.prune(now + RETRY_DELAY);
        assert!(schedule.retry_at.is_empty());
    }
}
