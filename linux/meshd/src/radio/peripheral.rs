//! Peripheral role: serve the BitChat characteristic and advertise its service.
//!
//! The server only receives. Writes are handed to the inbox as whole values;
//! a subscription is held open but nothing is ever notified to the peer.

use super::{Inbox, Profile};
use bluer::{
    Adapter, Result,
    adv::{Advertisement, AdvertisementHandle},
    gatt::local::{
        Application, ApplicationHandle, Characteristic, CharacteristicNotify,
        CharacteristicNotifyMethod, CharacteristicWrite, CharacteristicWriteMethod, ReqError,
        ReqResult, Service,
    },
};
use futures::FutureExt;

/// Longest value a GATT attribute can hold (Bluetooth Core, Vol 3, Part F).
const MAX_VALUE_LEN: usize = 512;

/// Registers the GATT application first, then a connectable LE advertisement
/// carrying only the service UUID. Dropping either handle withdraws it.
pub(super) async fn publish(
    adapter: &Adapter,
    profile: Profile,
    tx: Inbox,
) -> Result<(ApplicationHandle, AdvertisementHandle)> {
    let application = adapter
        .serve_gatt_application(application(profile, tx))
        .await?;
    let advertisement = adapter.advertise(advertisement(profile)).await?;
    Ok((application, advertisement))
}

fn advertisement(profile: Profile) -> Advertisement {
    Advertisement {
        service_uuids: [profile.service_uuid].into(),
        ..Default::default()
    }
}

fn application(profile: Profile, tx: Inbox) -> Application {
    let write = CharacteristicWrite {
        write: true,
        write_without_response: true,
        method: CharacteristicWriteMethod::Fun(Box::new(move |value, request| {
            let tx = tx.clone();
            async move { accept(&tx, request.offset, value) }.boxed()
        })),
        ..Default::default()
    };
    let notify = CharacteristicNotify {
        notify: true,
        method: CharacteristicNotifyMethod::Fun(Box::new(|notifier| {
            async move {
                // BlueZ tracks the subscription itself; keep the session object
                // until the peer unsubscribes or disconnects. Nothing is sent.
                tokio::spawn(async move {
                    notifier.stopped().await;
                });
            }
            .boxed()
        })),
        ..Default::default()
    };
    Application {
        services: vec![Service {
            uuid: profile.service_uuid,
            primary: true,
            characteristics: vec![Characteristic {
                uuid: profile.characteristic_uuid,
                write: Some(write),
                notify: Some(notify),
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// Queues one complete written value, or tells the peer why it was refused.
/// Never blocks: a full queue refuses the write instead of stalling BlueZ.
fn accept(tx: &Inbox, offset: u16, value: Vec<u8>) -> ReqResult<()> {
    use std::sync::atomic::Ordering::Relaxed;
    tx.stats.writes.fetch_add(1, Relaxed);
    let result = if offset != 0 {
        Err(ReqError::InvalidOffset)
    } else if value.is_empty() || value.len() > MAX_VALUE_LEN {
        Err(ReqError::InvalidValueLength)
    } else {
        tx.try_send(value).map_err(|e| match e {
            tokio::sync::mpsc::error::TrySendError::Full(_) => ReqError::InProgress,
            tokio::sync::mpsc::error::TrySendError::Closed(_) => ReqError::Failed,
        })
    };
    if result.is_err() {
        tx.stats.dropped.fetch_add(1, Relaxed);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use bluer::Uuid;
    use std::sync::atomic::Ordering::Relaxed;
    use tokio::sync::mpsc::{self, error::TryRecvError};

    const SERVICE: Uuid = Uuid::from_u128(0x1111);
    const CHARACTERISTIC: Uuid = Uuid::from_u128(0x2222);

    fn profile() -> Profile {
        Profile {
            service_uuid: SERVICE,
            characteristic_uuid: CHARACTERISTIC,
            mesh_id: Uuid::from_u128(0x3333),
        }
    }

    #[test]
    fn advertises_only_the_service_uuid() {
        let ad = advertisement(profile());
        assert_eq!(ad.service_uuids, [SERVICE].into());
        assert_eq!(ad.advertisement_type, bluer::adv::Type::Peripheral);
        assert!(ad.local_name.is_none());
        assert!(ad.manufacturer_data.is_empty());
        assert!(ad.service_data.is_empty());
        assert!(ad.solicit_uuids.is_empty());
        assert!(ad.discoverable.is_none());
    }

    #[test]
    fn serves_one_writable_notifiable_characteristic_without_reads() {
        let (tx, _rx) = mpsc::channel(1);
        let app = application(profile(), Inbox::from(tx));
        let [service] = app.services.as_slice() else {
            panic!("expected exactly one service");
        };
        assert_eq!(service.uuid, SERVICE);
        assert!(service.primary);
        let [characteristic] = service.characteristics.as_slice() else {
            panic!("expected exactly one characteristic");
        };
        assert_eq!(characteristic.uuid, CHARACTERISTIC);
        assert!(characteristic.read.is_none());
        assert!(characteristic.descriptors.is_empty());
        let write = characteristic.write.as_ref().expect("write is served");
        assert!(write.write && write.write_without_response);
        assert!(!write.encrypt_write && !write.secure_write);
        assert!(matches!(write.method, CharacteristicWriteMethod::Fun(_)));
        let notify = characteristic.notify.as_ref().expect("notify is served");
        assert!(notify.notify && !notify.indicate);
        assert!(matches!(notify.method, CharacteristicNotifyMethod::Fun(_)));
    }

    #[test]
    fn whole_values_reach_the_inbox_unchanged_and_in_order() {
        let (tx, mut rx) = mpsc::channel(4);
        let tx = Inbox::from(tx);
        accept(&tx, 0, vec![1, 2, 3]).unwrap();
        accept(&tx, 0, vec![9]).unwrap();
        accept(&tx, 0, vec![7; MAX_VALUE_LEN]).unwrap();
        assert_eq!(tx.stats.writes.load(Relaxed), 3);
        assert_eq!(tx.stats.dropped.load(Relaxed), 0);
        assert_eq!(rx.try_recv().unwrap(), vec![1, 2, 3]);
        assert_eq!(rx.try_recv().unwrap(), vec![9]);
        assert_eq!(rx.try_recv().unwrap(), vec![7; MAX_VALUE_LEN]);
        assert_eq!(rx.try_recv().unwrap_err(), TryRecvError::Empty);
    }

    #[test]
    fn nonzero_offset_and_bad_lengths_queue_nothing() {
        let (tx, mut rx) = mpsc::channel(4);
        let tx = Inbox::from(tx);
        assert_eq!(accept(&tx, 1, vec![1]), Err(ReqError::InvalidOffset));
        assert_eq!(accept(&tx, 0, vec![]), Err(ReqError::InvalidValueLength));
        assert_eq!(
            accept(&tx, 0, vec![0; MAX_VALUE_LEN + 1]),
            Err(ReqError::InvalidValueLength)
        );
        assert_eq!(rx.try_recv().unwrap_err(), TryRecvError::Empty);
        assert_eq!(tx.stats.writes.load(Relaxed), 3);
        assert_eq!(tx.stats.dropped.load(Relaxed), 3);
    }

    #[test]
    fn full_queue_refuses_then_recovers_without_losing_queued_values() {
        let (tx, mut rx) = mpsc::channel(1);
        let tx = Inbox::from(tx);
        accept(&tx, 0, vec![1]).unwrap();
        assert_eq!(accept(&tx, 0, vec![2]), Err(ReqError::InProgress));
        assert_eq!(rx.try_recv().unwrap(), vec![1]);
        accept(&tx, 0, vec![3]).unwrap();
        assert_eq!(rx.try_recv().unwrap(), vec![3]);
        assert_eq!(rx.try_recv().unwrap_err(), TryRecvError::Empty);
        assert_eq!(tx.stats.writes.load(Relaxed), 3);
        assert_eq!(tx.stats.dropped.load(Relaxed), 1);
    }

    #[test]
    fn closed_inbox_fails_the_write() {
        let (tx, rx) = mpsc::channel(1);
        let tx = Inbox::from(tx);
        drop(rx);
        assert_eq!(accept(&tx, 0, vec![1]), Err(ReqError::Failed));
        assert_eq!(tx.stats.writes.load(Relaxed), 1);
        assert_eq!(tx.stats.dropped.load(Relaxed), 1);
    }
}
