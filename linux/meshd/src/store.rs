//! Persistent storage of the installed roster.
//!
//! The state directory holds one file, `roster.json`, plus a lock file. The
//! state file is replaced atomically (temp file, fsync, rename, fsync of the
//! directory) while an exclusive `flock` is held, so concurrent installers are
//! serialised and a crash never leaves a partial file. Both are created
//! owner-only. Everything read back is verified again under the root key, so
//! edits to the file on disk are rejected rather than trusted.
//!
//! Corrupt, unverifiable or foreign state is an error, never silently replaced:
//! an installer must not be able to turn a damaged store into a rollback.
//! Deleting the state file is indistinguishable from a fresh node.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use ed25519_dalek::VerifyingKey;
use tempfile::NamedTempFile;
use uuid::Uuid;

use crate::roster::{Roster, RosterError, SignedRoster};

const STATE_FILE: &str = "roster.json";
const LOCK_FILE: &str = "roster.lock";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("{op} {}: {source}", .path.display())]
    Io {
        op: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    #[error("state directory {} is writable by group or others", .0.display())]
    InsecureDir(PathBuf),
    #[error("installed roster state is corrupt: {0}")]
    Corrupt(String),
    #[error("installed roster does not verify: {0}")]
    Installed(RosterError),
    #[error("incoming roster rejected: {0}")]
    Incoming(RosterError),
    #[error("roster serial {incoming} is not greater than installed serial {installed}")]
    Rollback { installed: u64, incoming: u64 },
    #[error("invalid root public key: {0}")]
    RootKey(String),
}

fn io_err(op: &'static str, path: &Path) -> impl FnOnce(io::Error) -> StoreError {
    let path = path.to_path_buf();
    move |source| StoreError::Io { op, path, source }
}

/// Read a root public key: 64 hex characters, surrounding whitespace ignored.
pub fn read_root(path: &Path) -> Result<VerifyingKey, StoreError> {
    let text = fs::read_to_string(path).map_err(io_err("read root key", path))?;
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(text.trim(), &mut bytes)
        .map_err(|_| StoreError::RootKey("expected 64 hex characters".into()))?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|_| StoreError::RootKey("not a valid Ed25519 public key".into()))
}

/// Refuse a state directory others could write into.
fn check_dir(dir: &Path) -> Result<(), StoreError> {
    let meta = fs::metadata(dir).map_err(io_err("stat", dir))?;
    if !meta.is_dir() {
        return Err(StoreError::Io {
            op: "open state directory",
            path: dir.to_path_buf(),
            source: io::Error::new(io::ErrorKind::NotADirectory, "not a directory"),
        });
    }
    if meta.mode() & 0o022 != 0 {
        return Err(StoreError::InsecureDir(dir.to_path_buf()));
    }
    Ok(())
}

/// Read and fully verify the state file. `Ok(None)` only if it does not exist.
fn read_state(
    dir: &Path,
    root: &VerifyingKey,
    mesh: Uuid,
) -> Result<Option<SignedRoster>, StoreError> {
    let path = dir.join(STATE_FILE);
    match fs::symlink_metadata(&path) {
        Ok(m) if m.is_file() => {}
        Ok(_) => {
            return Err(StoreError::Corrupt(
                "state path is not a regular file".into(),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err("stat", &path)(e)),
    }
    let bytes = fs::read(&path).map_err(io_err("read", &path))?;
    let signed: SignedRoster =
        serde_json::from_slice(&bytes).map_err(|e| StoreError::Corrupt(e.to_string()))?;
    signed.verify(root, mesh).map_err(StoreError::Installed)?;
    Ok(Some(signed))
}

/// Write `signed` as the new state file, atomically and owner-only.
fn write_state(dir: &Path, signed: &SignedRoster) -> Result<(), StoreError> {
    let path = dir.join(STATE_FILE);
    let body = serde_json::to_vec_pretty(signed)
        .map_err(|e| StoreError::Corrupt(format!("encode: {e}")))?;
    // NamedTempFile is created 0600.
    let mut tmp = NamedTempFile::new_in(dir).map_err(io_err("create temp file in", dir))?;
    tmp.write_all(&body).map_err(io_err("write", tmp.path()))?;
    tmp.as_file()
        .sync_all()
        .map_err(io_err("sync", tmp.path()))?;
    tmp.persist(&path)
        .map_err(|e| io_err("rename into place", &path)(e.error))?;
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(io_err("sync directory", dir))
}

/// Verify `signed` and store it if its serial is greater than the installed one.
///
/// Fails without touching existing state when the incoming roster does not
/// verify, the installed roster is corrupt or does not verify under `root` and
/// `mesh`, or the serial is not strictly newer.
pub fn install(
    dir: &Path,
    signed: &SignedRoster,
    root: &VerifyingKey,
    mesh: Uuid,
) -> Result<(), StoreError> {
    signed.verify(root, mesh).map_err(StoreError::Incoming)?;

    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(io_err("create state directory", dir))?;
    check_dir(dir)?;

    let lock_path = dir.join(LOCK_FILE);
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&lock_path)
        .map_err(io_err("open lock", &lock_path))?;
    lock.lock().map_err(io_err("lock", &lock_path))?;

    // The lock is released when `lock` is dropped, including on early return.
    if let Some(installed) = read_state(dir, root, mesh)? {
        let (installed, incoming) = (installed.roster.serial, signed.roster.serial);
        if incoming <= installed {
            return Err(StoreError::Rollback {
                installed,
                incoming,
            });
        }
    }
    write_state(dir, signed)
}

/// Load the installed roster, verified under `root` and `mesh`.
///
/// `Ok(None)` if nothing is installed. Any damaged or unverifiable state is an
/// error. Safe without the lock: the state file is only ever replaced by rename.
pub fn load(dir: &Path, root: &VerifyingKey, mesh: Uuid) -> Result<Option<Roster>, StoreError> {
    match fs::metadata(dir) {
        Ok(_) => check_dir(dir)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err("stat", dir)(e)),
    }
    Ok(read_state(dir, root, mesh)?.map(|s| s.roster))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::roster::Device;

    const MESH: Uuid = Uuid::from_u128(0x1234);

    fn root_key() -> SigningKey {
        SigningKey::from_bytes(&[1; 32])
    }

    fn device(n: u8) -> Device {
        let noise = [n; 32];
        Device {
            name: format!("dev{n}"),
            role: "node".into(),
            noise_public_key: hex::encode(noise),
            signing_public_key: hex::encode(
                SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes(),
            ),
            fingerprint: hex::encode(mesh_codec::fingerprint(&noise)),
            revoked: false,
            added_at: "2026-12-19T00:00:00Z".into(),
        }
    }

    fn signed(serial: u64, key: &SigningKey, mesh: Uuid) -> SignedRoster {
        Roster {
            version: 1,
            mesh_id: mesh,
            serial,
            issued_at: "2026-12-19T00:00:00Z".into(),
            expires_at: "2027-03-19T00:00:00Z".into(),
            entries: vec![device(10), device(11)],
        }
        .sign(key)
        .expect("sign")
    }

    fn setup() -> (tempfile::TempDir, PathBuf, VerifyingKey) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("state");
        (tmp, dir, root_key().verifying_key())
    }

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).expect("stat").permissions().mode() & 0o777
    }

    #[test]
    fn absent_state_is_none() {
        let (_tmp, dir, root) = setup();
        assert!(load(&dir, &root, MESH).expect("load").is_none());
        fs::create_dir(&dir).expect("mkdir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
        assert!(load(&dir, &root, MESH).expect("load").is_none());
    }

    #[test]
    fn survives_restart_and_is_owner_only() {
        let (_tmp, dir, root) = setup();
        install(&dir, &signed(3, &root_key(), MESH), &root, MESH).expect("install");
        // A restart is a fresh load with nothing carried over in memory.
        let r = load(&dir, &root, MESH).expect("load").expect("some");
        assert_eq!(r.serial, 3);
        assert_eq!(r.entries.len(), 2);
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join(STATE_FILE)), 0o600);
        assert_eq!(mode(&dir.join(LOCK_FILE)), 0o600);
        // No temp files left behind.
        assert_eq!(fs::read_dir(&dir).expect("ls").count(), 2);
    }

    #[test]
    fn rollback_and_replay_rejected_newer_accepted() {
        let (_tmp, dir, root) = setup();
        let key = root_key();
        install(&dir, &signed(5, &key, MESH), &root, MESH).expect("install 5");
        for serial in [4, 5, 0] {
            let err = install(&dir, &signed(serial, &key, MESH), &root, MESH).expect_err("old");
            assert!(
                matches!(err, StoreError::Rollback { installed: 5, incoming } if incoming == serial),
                "{err}"
            );
        }
        assert_eq!(load(&dir, &root, MESH).unwrap().unwrap().serial, 5);
        install(&dir, &signed(6, &key, MESH), &root, MESH).expect("install 6");
        assert_eq!(load(&dir, &root, MESH).unwrap().unwrap().serial, 6);
    }

    #[test]
    fn incoming_wrong_root_mesh_or_tamper_rejected_without_side_effects() {
        let (_tmp, dir, root) = setup();
        let other = SigningKey::from_bytes(&[2; 32]);
        let err = install(&dir, &signed(1, &other, MESH), &root, MESH).expect_err("root");
        assert!(matches!(
            err,
            StoreError::Incoming(RosterError::BadSignature)
        ));
        let err = install(
            &dir,
            &signed(1, &root_key(), Uuid::from_u128(9)),
            &root,
            MESH,
        )
        .expect_err("mesh");
        assert!(matches!(
            err,
            StoreError::Incoming(RosterError::MeshMismatch)
        ));
        let mut forged = signed(1, &root_key(), MESH);
        forged.roster.entries[0].revoked = true;
        let err = install(&dir, &forged, &root, MESH).expect_err("tamper");
        assert!(matches!(
            err,
            StoreError::Incoming(RosterError::BadSignature)
        ));
        assert!(!dir.exists(), "rejected roster must not create state");
    }

    #[test]
    fn tampered_installed_state_is_rejected_and_kept() {
        let (_tmp, dir, root) = setup();
        let key = root_key();
        install(&dir, &signed(2, &key, MESH), &root, MESH).expect("install");
        let path = dir.join(STATE_FILE);
        // Re-serialise with a higher serial but the old signature.
        let mut s: SignedRoster = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        s.roster.serial = 99;
        let forged = serde_json::to_vec(&s).unwrap();
        fs::write(&path, &forged).unwrap();

        assert!(matches!(
            load(&dir, &root, MESH).expect_err("load"),
            StoreError::Installed(RosterError::BadSignature)
        ));
        // A legitimate newer roster must not replace damaged state.
        let err = install(&dir, &signed(3, &key, MESH), &root, MESH).expect_err("install");
        assert!(matches!(err, StoreError::Installed(_)), "{err}");
        assert_eq!(fs::read(&path).unwrap(), forged);
    }

    #[test]
    fn corrupt_state_is_not_overwritten() {
        let (_tmp, dir, root) = setup();
        install(&dir, &signed(1, &root_key(), MESH), &root, MESH).expect("install");
        let path = dir.join(STATE_FILE);
        for junk in [&b"not json"[..], b"", b"{\"roster\":1}"] {
            fs::write(&path, junk).unwrap();
            assert!(matches!(
                load(&dir, &root, MESH).expect_err("load"),
                StoreError::Corrupt(_)
            ));
            let err = install(&dir, &signed(2, &root_key(), MESH), &root, MESH).expect_err("inst");
            assert!(matches!(err, StoreError::Corrupt(_)), "{err}");
            assert_eq!(fs::read(&path).unwrap(), junk);
        }
    }

    #[test]
    fn installed_state_bound_to_mesh_and_root() {
        let (_tmp, dir, root) = setup();
        install(&dir, &signed(1, &root_key(), MESH), &root, MESH).expect("install");
        let other_root = SigningKey::from_bytes(&[2; 32]).verifying_key();
        assert!(matches!(
            load(&dir, &other_root, MESH).expect_err("root"),
            StoreError::Installed(RosterError::BadSignature)
        ));
        assert!(matches!(
            load(&dir, &root, Uuid::from_u128(9)).expect_err("mesh"),
            StoreError::Installed(RosterError::MeshMismatch)
        ));
    }

    #[test]
    fn state_file_must_be_regular_file() {
        let (_tmp, dir, root) = setup();
        install(&dir, &signed(1, &root_key(), MESH), &root, MESH).expect("install");
        let path = dir.join(STATE_FILE);
        let moved = dir.join("elsewhere");
        fs::rename(&path, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &path).unwrap();
        assert!(matches!(
            load(&dir, &root, MESH).expect_err("symlink"),
            StoreError::Corrupt(_)
        ));
    }

    #[test]
    fn group_or_world_writable_dir_refused() {
        let (_tmp, dir, root) = setup();
        install(&dir, &signed(1, &root_key(), MESH), &root, MESH).expect("install");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(matches!(
            load(&dir, &root, MESH).expect_err("load"),
            StoreError::InsecureDir(_)
        ));
        assert!(matches!(
            install(&dir, &signed(2, &root_key(), MESH), &root, MESH).expect_err("install"),
            StoreError::InsecureDir(_)
        ));
    }

    #[test]
    fn concurrent_installs_serialise_to_highest_serial() {
        let (_tmp, dir, root) = setup();
        let key = root_key();
        let rosters: Vec<_> = (1..=16).map(|n| signed(n, &key, MESH)).collect();
        std::thread::scope(|scope| {
            for s in &rosters {
                let (dir, root) = (&dir, &root);
                scope.spawn(move || match install(dir, s, root, MESH) {
                    Ok(()) | Err(StoreError::Rollback { .. }) => {}
                    Err(e) => panic!("unexpected: {e}"),
                });
            }
        });
        assert_eq!(load(&dir, &root, MESH).unwrap().unwrap().serial, 16);
    }

    #[test]
    fn read_root_parses_hex_and_rejects_bad_input() {
        let tmp = tempfile::tempdir().unwrap();
        let key = root_key().verifying_key();
        let path = tmp.path().join("root.pub");

        fs::write(&path, format!("{}\n", hex::encode(key.to_bytes()))).unwrap();
        assert_eq!(read_root(&path).expect("read"), key);

        let bad_inputs = [
            String::new(),
            "zz".into(),
            hex::encode([1u8; 31]),
            hex::encode([1u8; 33]),
        ];
        for bad in &bad_inputs {
            fs::write(&path, bad).unwrap();
            assert!(
                matches!(read_root(&path), Err(StoreError::RootKey(_))),
                "{bad}"
            );
        }
        assert!(matches!(
            read_root(&tmp.path().join("missing")),
            Err(StoreError::Io { .. })
        ));
    }
}
