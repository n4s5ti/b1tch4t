//! `meshctl`: offline administration of the private mesh roster.
//!
//! Run this on an offline machine. The root private key never leaves the key
//! file: it is not printed, logged or placed in any error message.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use chrono::{DateTime, Days, SecondsFormat, Utc};
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use mesh_codec::fingerprint;
use meshd::roster::{Device, ROSTER_VERSION, Roster, SignedRoster};
use thiserror::Error;
use uuid::Uuid;

const VALIDITY_DAYS: u64 = 90;

#[derive(Debug, Error)]
enum Error {
    #[error("{context} {}: {source}", path.display())]
    Io {
        context: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    #[error("{0}")]
    Msg(String),
}

type Result<T, E = Error> = std::result::Result<T, E>;

fn msg<T>(text: impl Into<String>) -> Result<T> {
    Err(Error::Msg(text.into()))
}

fn io_err<'a>(context: &'static str, path: &'a Path) -> impl FnOnce(io::Error) -> Error + 'a {
    move |source| Error::Io {
        context,
        path: path.to_path_buf(),
        source,
    }
}

#[derive(Parser)]
#[command(name = "meshctl", version, about = "Offline private-mesh roster tool")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Root key management.
    #[command(subcommand)]
    Root(RootCommand),
    /// Edit the roster draft.
    #[command(subcommand)]
    Device(DeviceCommand),
    /// Sign or export a roster.
    #[command(subcommand)]
    Roster(RosterCommand),
}

#[derive(Subcommand)]
enum RootCommand {
    /// Generate the offline root key pair; refuses to overwrite existing files.
    Init {
        /// Private seed output (64 hex chars, created with mode 0600).
        #[arg(long)]
        key: PathBuf,
        /// Public key output (64 hex chars).
        #[arg(long)]
        public: PathBuf,
    },
}

#[derive(Subcommand)]
enum DeviceCommand {
    /// Add a device to the draft, creating the draft if needed.
    Add {
        #[arg(long)]
        draft: PathBuf,
        #[arg(long)]
        mesh_id: Uuid,
        #[arg(long)]
        name: String,
        /// One of phone, node, agent.
        #[arg(long)]
        role: String,
        /// Noise static public key, 64 hex chars.
        #[arg(long)]
        noise_key: String,
        /// Ed25519 signing public key, 64 hex chars.
        #[arg(long)]
        signing_key: String,
    },
    /// Mark a device revoked in the draft.
    Revoke {
        #[arg(long)]
        draft: PathBuf,
        #[arg(long)]
        name: String,
    },
}

#[derive(Subcommand)]
enum RosterCommand {
    /// Increment the draft serial, set a 90-day validity window and sign.
    Sign {
        #[arg(long)]
        draft: PathBuf,
        /// Root private seed file written by `root init`.
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Validate a signed roster and write a clean copy for distribution.
    Export {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("meshctl: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> Result<()> {
    match command {
        Command::Root(RootCommand::Init { key, public }) => root_init(&key, &public),
        Command::Device(DeviceCommand::Add {
            draft,
            mesh_id,
            name,
            role,
            noise_key,
            signing_key,
        }) => device_add(&draft, mesh_id, name, role, &noise_key, &signing_key),
        Command::Device(DeviceCommand::Revoke { draft, name }) => device_revoke(&draft, &name),
        Command::Roster(RosterCommand::Sign { draft, key, out }) => roster_sign(&draft, &key, &out),
        Command::Roster(RosterCommand::Export { input, out }) => roster_export(&input, &out),
    }
}

// --- commands ---------------------------------------------------------------

fn root_init(key_path: &Path, public_path: &Path) -> Result<()> {
    if key_path == public_path || same_file(key_path, public_path) {
        return msg("--key and --public must be different files");
    }
    for path in [key_path, public_path] {
        if fs::symlink_metadata(path).is_ok() {
            return msg(format!(
                "{} already exists; refusing to overwrite",
                path.display()
            ));
        }
    }

    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| Error::Msg(format!("system randomness failed: {e}")))?;
    let signing = SigningKey::from_bytes(&seed);
    let mut secret_text = hex::encode(seed).into_bytes();
    secret_text.push(b'\n');
    wipe(&mut seed);

    let public_text = format!("{}\n", hex::encode(signing.verifying_key().to_bytes()));
    let created = write_atomic(key_path, &secret_text, 0o600, false);
    wipe(&mut secret_text);
    created.map_err(io_err("cannot create key file", key_path))?;
    if let Err(source) = write_atomic(public_path, public_text.as_bytes(), 0o644, false) {
        // Nothing has used the new key yet, so do not leave an orphan behind.
        let _ = fs::remove_file(key_path);
        return Err(io_err("cannot create public key file", public_path)(source));
    }
    println!("root public key: {}", public_text.trim_end());
    Ok(())
}

fn device_add(
    draft: &Path,
    mesh_id: Uuid,
    name: String,
    role: String,
    noise_hex: &str,
    signing_hex: &str,
) -> Result<()> {
    let noise = parse_key32(noise_hex, "--noise-key")?;
    let signing = parse_key32(signing_hex, "--signing-key")?;
    let _lock = lock_draft(draft)?;
    let now = Utc::now();
    let mut roster = match read_optional(draft)? {
        Some(bytes) => parse_draft(draft, &bytes)?,
        None => new_draft(mesh_id, now)?,
    };
    if roster.mesh_id != mesh_id {
        return msg(format!(
            "draft belongs to mesh {}, not {mesh_id}",
            roster.mesh_id
        ));
    }
    roster.entries.push(Device {
        name,
        role,
        noise_public_key: hex::encode(noise),
        signing_public_key: hex::encode(signing),
        fingerprint: hex::encode(fingerprint(&noise)),
        revoked: false,
        added_at: rfc3339(now),
    });
    check_roster(&roster)?;
    write_draft(draft, &roster)?;
    println!("added; draft has {} entries", roster.entries.len());
    Ok(())
}

fn device_revoke(draft: &Path, name: &str) -> Result<()> {
    let _lock = lock_draft(draft)?;
    let mut roster = load_draft(draft)?;
    let Some(entry) = roster.entries.iter_mut().find(|entry| entry.name == name) else {
        return msg(format!("no device named {name:?} in the draft"));
    };
    if entry.revoked {
        println!("already revoked");
        return Ok(());
    }
    entry.revoked = true;
    write_draft(draft, &roster)?;
    println!("revoked");
    Ok(())
}

fn roster_sign(draft: &Path, key_path: &Path, out: &Path) -> Result<()> {
    if out == draft || out == key_path || same_file(out, draft) || same_file(out, key_path) {
        return msg("--out must differ from --draft and --key");
    }
    let key = read_signing_key(key_path)?;
    let _lock = lock_draft(draft)?;
    let mut roster = load_draft(draft)?;
    if roster.entries.is_empty() {
        return msg("draft has no entries");
    }

    let now = Utc::now();
    roster.serial = roster
        .serial
        .checked_add(1)
        .ok_or_else(|| Error::Msg("serial counter exhausted".into()))?;
    roster.issued_at = rfc3339(now);
    roster.expires_at = rfc3339(expiry(now)?);
    check_roster(&roster)?;
    // Persist the serial before signing: if anything below fails the serial is
    // burned, never reused for a different roster.
    write_draft(draft, &roster)?;

    let signed = roster
        .sign(&key)
        .map_err(|e| Error::Msg(format!("signing failed: {e}")))?;
    signed
        .verify(&key.verifying_key(), roster.mesh_id)
        .map_err(|e| Error::Msg(format!("self-check of signed roster failed: {e}")))?;
    write_signed(out, &signed)?;
    println!(
        "signed serial {} expires {}",
        roster.serial, roster.expires_at
    );
    Ok(())
}

fn roster_export(input: &Path, out: &Path) -> Result<()> {
    if out == input || same_file(out, input) {
        return msg("--out must differ from --input");
    }
    let bytes = fs::read(input).map_err(io_err("cannot read", input))?;
    let signed: SignedRoster = serde_json::from_slice(&bytes)
        .map_err(|e| Error::Msg(format!("{} is not a signed roster: {e}", input.display())))?;
    check_roster(&signed.roster)?;
    if signed.signature.len() != 128 || hex::decode(&signed.signature).is_err() {
        return msg("signature must be 128 hex characters");
    }
    write_signed(out, &signed)?;
    println!("exported serial {}", signed.roster.serial);
    Ok(())
}

// --- roster checks ----------------------------------------------------------

fn new_draft(mesh_id: Uuid, now: DateTime<Utc>) -> Result<Roster> {
    Ok(Roster {
        version: ROSTER_VERSION,
        mesh_id,
        serial: 0,
        issued_at: rfc3339(now),
        expires_at: rfc3339(expiry(now)?),
        entries: Vec::new(),
    })
}

fn expiry(now: DateTime<Utc>) -> Result<DateTime<Utc>> {
    now.checked_add_days(Days::new(VALIDITY_DAYS))
        .ok_or_else(|| Error::Msg("expiry date out of range".into()))
}

fn rfc3339(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn parse_key32(text: &str, flag: &str) -> Result<[u8; 32]> {
    // Never echo the value: it is expected public, but a wrong paste may not be.
    let bad = || Error::Msg(format!("{flag} must be exactly 64 hex characters"));
    if text.len() != 64 {
        return Err(bad());
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(text, &mut out).map_err(|_| bad())?;
    Ok(out)
}

fn check_roster(roster: &Roster) -> Result<()> {
    roster.validate().map_err(|e| Error::Msg(e.to_string()))
}

// --- draft / file handling --------------------------------------------------

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_err("cannot read", path)(e)),
    }
}

fn parse_draft(path: &Path, bytes: &[u8]) -> Result<Roster> {
    let roster: Roster = serde_json::from_slice(bytes)
        .map_err(|e| Error::Msg(format!("{} is not a valid draft: {e}", path.display())))?;
    check_roster(&roster)?;
    Ok(roster)
}

fn load_draft(path: &Path) -> Result<Roster> {
    let bytes = fs::read(path).map_err(io_err("cannot read draft", path))?;
    parse_draft(path, &bytes)
}

fn write_draft(path: &Path, roster: &Roster) -> Result<()> {
    write_json(path, roster, "cannot write draft")
}

fn write_signed(path: &Path, signed: &SignedRoster) -> Result<()> {
    write_json(path, signed, "cannot write roster")
}

fn write_json(path: &Path, value: &impl serde::Serialize, context: &'static str) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| Error::Msg(format!("serialization failed: {e}")))?;
    bytes.push(b'\n');
    write_atomic(path, &bytes, 0o644, true).map_err(io_err(context, path))
}

/// Exclusive advisory lock on `.<draft>.lock`, released when the file drops.
/// The draft itself is replaced by rename, so it cannot carry the lock.
fn lock_draft(draft: &Path) -> Result<File> {
    let lock_path = sibling(draft, |name| format!(".{name}.lock"))?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .map_err(io_err("cannot open lock file", &lock_path))?;
    file.lock().map_err(io_err("cannot lock", &lock_path))?;
    Ok(file)
}

fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

fn sibling(path: &Path, name: impl FnOnce(&str) -> String) -> Result<PathBuf> {
    let file = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error::Msg(format!("{} has no usable file name", path.display())))?;
    Ok(parent_dir(path).join(name(file)))
}

/// Writes `data` to a private temp file next to `path` and publishes it.
/// `replace`: rename over any existing file. Otherwise the final name is created
/// with a hard link, which fails if it already exists (create_new semantics).
fn write_atomic(path: &Path, data: &[u8], mode: u32, replace: bool) -> io::Result<()> {
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|e| io::Error::other(e.to_string()))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    let dir = parent_dir(path);
    let tmp = dir.join(format!(".{file_name}.{}.tmp", hex::encode(suffix)));

    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        if replace {
            fs::rename(&tmp, path)
        } else {
            fs::hard_link(&tmp, path)
        }
    })();
    if !replace || result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result?;
    File::open(dir)?.sync_all()
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(x), Ok(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
        _ => false,
    }
}

// --- private key ------------------------------------------------------------

fn read_signing_key(path: &Path) -> Result<SigningKey> {
    let mut file = File::open(path).map_err(io_err("cannot open key file", path))?;
    let metadata = file
        .metadata()
        .map_err(io_err("cannot stat key file", path))?;
    if !metadata.is_file() {
        return msg(format!("{} is not a regular file", path.display()));
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        return msg(format!(
            "{} is accessible by other users; run chmod 600 on it",
            path.display()
        ));
    }
    let mut raw = Vec::with_capacity(65);
    let read = Read::by_ref(&mut file).take(1024).read_to_end(&mut raw);
    let seed = read
        .map_err(io_err("cannot read key file", path))
        .and_then(|_| {
            let mut seed = [0u8; 32];
            let text = raw.trim_ascii();
            // The decode error names offending characters; report nothing of the content.
            if text.len() == 64 && hex::decode_to_slice(text, &mut seed).is_ok() {
                Ok(seed)
            } else {
                msg(format!(
                    "{} must hold exactly 64 hex characters",
                    path.display()
                ))
            }
        });
    wipe(&mut raw);
    let mut seed = seed?;
    let key = SigningKey::from_bytes(&seed);
    wipe(&mut seed);
    Ok(key)
}

/// Best-effort scrub of secret bytes (no `zeroize` dependency here).
fn wipe(buffer: &mut [u8]) {
    buffer.fill(0);
    std::hint::black_box(buffer);
}
