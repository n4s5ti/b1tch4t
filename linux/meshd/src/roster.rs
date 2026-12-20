//! Offline signed roster of permitted devices.
//!
//! The signature covers the canonical form of the roster: compact JSON with
//! every object's keys sorted. Admission uses full public keys only.

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const ROSTER_VERSION: u8 = 1;
pub const ROLES: [&str; 3] = ["phone", "node", "agent"];

#[derive(Debug, thiserror::Error)]
pub enum RosterError {
    #[error("unsupported roster version {0}")]
    Version(u8),
    #[error("roster is for a different mesh")]
    MeshMismatch,
    #[error("invalid timestamp in {field}")]
    Timestamp { field: &'static str },
    #[error("roster expires before it was issued")]
    DateOrder,
    #[error("invalid role {0:?}")]
    Role(String),
    #[error("empty device name")]
    EmptyName,
    #[error("invalid {field} for {name:?}: expected 64 hex characters")]
    Key { name: String, field: &'static str },
    #[error("{0:?}: signing key is not a valid Ed25519 point")]
    SigningKeyPoint(String),
    #[error("{0:?}: fingerprint is not the SHA-256 of the noise key")]
    Fingerprint(String),
    #[error("duplicate {field} {value:?}")]
    Duplicate { field: &'static str, value: String },
    #[error("signature is not 64 hex-encoded bytes")]
    SignatureFormat,
    #[error("signature verification failed")]
    BadSignature,
    #[error("canonical encoding failed: {0}")]
    Encode(#[from] serde_json::Error),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    pub name: String,
    pub role: String,
    pub noise_public_key: String,
    pub signing_public_key: String,
    pub fingerprint: String,
    pub revoked: bool,
    pub added_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Roster {
    pub version: u8,
    pub mesh_id: Uuid,
    pub serial: u64,
    pub issued_at: String,
    pub expires_at: String,
    pub entries: Vec<Device>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRoster {
    pub roster: Roster,
    /// Hex Ed25519 signature over [`Roster::canonical_bytes`].
    pub signature: String,
}

fn parse_time(s: &str, field: &'static str) -> Result<DateTime<Utc>, RosterError> {
    DateTime::parse_from_rfc3339(s)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| RosterError::Timestamp { field })
}

fn key32(s: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

impl Roster {
    /// Compact JSON with all object keys sorted; the signed bytes.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, RosterError> {
        let mut value = serde_json::to_value(self)?;
        value.sort_all_objects();
        Ok(serde_json::to_vec(&value)?)
    }

    /// Structural validation: version, dates, roles, keys, fingerprints, uniqueness.
    /// Expiry is deliberately not checked; see [`Roster::is_expired`].
    pub fn validate(&self) -> Result<(), RosterError> {
        if self.version != ROSTER_VERSION {
            return Err(RosterError::Version(self.version));
        }
        let issued = parse_time(&self.issued_at, "issued_at")?;
        let expires = parse_time(&self.expires_at, "expires_at")?;
        if expires < issued {
            return Err(RosterError::DateOrder);
        }
        let mut names = HashSet::new();
        let mut noise_keys = HashSet::new();
        let mut signing_keys = HashSet::new();
        for d in &self.entries {
            if d.name.is_empty()
                || d.name.chars().count() > 64
                || d.name.chars().any(char::is_control)
            {
                return Err(RosterError::EmptyName);
            }
            if !ROLES.contains(&d.role.as_str()) {
                return Err(RosterError::Role(d.role.clone()));
            }
            parse_time(&d.added_at, "added_at")?;
            let key = |s: &str, field| {
                key32(s).ok_or_else(|| RosterError::Key {
                    name: d.name.clone(),
                    field,
                })
            };
            let noise = key(&d.noise_public_key, "noise_public_key")?;
            let signing = key(&d.signing_public_key, "signing_public_key")?;
            let fp = key(&d.fingerprint, "fingerprint")?;
            VerifyingKey::from_bytes(&signing)
                .map_err(|_| RosterError::SigningKeyPoint(d.name.clone()))?;
            if mesh_codec::fingerprint(&noise) != fp {
                return Err(RosterError::Fingerprint(d.name.clone()));
            }
            let dup = |field, value: &str| RosterError::Duplicate {
                field,
                value: value.into(),
            };
            if !names.insert(d.name.as_str()) {
                return Err(dup("name", &d.name));
            }
            if !noise_keys.insert(noise) {
                return Err(dup("noise_public_key", &d.noise_public_key));
            }
            if !signing_keys.insert(signing) {
                return Err(dup("signing_public_key", &d.signing_public_key));
            }
        }
        Ok(())
    }

    pub fn sign(&self, key: &SigningKey) -> Result<SignedRoster, RosterError> {
        self.validate()?;
        let sig = key.sign(&self.canonical_bytes()?);
        Ok(SignedRoster {
            roster: self.clone(),
            signature: hex::encode(sig.to_bytes()),
        })
    }

    /// True once `expires_at` has passed. An expired roster still verifies and admits.
    /// An unparsable date counts as expired.
    pub fn is_expired(&self) -> bool {
        parse_time(&self.expires_at, "expires_at").map_or(true, |t| Utc::now() >= t)
    }

    /// Admit a peer only if a non-revoked entry has exactly these full keys.
    pub fn admits(&self, noise: &[u8; 32], signing: &[u8; 32]) -> bool {
        self.entries.iter().any(|d| {
            !d.revoked
                && key32(&d.noise_public_key).as_ref() == Some(noise)
                && key32(&d.signing_public_key).as_ref() == Some(signing)
        })
    }
}

impl SignedRoster {
    /// Check mesh, structure and the strict signature under `root`.
    pub fn verify(&self, root: &VerifyingKey, mesh: Uuid) -> Result<(), RosterError> {
        if self.roster.mesh_id != mesh {
            return Err(RosterError::MeshMismatch);
        }
        self.roster.validate()?;
        let mut bytes = [0u8; 64];
        hex::decode_to_slice(&self.signature, &mut bytes)
            .map_err(|_| RosterError::SignatureFormat)?;
        root.verify_strict(
            &self.roster.canonical_bytes()?,
            &Signature::from_bytes(&bytes),
        )
        .map_err(|_| RosterError::BadSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MESH: Uuid = Uuid::from_u128(0x1234);

    fn root() -> SigningKey {
        SigningKey::from_bytes(&[9; 32])
    }

    fn device(name: &str, n: u8) -> Device {
        let noise = [n; 32];
        let signing = SigningKey::from_bytes(&[n.wrapping_add(100); 32]).verifying_key();
        Device {
            name: name.into(),
            role: "phone".into(),
            noise_public_key: hex::encode(noise),
            signing_public_key: hex::encode(signing.to_bytes()),
            fingerprint: hex::encode(mesh_codec::fingerprint(&noise)),
            revoked: false,
            added_at: "2026-12-19T00:00:00Z".into(),
        }
    }

    fn roster() -> Roster {
        Roster {
            version: 1,
            mesh_id: MESH,
            serial: 1,
            issued_at: "2026-12-19T00:00:00Z".into(),
            expires_at: "2999-01-01T00:00:00Z".into(),
            entries: vec![device("a", 1), device("b", 2)],
        }
    }

    fn keys(d: &Device) -> ([u8; 32], [u8; 32]) {
        (
            key32(&d.noise_public_key).unwrap(),
            key32(&d.signing_public_key).unwrap(),
        )
    }

    #[test]
    fn sign_verify_and_canonical_form() {
        let r = roster();
        let s = r.sign(&root()).unwrap();
        s.verify(&root().verifying_key(), MESH).unwrap();
        let text = String::from_utf8(r.canonical_bytes().unwrap()).unwrap();
        assert!(text.starts_with(r#"{"entries":[{"added_at""#));
        assert!(!text.contains(' ') && !text.contains('\n'));
        assert!(text.contains(r#""expires_at":"2999-01-01T00:00:00Z","issued_at""#));
    }

    #[test]
    fn tampering_is_rejected() {
        let mut s = roster().sign(&root()).unwrap();
        s.roster.serial = 2;
        let vk = root().verifying_key();
        assert!(matches!(
            s.verify(&vk, MESH),
            Err(RosterError::BadSignature)
        ));
        let mut s = roster().sign(&root()).unwrap();
        s.roster.entries[0].revoked = true;
        assert!(matches!(
            s.verify(&vk, MESH),
            Err(RosterError::BadSignature)
        ));
        let mut s = roster().sign(&root()).unwrap();
        s.signature = "zz".into();
        assert!(matches!(
            s.verify(&vk, MESH),
            Err(RosterError::SignatureFormat)
        ));
    }

    #[test]
    fn wrong_root_or_mesh_rejected() {
        let s = roster().sign(&root()).unwrap();
        let other = SigningKey::from_bytes(&[8; 32]).verifying_key();
        assert!(matches!(
            s.verify(&other, MESH),
            Err(RosterError::BadSignature)
        ));
        assert!(matches!(
            s.verify(&root().verifying_key(), Uuid::from_u128(1)),
            Err(RosterError::MeshMismatch)
        ));
    }

    #[test]
    fn validation_failures() {
        let mut r = roster();
        r.version = 2;
        assert!(matches!(r.sign(&root()), Err(RosterError::Version(2))));
        let mut r = roster();
        r.entries[0].role = "root".into();
        assert!(matches!(r.validate(), Err(RosterError::Role(_))));
        let mut r = roster();
        r.entries[0].fingerprint = hex::encode([0u8; 32]);
        assert!(matches!(r.validate(), Err(RosterError::Fingerprint(_))));
        let mut r = roster();
        r.entries[1].name = "a".into();
        assert!(matches!(
            r.validate(),
            Err(RosterError::Duplicate { field: "name", .. })
        ));
        let mut r = roster();
        r.entries[1] = Device {
            name: "b".into(),
            ..r.entries[0].clone()
        };
        assert!(matches!(r.validate(), Err(RosterError::Duplicate { .. })));
        let mut r = roster();
        r.entries[0].noise_public_key = "abcd".into();
        assert!(matches!(r.validate(), Err(RosterError::Key { .. })));
        let mut r = roster();
        r.expires_at = "2020-01-01T00:00:00Z".into();
        assert!(matches!(r.validate(), Err(RosterError::DateOrder)));
        r.issued_at = "yesterday".into();
        assert!(matches!(r.validate(), Err(RosterError::Timestamp { .. })));
    }

    #[test]
    fn admission_needs_both_full_keys() {
        let r = roster();
        let (n, s) = keys(&r.entries[0]);
        let (n2, s2) = keys(&r.entries[1]);
        assert!(r.admits(&n, &s));
        assert!(!r.admits(&n, &s2));
        assert!(!r.admits(&n2, &s));
        assert!(!r.admits(&[7; 32], &[7; 32]));
    }

    #[test]
    fn revoked_not_admitted() {
        let mut r = roster();
        let (n, s) = keys(&r.entries[0]);
        r.entries[0].revoked = true;
        assert!(!r.admits(&n, &s));
    }

    #[test]
    fn expired_still_verifies_and_admits() {
        let mut r = roster();
        r.expires_at = "2020-01-01T00:00:00Z".into();
        r.issued_at = "2019-01-01T00:00:00Z".into();
        assert!(r.is_expired());
        assert!(!roster().is_expired());
        let (n, s) = keys(&r.entries[0]);
        let signed = r.sign(&root()).unwrap();
        signed.verify(&root().verifying_key(), MESH).unwrap();
        assert!(signed.roster.admits(&n, &s));
    }
}
