use std::path::PathBuf;
use std::process::Command;

const SERVICE: &str = "6f1c2d3e-4a5b-4c6d-8e7f-0a1b2c3d4e5f";
const CHARACTERISTIC: &str = "9d8c7b6a-5e4f-4a3b-9c2d-1e0f9a8b7c6d";
const MESH: &str = "3b2a1f0e-9d8c-4b7a-a6f5-e4d3c2b1a098";

// Force the child onto a nonexistent bus. No discovery or advertising in CI.
fn failure(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_meshd"))
        .args(args)
        .env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/dev/null/meshd-test")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    String::from_utf8(output.stderr).unwrap()
}

/// A scratch directory holding profile fixtures, removed on drop.
struct Fixtures(PathBuf);

impl Fixtures {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("meshd-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn sniff(&self, contents: &str) -> String {
        let path = self.0.join("profile.json");
        std::fs::write(&path, contents).unwrap();
        failure(&["sniff", "--profile", path.to_str().unwrap()])
    }
}

impl Drop for Fixtures {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn profile(service: &str, characteristic: &str, mesh: &str) -> String {
    format!(
        r#"{{"service_uuid":"{service}","characteristic_uuid":"{characteristic}","mesh_id":"{mesh}"}}"#
    )
}

#[test]
fn sniff_requires_a_profile_and_doctor_does_not() {
    assert!(failure(&["sniff"]).contains("--profile"));
    assert!(failure(&["doctor"]).contains("cannot open BlueZ system bus"));
}

#[test]
fn valid_profile_without_root_stops_before_bluez_and_prints_no_identifiers() {
    let fixtures = Fixtures::new("valid");
    let error = fixtures.sniff(&profile(SERVICE, CHARACTERISTIC, MESH));
    assert!(error.contains("cannot load trusted roster/root.pub"));
    for id in [SERVICE, CHARACTERISTIC, MESH] {
        assert!(!error.contains(id));
    }
}

#[test]
fn unreadable_profile_does_not_fall_back_to_stock() {
    let error = failure(&["sniff", "--profile", "/dev/null/missing"]);
    assert!(error.contains("cannot read Bluetooth profile"));
}

#[test]
fn rejected_profiles_stop_before_bluez_without_echoing_identifiers() {
    let fixtures = Fixtures::new("rejected");
    let stock_release = "f47b5e2d-4a9e-4c5a-9b3f-8e1d2c3a4b5c";
    let stock_debug = "F47B5E2D-4A9E-4C5A-9B3F-8E1D2C3A4B5A";
    let stock_characteristic = "a1b2c3d4-e5f6-4a5b-8c9d-0e1f2a3b4c5d";
    let nil = "00000000-0000-0000-0000-000000000000";
    let cases = [
        (String::new(), "invalid Bluetooth profile"),
        ("{".to_owned(), "invalid Bluetooth profile"),
        (
            format!(r#"{{"service_uuid":"{SERVICE}","characteristic_uuid":"{CHARACTERISTIC}"}}"#),
            "invalid Bluetooth profile",
        ),
        (
            profile(stock_release, CHARACTERISTIC, MESH),
            "stock BitChat identifiers",
        ),
        (
            profile(stock_debug, CHARACTERISTIC, MESH),
            "stock BitChat identifiers",
        ),
        (
            profile(SERVICE, stock_characteristic, MESH),
            "stock BitChat identifiers",
        ),
        (
            profile(SERVICE, CHARACTERISTIC, stock_release),
            "stock BitChat identifiers",
        ),
        (
            profile(nil, CHARACTERISTIC, MESH),
            "canonical random UUIDv4",
        ),
        (profile(SERVICE, SERVICE, MESH), "must be distinct"),
        (
            profile(SERVICE, CHARACTERISTIC, SERVICE),
            "must be distinct",
        ),
    ];
    for (contents, expected) in cases {
        let error = fixtures.sniff(&contents);
        assert!(error.contains(expected), "{expected}: {error}");
        assert!(!error.contains("BlueZ"));
        for id in [SERVICE, CHARACTERISTIC, MESH] {
            assert!(!error.contains(id));
        }
    }
}
