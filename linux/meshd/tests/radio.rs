use std::process::Command;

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

#[test]
fn absent_bluez_is_reported_by_both_commands() {
    assert!(failure(&["doctor"]).contains("cannot open BlueZ system bus"));
    assert!(failure(&["sniff"]).contains("cannot open BlueZ system bus"));
    assert!(
        failure(&["sniff", "--profile", "../profiles/stock.json"])
            .contains("cannot open BlueZ system bus")
    );
}

#[test]
fn profile_errors_do_not_fall_back_to_stock() {
    assert!(
        failure(&["sniff", "--profile", "/dev/null/missing"])
            .contains("cannot read Bluetooth profile")
    );
    assert!(failure(&["sniff", "--profile", "/dev/null"]).contains("invalid Bluetooth profile"));
}
