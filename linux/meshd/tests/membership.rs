use std::os::unix::fs::PermissionsExt;
use std::{fs, process::Command};

#[test]
fn provision_revoke_and_refuse_rollback() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::create_dir(dir.join("roster")).unwrap();
    let mesh = uuid::Uuid::new_v4();
    fs::write(dir.join("profile"), serde_json::json!({
        "service_uuid":uuid::Uuid::new_v4(), "characteristic_uuid":uuid::Uuid::new_v4(), "mesh_id":mesh
    }).to_string()).unwrap();
    let run = |bin: &str, args: &[&str], ok: bool| {
        let out = Command::new(bin)
            .args(args)
            .current_dir(dir)
            .env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/dev/null/test")
            .output()
            .unwrap();
        let error = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), ok, "{error}");
        error.into_owned()
    };
    let ctl = env!("CARGO_BIN_EXE_meshctl");
    let node = env!("CARGO_BIN_EXE_meshd");
    let init = [
        "root",
        "init",
        "--key",
        "offline.key",
        "--public",
        "roster/root.pub",
    ];
    run(ctl, &init, true);
    run(ctl, &init, false);
    assert_eq!(
        fs::metadata(dir.join("offline.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let listen = ["sniff", "--profile", "profile"];
    assert!(run(node, &listen, false).contains("no roster installed"));
    let noise = [7u8; 32];
    let signing = ed25519_dalek::SigningKey::from_bytes(&[8; 32])
        .verifying_key()
        .to_bytes();
    run(
        ctl,
        &[
            "device",
            "add",
            "--draft",
            "draft",
            "--mesh-id",
            &mesh.to_string(),
            "--role",
            "phone",
            "--name",
            "test-phone",
            "--noise-key",
            &hex::encode(noise),
            "--signing-key",
            &hex::encode(signing),
        ],
        true,
    );
    let install = |path: &str, ok| {
        run(
            node,
            &["install-roster", "--profile", "profile", "--input", path],
            ok,
        )
    };
    let root = meshd::store::read_root(&dir.join("roster/root.pub")).unwrap();
    for (index, path) in ["active", "revoked"].into_iter().enumerate() {
        if index == 1 {
            run(
                ctl,
                &[
                    "device",
                    "revoke",
                    "--draft",
                    "draft",
                    "--name",
                    "test-phone",
                ],
                true,
            );
        }
        run(
            ctl,
            &[
                "roster",
                "sign",
                "--draft",
                "draft",
                "--key",
                "offline.key",
                "--out",
                path,
            ],
            true,
        );
        let export = format!("{path}.json");
        run(
            ctl,
            &["roster", "export", "--input", path, "--out", &export],
            true,
        );
        install(&export, true);
        install("active.json", false);
        let current = meshd::store::load(&dir.join("roster"), &root, mesh)
            .unwrap()
            .unwrap();
        assert_eq!(current.serial, index as u64 + 1);
        assert_eq!(current.admits(&noise, &signing), index == 0);
    }
    assert!(run(node, &listen, false).contains("cannot open BlueZ system bus"));
}
