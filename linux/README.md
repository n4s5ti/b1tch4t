# BitChat on Linux

`mesh-codec` reads and writes BitChat v1 and v2 frames, announcements and
fragments. `meshd decode` prints one JSON object. It runs offline, needs no
Bluetooth adapter, and does not authenticate the sender.

From `linux/` with stable Rust, `pkg-config` and the D-Bus development headers
(`libdbus-1-dev` on Debian or Ubuntu) installed:

```sh
cargo build --locked --workspace
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

## Decode a sample

Use `jq` to read the bare announcement for `alice` from the pinned fixture:

```sh
vectors=mesh-codec/tests/fixtures/wire-format-test-vectors.json
jq -r '.announcementPacket.cases[] | select(.name == "minimal") | .encodedHex' "$vectors" \
  | cargo run --quiet --locked -p meshd -- decode --payload announce -
```

For a full frame, pass padded or unpadded hex directly, or use `-` to read stdin:

```sh
./target/debug/meshd decode "$(jq -r '.binaryProtocol.frames[0].paddedHex' "$vectors")"
./target/debug/meshd --version
```

The version includes the [upstream vector revision](mesh-codec/tests/fixtures/SOURCE.md).

## Check a Linux Bluetooth adapter

With BlueZ running, `./target/debug/meshd doctor` reads the local controller
without scanning, advertising or changing its power state. Add `--adapter hci0`
to select a controller. Only BlueZ's `central-peripheral` role confirms concurrent
support. Separate `central` and `peripheral` entries leave it unconfirmed.
Unavailable properties appear as `null`.

## Receive a signed announcement

Use the private build, not the App Store app. Before building in Xcode, place
the same local profile at `bitchat/PrivateMesh.json` in the app source tree.
This ignored file is an app resource. Keep it outside version control.
It contains three distinct random UUIDv4 strings: `service_uuid`,
`characteristic_uuid` and `mesh_id`. Generate them once per mesh, not per device.

On the offline signer, use `meshctl root init --key root.key --public root.pub`
once. Keep the private key and draft off the radio host. Verify both public
keys directly with each device before enrollment.

```sh
meshctl device add --draft draft.json --mesh-id "$MESH_ID" --role phone \
  --name phone --noise-key "$NOISE_PUBLIC" --signing-key "$SIGNING_PUBLIC"
meshctl roster sign --draft draft.json --key root.key --out signed.json
meshctl roster export --input signed.json --out transfer.json
```

On Linux, keep `PrivateMesh.json` in a protected directory outside Git.
Pin the trusted public key at `roster/root.pub` beside that profile. Transfer
only the signed roster for later updates, never a replacement trust key.

```sh
meshd install-roster --profile PrivateMesh.json --input transfer.json
meshd sniff --profile PrivateMesh.json
```

To revoke, run `meshctl device revoke --draft draft.json --name phone` on
the signer, then sign, export and install again. The listener checks for updates
every second. Expiry warns without disabling an otherwise valid roster.

The listener requires a profile and rejects stock BitChat identifiers. It
advertises the configured service and connects to peers advertising it.
Use Ctrl-C to stop. Custom UUIDs separate discovery, not access: nearby
scanners can see the service UUID. Only announcements matching both keys
of an active roster entry are reported.

Each verified announcement prints one JSON line with the nickname, Noise key
fingerprint and `signature valid`. This verifies a self-signature and sender
ID, not device ownership or membership in a private mesh. An announcement can
be replayed. Compare the fingerprint on the phone before identifying the peer.
