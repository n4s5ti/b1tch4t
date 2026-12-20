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

On an isolated test bench, open stock BitChat on your iPhone and run:

```sh
./target/debug/meshd sniff --profile profiles/stock.json
```

This advertises the **public stock BitChat service** and starts LE discovery
for it. It can connect to nearby peers advertising that service. It does not
pair, send chat messages, relay traffic or change the adapter's power state.
Use Ctrl-C to stop. Omitting `--profile` uses the bundled stock UUIDs.
An explicit profile must supply `service_uuid` and `characteristic_uuid`.

Each verified announcement prints one JSON line with the nickname, Noise key
fingerprint and `signature valid`. This verifies a self-signature and sender
ID, not device ownership or membership in a private mesh. An announcement can
be replayed. Compare the fingerprint on the phone before identifying the peer.
