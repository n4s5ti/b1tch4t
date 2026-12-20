# BitChat on Linux

`mesh-codec` reads and writes BitChat v1 and v2 frames, announcements and
fragments. `meshd decode` prints one JSON object. It runs offline, needs no
Bluetooth adapter, and does not authenticate the sender.

From `linux/` with stable Rust installed:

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
