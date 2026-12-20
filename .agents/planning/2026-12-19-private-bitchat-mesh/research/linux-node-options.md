# Research: Linux Node Options

"Source read" means read in a local clone on 2026-12-19. Star counts come from cached page copies and are dated; the GitHub API was not reachable from the research session.

## Summary

- No existing Linux client can act as a full mesh node. The two candidates are central-only, and the Rust one has not been touched since August 2025.
- The Linux node is new code. The upstream wire-format vectors make it checkable without a radio, and the upstream Swift source is the specification.
- `bluer` is the Bluetooth library to build on, because the node must advertise and serve GATT as well as scan.

## Existing clients

| Project | State | Why it is not the node |
|---|---|---|
| `vaibhav-mattoo/bitchat-tui` (Rust; `Cargo.toml` says MIT OR Apache-2.0; 380 stars on a copy dated 2026-10-16) | Source read at commit `107a13c`. **Last commit 2025-08-01.** About 11,900 lines. Depends on `btleplug` 0.11. | `btleplug` is central-only, so it cannot advertise or accept the iPhone's connection. It predates the v2 framing, source routing and prekeys now in upstream. No UUID constants turned up in a search of its source, so how it finds peers was not established. |
| `dearabhin/bitchat-cli` (Python, GPL-3.0; 25 stars on a cached copy) | Not cloned. Per its README as read earlier: public chat only, central role only, no Noise direct messages, no relaying. | Missing every piece the closed mesh needs. GPL would also constrain reuse. |

`bitchat-tui` remains useful as a second reading of the older protocol, in particular its Noise and fragmentation modules, but an earlier note in this project that described it as a base to start from overstated it.

## Bluetooth library

| Library | Roles | Notes |
|---|---|---|
| `bluer` (official BlueZ bindings for Rust, BSD-2-Clause, 0.17.x) | Central, peripheral, GATT client and server, LE advertising, L2CAP sockets | Linux only, Tokio based. docs.rs describes publishing local GATT services and has an advertising module. |
| `btleplug` | Central only | Its own README points elsewhere for peripheral use. |

The node needs both roles on one adapter. BlueZ generally allows that; whether each specific adapter here does was **not verified** and is checked by a probe command in the plan.

## What the node has to implement

```mermaid
flowchart TB
    subgraph meshd
        Radio[Radio: advertise, GATT server, scan, connect]
        Codec[Codec: framing v1 and v2, padding, fragments, announce TLV]
        Noise[Noise XX sessions]
        Admit[Admission: announce verify + roster]
        Relay[Relay: TTL, dedup, routing]
        Api[Local API]
    end
    Radio --> Codec --> Admit
    Admit --> Noise
    Admit --> Relay
    Noise --> Api
    Relay --> Radio
```

Facts that shape it, all source read from upstream:

- Frames, as seen in the v1 golden vector: version (1 byte), type (1), TTL (1), timestamp in milliseconds (8), flags (1), payload length (2), sender ID (8), then optional recipient, optional route (v2), payload and optional 64-byte Ed25519 signature; then padding to a 256-byte multiple. The v2 header layout was not decoded by hand and is taken from the vectors during implementation.
- Fragment size 469 bytes; fragment lifetime 30 s; default TTL 7.
- Announce payload is TLV: nickname `0x01`, Noise public key `0x02`, signing public key `0x03`, direct neighbours `0x04`, capabilities `0x05`, bridge geohash `0x06` (from the golden vectors).
- Announces are signed; handshake and encrypted frames are not.
- Noise is `Noise_XX_25519_ChaChaPoly_SHA256`.

The Rust `snow` crate implements that Noise suite and supports a prologue. Using it instead of a hand-written state machine is a proposal, not something tested against the iPhone app yet.

## Hosts

| Host | Radio notes |
|---|---|
| da3mon | Adapter unknown. |
| Raspberry Pi 3 Model B+ | On-board Bluetooth. The blessh project's release notes, as read earlier, name the Pi 3 B among controllers without LE Data Length Extension that froze on large output before its 0.3.2 fix. Whether the 3B+ shares that limit is unverified. |
| Beelink | Adapter unknown. |

## References

- bitchat-tui: https://github.com/vaibhav-mattoo/bitchat-tui
- bitchat-cli: https://github.com/dearabhin/bitchat-cli
- bluer: https://github.com/bluez/bluer and https://docs.rs/bluer
- btleplug: https://docs.rs/crate/btleplug/latest
- Wire vectors: https://github.com/permissionlesstech/bitchat/blob/main/docs/wire-format-test-vectors.json
- blessh releases: https://github.com/lomalkin/blessh/releases
