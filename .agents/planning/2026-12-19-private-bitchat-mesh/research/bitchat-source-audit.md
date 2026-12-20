# Research: BitChat Source Audit

First read in upstream `permissionlesstech/bitchat` at commit `465d963812bfa5b2ca6048054c06b1453ec6e45c` (2026-12-19), then re-checked against this fork's `main` at commit `b0229c206fb85e5d29822039812c336baeab3e54` (2026-12-18), which is behind that upstream commit. Line numbers below refer to this fork at `b0229c2`. Everything in this file was read in the source unless it is marked otherwise.

## Summary

- The app is version 2.2.2 in this fork (2.2.3 upstream), about 160,000 lines of Swift, released into the public domain (Unlicense).
- Minimum deployment target is **iOS 17.0** and macOS 14.0 (`Configs/Release.xcconfig`). An earlier note in this project said iOS 16; that came from a stale third-party page and is wrong.
- The Bluetooth identifiers are two constants in one file. The bundle and group identifiers are already overridable through a local config file.
- Bluetooth is one of several transports. Taking the app off the public network means dealing with at least six internet touchpoints and one local Wi-Fi service name as well.
- The announce path already refuses unverified announces. That is the natural place to attach a roster check.

## Bluetooth identifiers

| Identifier | Value | Location |
|---|---|---|
| Service UUID, testnet (`#if DEBUG`) | `F47B5E2D-4A9E-4C5A-9B3F-8E1D2C3A4B5A` | `bitchat/Services/BLE/BLEService.swift:18` |
| Service UUID, mainnet | `F47B5E2D-4A9E-4C5A-9B3F-8E1D2C3A4B5C` | `BLEService.swift:20` |
| Characteristic UUID | `A1B2C3D4-E5F6-4A5B-8C9D-0E1F2A3B4C5D` | `BLEService.swift:22` |
| Central restoration ID | `chat.bitchat.ble.central` | `BLEService.swift:24` |
| Peripheral restoration ID | `chat.bitchat.ble.peripheral` | `BLEService.swift:25` |

Every use goes through those constants: advertising (`BLERadioController.swift:100`), scanning (`BLERadioController.swift:126`), service discovery and connection events (`BLEService+LinkLayerCentralRole.swift`), and the GATT service definition (`BLEService+LinkLayerPeripheralRole.swift:67-75`). Changing the two UUID constants is sufficient for discovery isolation. No other file hard-codes them.

The project's own analysis, `docs/SERVICE-UUID-DETECTABILITY.md`, states that the service UUID is advertised in the clear in the foreground, that an active prober can also identify the app by the characteristic UUID, and that hiding the app is not achievable for an open app that must be found by strangers. A closed mesh does not have the stranger-discovery requirement, so a private constant works here. It remains readable by any scanner in range.

## App identifiers

`Configs/Release.xcconfig` sets:

```
DEVELOPMENT_TEAM = L3N5LHJD5Y
PRODUCT_BUNDLE_IDENTIFIER = chat.bitchat
APP_GROUP_ID = group.chat.bitchat
PUSH_KEYCHAIN_GROUP = chat.bitchat.push
SHARE_KEYCHAIN_GROUP = chat.bitchat.share
```

`Configs/Debug.xcconfig` optionally includes `Configs/Local.xcconfig`, and `Configs/Local.xcconfig.example` shows the supported override of team, bundle ID, app group and keychain groups, plus a local entitlements file for the notification extension. The fork does not need to edit the Xcode project file to change these.

Other strings carrying the upstream name: URL scheme `bitchat`, background task ID `chat.bitchat.refresh`, Bonjour service `_bitchat-bulk._tcp` (all in `bitchat/Info.plist`), keychain service `chat.bitchat.nostr`, and associated domains `applinks:bitchat.free` in `bitchat/bitchat.entitlements`.

## Transports and network touchpoints

```mermaid
flowchart LR
    App[BitChat app]
    App --> BLE[Bluetooth LE mesh]
    App --> WiFi[P2P Wi-Fi bulk transfer<br/>Bonjour _bitchat-bulk._tcp]
    App --> UWB[Ultra Wideband ranging<br/>opt-in, default off]
    App --> LoRa[BLE-attached LoRa bridge<br/>Meshtastic / RNode]
    App --> Gate{NetworkActivationService}
    Gate --> Tor[Embedded Arti Tor<br/>on by default]
    Gate --> Nostr[Nostr relays]
    App --> Push[Push gateway<br/>bitchat-push.fly.dev]
    App --> Blossom[Blossom media servers]
    App --> Dir[Relay directory CSV<br/>raw.githubusercontent.com]
    App --> Cashu[Cashu mints and redeem link]
```

| Touchpoint | Evidence |
|---|---|
| Default Nostr relays: `relay.damus.io`, `nos.lol`, `relay.primal.net`, `offchain.pub` | `bitchat/Nostr/NostrRelayManager.swift:61-64` |
| Geo relay directory, fetched from GitHub raw; 343 relays bundled | `bitchat/Nostr/GeoRelayDirectory.swift:74`, `relays/online_relays_gps.csv` |
| Push gateway `https://bitchat-push.fly.dev` | `bitchat/Services/Push/PushNotificationExtensionBridge.swift:40` |
| Blossom media servers (primal, nostr.download, ditto, yakihonne, data.haus) | `bitchat/Services/BlossomMediaService.swift:111-119` |
| Cashu redeem link | `bitchat/Views/Components/PaymentChipView.swift:56` |
| Embedded Tor runtime, vendored as a prebuilt xcframework | `localPackages/Arti`, `docs/ARTI-BINARY-PROVENANCE.md` |

`NetworkActivationService` (`bitchat/Services/NetworkActivationService.swift`) is the coordinator for Tor and Nostr relays. Its own comment gives the policy: start is permitted when location permission is granted or a mutual favorite exists, and the device has a network path; "BLE mesh is entirely independent of this gate." Forcing `activationAllowed` to false is therefore a clean single point for Tor and relays. Whether push registration, Blossom, the directory fetch and Cashu all sit behind the same gate was **not verified**; each needs its own check.

## Announce verification and the roster hook

- `handleAnnounce` returns early unless the handler result `isVerified` (`bitchat/Services/BLE/BLEService+AnnounceAndRebind.swift:7-11`).
- `BLEAnnounceHandler` verifies the packet signature against the announced signing key and pins the signing key per peer, trust on first use (`bitchat/Services/BLE/BLEAnnounceHandler.swift`).
- Handshake, encrypted, ping and pong frames are deliberately unsigned to save 64 bytes of MTU (`BLEService+LinkEventsAndReception.swift:249-250`).
- Packet type values are in `localPackages/BitFoundation/Sources/BitFoundation/MessageType.swift`: announce `0x01`, message `0x02`, leave `0x03`, noiseHandshake `0x10`, noiseEncrypted `0x11`, fragment `0x20`, and others.

Consequence: per-packet signature checks cannot gate everything. The enforceable gates are the verified announce and the Noise handshake, which is how the design uses them.

## Noise

- Protocol name is built as `Noise_<pattern>_25519_ChaChaPoly_SHA256` (`bitchat/Noise/NoiseProtocol.swift:115-123`).
- `NoiseHandshakeState` accepts a `prologue` parameter that defaults to empty (`NoiseProtocol.swift:579`). Courier and prekey handshakes already pass one (`NoiseEncryptionService.swift:368-422`). Live XX sessions are constructed in `bitchat/Noise/NoiseSession.swift:79` and `:109`; whether those pass a prologue today was **not read in full**.

## Peer identity

The 8-byte sender ID is `SHA-256(noiseStaticPublicKey)[0..8]` and does not rotate. `docs/PEER-ID-ROTATION.md` describes a rotation scheme whose derivations and wire format exist in code, with the explicit note that nothing emits or consumes it in the shipping mesh. A roster must pin full keys, and should not depend on the short ID.

## Transport constants worth carrying into the Linux node

From `bitchat/Services/TransportConfig.swift`: fragment size 469 bytes, default TTL 7, announce interval 4 s (15 to 30 s when connected), fragment lifetime 30 s, at most 6 central links. Padding block sizes are multiples of 256 up to 2048 (`BitFoundation/MessagePadding.swift:22`).

## Conformance oracle

`docs/wire-format-test-vectors.json` describes itself as "Cross-platform wire-format golden vectors for BitChat (iOS / Android / Rust)". It covers three binary-protocol frames (v1 public, v1 directed signed, v2 routed signed), announce payloads, fragmentation, padding, peer ID derivation, Noise payloads, private messages, peer capabilities and file packets. `docs/courier-test-vectors.json` covers courier mail. These let a Linux implementation be checked without a radio.

## Build system

- `README.md` documents two routes: Xcode with `Configs/Local.xcconfig`, and `just` recipes that drive `xcodebuild` on the macOS scheme.
- `Package.swift` exists, but its own comment says "the SwiftPM build only runs tests", and it excludes `Info.plist`, the entitlements and the asset catalogs.
- The app has two extensions (notification service, share) and links a prebuilt Tor static library.

## References

- Repository: https://github.com/permissionlesstech/bitchat
- Whitepaper: https://github.com/permissionlesstech/bitchat/blob/main/WHITEPAPER.md
- BLE architecture: https://github.com/permissionlesstech/bitchat/blob/main/docs/BLE-ARCHITECTURE-V3.md
- Service UUID analysis: https://github.com/permissionlesstech/bitchat/blob/main/docs/SERVICE-UUID-DETECTABILITY.md
- Peer ID rotation draft: https://github.com/permissionlesstech/bitchat/blob/main/docs/PEER-ID-ROTATION.md
- Tri-band radio: https://github.com/permissionlesstech/bitchat/blob/main/docs/TRI-BAND-RADIO.md
- Wire vectors: https://github.com/permissionlesstech/bitchat/blob/main/docs/wire-format-test-vectors.json
