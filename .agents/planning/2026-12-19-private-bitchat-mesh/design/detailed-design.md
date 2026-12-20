# Detailed Design: Private BitChat Mesh

Status: draft for review, 2026-12-19. Written to stand alone.

## Overview

This project builds a closed Bluetooth LE mesh across one person's devices: two iPhones and several Linux hosts. It reuses the BitChat protocol and a fork of the BitChat iOS app, and adds three things BitChat does not have: a private network identity, a signed device roster that admits only listed devices, and a Linux node that agents can use.

The mesh is for small, authenticated messages between a person and their agents, and between agents, when there is no internet or when the internet path is not trusted. It also carries a byte stream for emergency shell access. It feeds an agent orchestrator ("the oracle") and a single context graph (gr4ph0s).

Three layers keep the mesh private:

| Layer | Mechanism | What it stops |
|---|---|---|
| L0, discovery | Private service and characteristic UUIDs | Stock BitChat devices never see or connect to these nodes |
| L1, session | A mesh identifier mixed into the Noise handshake prologue | A device that copied the UUIDs still cannot complete a session |
| L2, admission | A roster of device keys signed by an offline root key | A device with the right build but an unlisted key gets no session and no relay |

L0 is obscurity and L1 is domain separation. Neither is the security boundary. L2 is.

### Goals

- G1. Phones and Linux nodes exchange end-to-end encrypted messages over Bluetooth with no internet.
- G2. Only devices on the signed roster participate, in any role.
- G3. The iPhone build makes no internet connections.
- G4. Agents on Linux hosts send and receive through a local interface.
- G5. Mesh events land in the graph with provenance, marked untrusted.
- G6. An SSH session can run across the mesh.

### Non-goals

- Interoperating with the public BitChat network.
- Hiding that a radio is transmitting. The private UUID is visible to any scanner.
- Bulk data transfer. Bulk content moves over the tailnet.
- The in-person agent key-exchange concept discussed separately.
- Android.

## Detailed Requirements

Consolidated from `idea-honing.md`. "Stated" means Michael said it. "Proposed" means it is a design assumption awaiting his confirmation, with the open question it depends on.

### Functional

| ID | Requirement | Basis |
|---|---|---|
| FR-1 | The iPhone app remains a Swift fork of BitChat. | Stated (Q6) |
| FR-2 | The fork uses private Bluetooth identifiers and is off the public BitChat network before any roster check. | Stated (Q6) |
| FR-3 | The mesh is closed: nodes do not relay for, accept sessions from, or store data for devices outside the roster. | Stated (Q3) |
| FR-4 | Admission follows a Tailscale-style model: a list of his device keys decides who is on the mesh. | Stated (Q2) |
| FR-5 | The phones remain usable as ordinary chat clients on the mesh, so he can message his agents from the app. | Stated (Q2) |
| FR-6 | Target phones are an iPhone XR and an iPhone 16e. | Stated (Q4, Q5) |
| FR-7 | Linux hosts join the mesh as full nodes. | Stated (Q1, Q8) |
| FR-8 | Agents send and receive over the mesh, agent to agent. | Stated (Q1) |
| FR-9 | The mesh integrates with the oracle and the single graph. | Stated (Q8) |
| FR-10 | An SSH session can be carried over the mesh through a shim. | Stated (Q7) |
| FR-11 | The fork has all internet transports disabled at compile time. | Proposed (O3) |
| FR-12 | The roster is signed by one offline root key, carries a serial number, and can revoke a device. | Proposed (O8) |
| FR-13 | Linux nodes run the peripheral role and advertise continuously, so a backgrounded iPhone can reach them. | Proposed, from research |
| FR-14 | Roster updates reach devices over the tailnet, over the mesh, and by QR or file import on the phones. | Proposed (O8) |
| FR-15 | The mesh path works with the tailnet unreachable. | Proposed (O4) |

### Non-functional

| ID | Requirement | Basis |
|---|---|---|
| NFR-1 | Fail closed. An unknown key, an invalid roster or an unverifiable announce results in no session and no relay. | Proposed |
| NFR-2 | The Linux codec passes the upstream wire-format golden vectors. | Proposed |
| NFR-3 | No secret key material is written to logs, the graph or the local API. | Proposed |
| NFR-4 | The fork stays rebasable on upstream: changes are confined to a small set of files behind one build flag. | Proposed |
| NFR-5 | A lost or compromised device is cut off within one roster refresh on every node in range. | Proposed |
| NFR-6 | Every claim about iOS background behaviour is checked on both phones before it is relied on. | Proposed |

### Assumptions that need confirmation

1. No local Apple silicon Mac; builds run on a hosted macOS runner (O1).
2. A paid Apple Developer account is used (O2).
3. The XR stays on iOS (O6).
4. Push-to-talk voice is out of the first release (O10).

## Architecture Overview

```mermaid
flowchart TB
    subgraph Phones
        XR[iPhone XR<br/>fork, foreground anchor]
        E16[iPhone 16e<br/>fork, daily phone]
    end
    subgraph Linux host
        MD[meshd<br/>radio, codec, Noise, admission, relay]
        MCP[mesh-mcp<br/>send, receive, peers]
        PIPE[meshpipe<br/>stream shim]
        ING[graph ingester]
    end
    ROOT[meshctl + offline root key]
    GRAPH[(gr4ph0s)]
    AG[Agents / oracle]
    SSHD[sshd]

    XR <-->|BLE, private UUIDs, Noise XX| MD
    E16 <-->|BLE, private UUIDs, Noise XX| MD
    XR <-->|BLE| E16
    MD --- MCP
    MD --- PIPE
    MD --- ING
    MCP --> AG
    ING --> GRAPH
    GRAPH --> AG
    PIPE --> SSHD
    ROOT -. signed roster .-> MD
    ROOT -. signed roster, QR or file .-> XR
    ROOT -. signed roster, QR or file .-> E16
```

### Admission sequence

```mermaid
sequenceDiagram
    participant A as Node A
    participant B as Node B
    A->>B: Connect on private service UUID (L0)
    B->>A: Signed announce: nickname, Noise key, signing key
    A->>A: Verify signature
    A->>A: Look up Noise key fingerprint and signing key in roster (L2)
    alt not on roster, or revoked
        A--xB: Drop link, record rejection, no relay
    else on roster
        A->>B: Noise XX handshake with mesh prologue (L1)
        B->>A: Handshake reply
        A->>A: Confirm remote static key equals the rostered key
        Note over A,B: Session established, messages and relay allowed
    end
```

Both sides run the same checks. A node relays a packet only when its sender has a verified, rostered announce on record.

### Event flow into the graph

```mermaid
flowchart LR
    RX[Decrypted message in meshd] --> ENV{Parses as MeshEvent?}
    ENV -- yes --> VAL[Validate counter and expiry]
    ENV -- no --> TXT[Plain chat text]
    VAL --> OUT[Local API event stream]
    TXT --> OUT
    OUT --> ING[Ingester]
    ING --> N[("Graph node: trust=untrusted<br/>origin fingerprint, transport=mesh")]
```

## Components and Interfaces

### C1. Mesh profile

One set of constants shared by every node.

- `service_uuid`, `characteristic_uuid`: generated once with a UUID generator, private to this mesh.
- `mesh_id`: a short ASCII label, used as the Noise prologue.
- `root_public_key`: Ed25519 public key that signs rosters.

On iOS these are compile-time constants in a single new file. On Linux they are fields in the `meshd` configuration file.

### C2. iOS fork (branch `private-mesh`)

A fork of `permissionlesstech/bitchat` with changes confined to a small surface, all behind a `PRIVATE_MESH` compilation condition so upstream merges stay mechanical.

| Change | Where (paths in this fork at commit `b0229c2`) |
|---|---|
| Replace the two service UUID constants and the characteristic UUID with profile values | `bitchat/Services/BLE/BLEService.swift:18-22` |
| Rename the two restoration identifiers | `BLEService.swift:24-25` |
| Bundle ID, app group, keychain groups, team | `Configs/Local.xcconfig` (mechanism already exists upstream) |
| Force network activation off | `bitchat/Services/NetworkActivationService.swift` |
| Disable push registration, Blossom, relay-directory fetch, Cashu network calls | Their respective services; each verified by the egress test |
| Remove `aps-environment`, associated domains and push-to-talk entitlements | `bitchat/bitchat.entitlements` |
| Rename the Bonjour service, or disable Wi-Fi bulk transfer | `bitchat/Info.plist`, tri-band settings |
| Roster check on verified announces | `bitchat/Services/BLE/BLEAnnounceHandler.swift` |
| Roster check on the remote static key at handshake completion | `bitchat/Noise/NoiseSession.swift`, session manager |
| Pass the mesh prologue into live XX handshakes | `bitchat/Noise/NoiseSession.swift:79,109` |
| Roster storage, verification and import (QR and file) | New files |

Interface added inside the app:

```swift
protocol MeshRoster {
    func isAdmitted(noisePublicKey: Data, signingPublicKey: Data) -> Bool
    func install(_ signedRoster: Data) throws   // verifies signature and serial
    var serial: UInt64 { get }
}
```

### C3. Linux node `meshd` (Rust)

A daemon, one per host, built on `bluer`.

| Module | Responsibility |
|---|---|
| `radio` | Advertise the service UUID, serve the GATT characteristic, scan and connect as central, manage up to the upstream link limits |
| `codec` | Binary protocol v1 and v2 framing, padding, fragmentation and reassembly, announce TLV, peer ID derivation |
| `identity` | Generate and store the node's Curve25519 and Ed25519 keys with file permissions restricted to the service user |
| `noise` | `Noise_XX_25519_ChaChaPoly_SHA256` sessions with the mesh prologue |
| `admission` | Announce signature verification and roster lookup; link drop on failure |
| `relay` | TTL decrement, duplicate suppression, forward only for admitted senders |
| `roster` | Load, verify, persist and hot-reload the signed roster |
| `api` | Local API over a Unix domain socket |

Local API, newline-delimited JSON over `/run/meshd/meshd.sock`, socket mode `0660` and a dedicated group:

| Method | Request | Response |
|---|---|---|
| `peers` | none | list of `{fingerprint, name, role, connected, last_seen}` |
| `send` | `{to: fingerprint, body: string}` | `{id, queued: bool}` |
| `subscribe` | none | stream of `{id, from, received_at, body, event?}` |
| `roster.install` | `{signed_roster: base64}` | `{serial}` or error |
| `status` | none | adapter state, roster serial, link count, rejection counters |
| `stream.open` | `{to: fingerprint, service: string}` | stream handle for `meshpipe` |

### C4. Roster tool `meshctl`

Offline command-line tool that holds the root key.

- `meshctl root init` creates the root key pair.
- `meshctl device add --name --role --noise-key --signing-key` adds an entry.
- `meshctl device revoke <name>` marks it revoked.
- `meshctl roster sign` increments the serial and writes the signed roster.
- `meshctl roster export --qr` renders it for phone import.

### C5. Agent bridge `mesh-mcp`

An MCP server over the local API with three tools: `mesh_send`, `mesh_receive`, `mesh_peers`. It never exposes key material. Inbound text is returned labelled with its origin fingerprint and the marker that it is untrusted input.

### C6. Graph ingester

Subscribes to the local API and writes one node per inbound message or event to the graph with `transport = mesh`, `trust = untrusted`, the origin fingerprint and the receive time. It writes nothing derived by a model.

### C7. Stream shim `meshpipe`

Gives OpenSSH a byte stream across a Noise session.

- Client side runs as `ProxyCommand meshpipe connect <name>`.
- Server side is spawned by `meshd` for an allowed `service` and connects to the local `sshd`.
- Segments carry a sequence number and stay under one fragment. The receiver delivers in order and acknowledges cumulatively. The sender keeps a bounded window and retransmits on timeout.
- SSH authentication is unchanged; the shim adds no trust of its own.

### C8. Build and install pipeline

- A hosted macOS runner builds and signs the `private-mesh` branch and uploads the `.ipa` as a private artifact.
- An install script on the Linux host installs the artifact on a connected phone over USB.
- Signing material is stored as encrypted secrets on the runner. It never enters the repository.

## Data Models

### Mesh profile

```json
{
  "mesh_id": "example-mesh-v1",
  "service_uuid": "00000000-0000-4000-8000-000000000001",
  "characteristic_uuid": "00000000-0000-4000-8000-000000000002",
  "root_public_key": "<64 hex chars>"
}
```

Values shown are placeholders. Real values are generated at setup and are not committed to a public repository.

### Roster

Canonical JSON (keys sorted, no insignificant whitespace) with a detached Ed25519 signature over the canonical bytes.

```json
{
  "version": 1,
  "mesh_id": "example-mesh-v1",
  "serial": 7,
  "issued_at": "2026-12-19T00:00:00Z",
  "expires_at": "2027-03-19T00:00:00Z",
  "entries": [
    {
      "name": "phone-16e",
      "role": "phone",
      "noise_public_key": "<64 hex chars>",
      "signing_public_key": "<64 hex chars>",
      "fingerprint": "<64 hex chars, SHA-256 of noise_public_key>",
      "added_at": "2026-12-19T00:00:00Z",
      "revoked": false
    }
  ]
}
```

Rules:

- A node installs a roster only if the signature verifies under `root_public_key`, `mesh_id` matches, and `serial` is greater than the installed serial.
- An entry is admitted only if `revoked` is false and both keys match what the peer presents.
- `role` is one of `phone`, `node`, `agent`.
- Admission uses full keys. The 8-byte peer ID is never used as an identity.

### Mesh event

Carried as the body of an ordinary private message so the phone app displays it without changes. Compact JSON, kept under one fragment where possible.

```json
{
  "v": 1,
  "id": "<ulid>",
  "ts": 1797638400,
  "exp": 1797638700,
  "ctr": 42,
  "intent": "status.request",
  "goal": "<graph goal id>",
  "hash": "<sha256 of content fetched elsewhere, optional>",
  "cap": "<capability reference, optional>"
}
```

- `ctr` is a per-sender counter. A receiver rejects a value it has already seen from that sender.
- `exp` bounds replay of stored copies.
- The sender is taken from the Noise session, never from a field in the body.

### Node identity (Linux)

Stored under the service user's state directory with mode `0600`: Curve25519 static private key, Ed25519 signing private key. Public halves and the fingerprint are printable with `meshd identity show` for enrolment.

## Error Handling

| Condition | Behaviour |
|---|---|
| Announce signature invalid | Discard, count, no state change |
| Announce valid, key not on roster or revoked | Drop the link, record fingerprint in a bounded rejection log, apply reconnect backoff, never relay |
| Handshake completes with a static key that differs from the rostered key | Tear down the session and the link |
| Handshake fails (prologue mismatch or otherwise) | Close, backoff, count |
| Roster signature invalid, wrong mesh, or serial not greater | Keep the installed roster, report the reason |
| Roster past `expires_at` | Keep admitting current entries, raise a visible warning on every node and in `status`; a stale roster is a degraded state, not an outage |
| No roster installed | Admit nobody |
| Fragment set incomplete after the reassembly timeout | Discard the set |
| Duplicate packet | Drop silently |
| Bluetooth adapter missing, powered off, or lacking a needed role | `meshd` reports it in `status` and retries with backoff; `meshd doctor` explains what is missing |
| Local API client lacks group permission | Connection refused by the socket mode |
| Mesh event with reused counter or past expiry | Reject, count, do not forward to subscribers |
| Stream segment loss | Retransmit within a bounded retry budget, then close the stream with an error |
| iPhone app suspended | Linux nodes keep advertising; delivery resumes when the phone reconnects; nothing is queued off-device |
| Lost or compromised device | Revoke in `meshctl`, sign a new roster, distribute; nodes drop existing sessions with that key on install |

Logging: structured logs with fingerprints and counters. Message bodies, private keys and the roster signature key never appear.

## Testing Strategy

### Without a radio

- **Golden vectors.** The codec must reproduce every case in upstream's `docs/wire-format-test-vectors.json`: frames, announces, fragmentation, padding, peer ID derivation, Noise payloads, private messages, capabilities.
- **Round-trip properties.** Encode then decode is the identity for arbitrary valid frames; decode never panics on arbitrary bytes.
- **Roster.** Signature valid and invalid, serial rollback, wrong mesh, revoked entry, expired roster, key mismatch.
- **Noise.** Two in-process endpoints complete a handshake with matching prologues and fail with differing ones.
- **Mesh events.** Counter reuse and expiry are rejected.
- **Stream shim.** In-process pair with injected loss, reordering and duplication delivers the exact byte sequence.
- **Fork unit tests.** Upstream's suite still passes; new tests cover roster admission and the activation gate.

### With radios

A matrix run on real hardware, recorded per build:

| Pair | Foreground | Background |
|---|---|---|
| 16e and Linux node | messages both ways | phone reaches advertising node |
| XR and Linux node | messages both ways | phone reaches advertising node |
| XR and 16e | messages both ways | both directions |
| 16e to XR through a Linux node | multi-hop delivery | not required |

### Negative tests

- A stock BitChat install does not list, connect to, or exchange anything with any node.
- A fork build with an unlisted identity is rejected by both phones and by the Linux node.
- A revoked device loses its sessions after the new roster is installed.
- **Egress.** The fork runs for a fixed period on a network where all traffic is captured, and the capture shows no connections initiated by the app.

### Soak

A Linux node and the XR anchor run for a day with periodic messages; link counts, reconnects and memory are recorded.

## Appendices

### A. Technology choices

| Choice | For | Against | Decision |
|---|---|---|---|
| Fork the Swift app | Keeps the working iOS radio stack and UI; public domain | Large codebase to track; needs Apple tooling | Chosen (stated) |
| Port the app to Rust | Single language with the Linux node | Does not remove Apple build and signing requirements; no verified tooling for Swift | Rejected (stated) |
| `bluer` for Linux Bluetooth | Central and peripheral roles, advertising, official BlueZ bindings | Linux only | Chosen |
| `btleplug` | Cross-platform | Central only | Rejected |
| `snow` for Noise | Maintained implementation of the suite, supports a prologue | Interop with the app's hand-written implementation is unproven | Proposed, validated in the plan |
| Hosted macOS runner for builds | No Mac purchase; reproducible | Signing secrets live on a third party's runner; availability of the needed Xcode unverified | Proposed default |
| xtool on Linux | No Mac at all | Builds Swift packages, and this app builds from Xcode targets; SDK licence concern | Rejected for building, considered for install only |
| Local API on a Unix socket | Simple, permissioned by the filesystem | Local only | Chosen |

### B. Research findings

- The Bluetooth identity of the app is two constants in one file, and bundle identifiers already have an override mechanism. Details: `research/bitchat-source-audit.md`.
- The app has at least six internet touchpoints beyond Bluetooth. One service gates Tor and relays; the others need individual checks. Same file.
- Announces are signed and verified before use; handshake and encrypted frames are unsigned. Admission therefore attaches to the announce and the handshake.
- A backgrounded iPhone is undiscoverable to Linux, so Linux nodes must advertise. Details: `research/ios-constraints-and-build.md`.
- Xcode 27 requires Apple silicon. Same file.
- No existing Linux client can serve as the node; the closest Rust one is central-only and dormant since August 2025. Details: `research/linux-node-options.md`.
- BitChat has no ordered stream, so SSH needs a shim. Details: `research/ssh-and-stream-transports.md`.
- Mesh input is untrusted even on a closed mesh. Details: `research/stack-integration.md`.

### C. Alternative approaches considered

- **Stock app plus allow-list only on Linux.** Cheapest, but the phone stays on the public network and relays for strangers. Rejected by the closed-mesh decision.
- **Reticulum with rnsh.** Gives routing and a shell today. It has no iPhone app in this plan and uses a custom licence. Rejected because phone compatibility is a requirement.
- **Direct BLE SSH only (blessh).** Solves break-glass access between two Linux machines and nothing else. Kept as a complementary tool for one hop.
- **Rotating or derived service UUIDs.** Upstream's analysis shows iOS cannot change advertised services in the background and that rotation only helps with a pre-shared secret. A fixed private UUID is accepted, and it is not treated as a security control.
- **Noise pre-shared key mode instead of a prologue.** Stronger than a public prologue, but it changes the handshake pattern and moves further from upstream. Deferred; the roster is the security boundary.

### D. Constraints and limitations

- The private UUID is visible to any scanner in range and identifies these devices as one group.
- Relay decisions for unsigned frames rely on the sender ID, which is forgeable. A forged frame can cause wasted relays; it cannot be decrypted or accepted, because the session keys are bound to rostered static keys.
- Announces expose nicknames and public keys in the clear to anyone in range, as upstream documents.
- iOS decides when a suspended app runs. Background delivery is best effort.
- Throughput is low. The design assumes small messages.
- Several facts are unverified and are called out where they appear: free-account signing of the fork, runner availability, background scanning on the 16e, dual-role support on each Linux adapter, and whether every internet service in the app sits behind the activation gate.
