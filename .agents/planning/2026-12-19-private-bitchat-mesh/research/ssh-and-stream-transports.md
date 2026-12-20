# Research: SSH and Stream Transports over Bluetooth

Web sources read on 2026-12-19. Star counts come from cached page copies of differing ages. Protocol statements marked "general knowledge" were not re-checked against a source that day.

## Summary

- SSH needs a reliable ordered byte stream, not TCP/IP specifically (general knowledge). OpenSSH's `ProxyCommand` can carry it over any such stream.
- There is no widely adopted SSH-over-Bluetooth project. The useful ones are small.
- BitChat's message layer has no stream. Carrying SSH across the mesh needs a shim that adds ordering, acknowledgement and a window.

## Ways to get a shell over Bluetooth

| Route | Radio | How | Notes |
|---|---|---|---|
| Bluetooth PAN | Classic only | BNEP gives an Ethernet-like interface, then plain `ssh` | General knowledge. Not available on BLE, so not on iPhone. |
| RFCOMM serial | Classic only | A getty gives a login with no SSH; or SSH through `ProxyCommand` | General knowledge. |
| blessh (BSD-2; 0 stars on a copy dated 2026-11-02; v0.3.2 released 29 November) | BLE | Runs the system `ssh` and `sshd` over BLE with `ProxyCommand blessh proxy <host>` | The BLE link is unpaired and unencrypted and SSH carries the security. Linux, macOS, Android; no iOS client. |
| bletun (Go; 60 stars on a copy dated 2026-10-28) | BLE | `ProxyCommand bletun` | Device side targets a Pi Zero 2 W with BlueZ. |
| ble-serial (MIT; 388 stars on a copy dated 2026-09-30) | BLE | Bridges a BLE device to a virtual serial port or a raw TCP socket | General-purpose bridge. |
| Reticulum + rnsh (7.9k stars) | Many, BLE through a third-party interface | rnsh is a shell over Reticulum, authorised by identity hash | Not SSH. Custom licence. BLE is not a built-in interface; `ble-reticulum` adds one. |

## BitChat as a carrier

From the whitepaper (stored copy dated 2026-10-17):

- Directed traffic is relayed with TTL minus one and can be source-routed when a path is confirmed in both directions; it falls back to flooding when the route fails.
- Packets above the link MTU are split into fragments of about 469 bytes, with a 30 s reassembly timeout.
- Acknowledgement and retransmission happen at the outbox and courier layers; there is no per-packet retransmit and no ordered stream.

```mermaid
sequenceDiagram
    participant S as ssh client
    participant A as meshpipe (local)
    participant M as mesh (Noise session)
    participant B as meshpipe (remote)
    participant D as sshd
    S->>A: bytes on stdin
    A->>M: segment seq=n, under one fragment
    M->>B: delivered, possibly out of order
    B->>D: in-order bytes
    B-->>A: ack up to n
    Note over A,B: Retransmit on timeout, bounded window
```

## Throughput

Nordic's documentation, as read earlier, gives 192 to 256 kbps for GATT notifications at the minimum MTU in a clean environment on Android, and upstream's tri-band document lists roughly 20 to 50 KB/s for its BLE mesh. Both are single-hop figures. No measurement of a multi-hop BitChat path was found. An interactive shell needs far less than either.

## Reading

- One hop between two Linux machines: use blessh or an equivalent direct L2CAP path. It needs no mesh and no shim.
- Across the mesh, or to stay inside the roster's trust boundary: the stream shim.
- If phone compatibility did not matter, Reticulum with rnsh would already provide routing and a shell. It matters here, so it is recorded as the alternative.

## References

- blessh: https://github.com/lomalkin/blessh
- bletun: https://github.com/movsb/bletun
- ble-serial: https://github.com/Jakeler/ble-serial
- Reticulum: https://github.com/markqvist/Reticulum
- BitChat whitepaper: https://github.com/permissionlesstech/bitchat/blob/main/WHITEPAPER.md
- Tri-band radio: https://github.com/permissionlesstech/bitchat/blob/main/docs/TRI-BAND-RADIO.md
