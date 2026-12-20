# Task: Implement Announce and Fragmentation

## Description
Implement the announce payload codec and packet fragmentation with reassembly, matching upstream's golden vectors. Announces are how nodes learn each other's keys, and almost every signed announce is larger than a small link MTU, so the two are needed together before any radio work.

## Background
An announce payload is a sequence of type-length-value fields. The vectors show nickname (`0x01`), Noise static public key (`0x02`, 32 bytes), Ed25519 signing public key (`0x03`, 32 bytes), direct neighbour IDs (`0x04`, 8 bytes each), capabilities (`0x05`, minimal little-endian) and bridge geohash (`0x06`). Admission in this project is decided on the keys an announce carries, so parsing must be strict about the key fields.

Packets larger than the link MTU are split into fragments of 469 bytes by default, each carried in a frame of type `0x20`, and reassembled by the receiver. Upstream drops an incomplete set after 30 seconds. The `fragmentation` vector group gives an inner frame, a fragment ID, a chunk size and the expected fragment payloads.

## Reference Documentation
**Required:**
- Design: .agents/planning/2026-12-19-private-bitchat-mesh/design/detailed-design.md

**Additional References (if relevant to this task):**
- .agents/planning/2026-12-19-private-bitchat-mesh/research/bitchat-source-audit.md (transport constants and announce verification)

**Note:** You MUST read the detailed design document before beginning implementation. Read additional references as needed for context.

## Technical Requirements
1. Define an `Announcement` type with nickname, Noise public key, signing public key, optional direct neighbours, optional capabilities and optional bridge geohash.
2. Implement announce encode and decode. Decoding MUST fail if either public key is missing or is not exactly 32 bytes, because admission depends on those keys being well formed.
3. Skip unknown TLV types on decode so newer upstream fields do not break parsing, and reject a field whose declared length runs past the end of the payload.
4. Implement capability encoding and decoding against the `peerCapabilities` vector group.
5. Implement `fragment(frame, chunk_size, fragment_id)` producing fragment frames, and a `Reassembler` that accepts fragments in any order and yields the original frame.
6. Bound the reassembler: a maximum number of concurrent sets, a maximum total size per set, and expiry of incomplete sets after a configurable lifetime that defaults to 30 seconds. These bounds MUST exist because fragments arrive from unauthenticated radios and unbounded buffering is a memory exhaustion path.
7. Take the clock as a parameter so expiry is testable without sleeping.

## Dependencies
- Task 02 (frame codec and error types)
- Fixture loader from Task 01

## Implementation Approach
1. Implement the announce codec against the two announce vectors.
2. Implement capabilities against their vectors.
3. Implement fragmentation against the fragmentation vector, then the reassembler with its bounds.
4. Add out-of-order, duplicate, expiry and limit tests.

## Acceptance Criteria

1. **Announce Vectors Match**
   - Given the `minimal` and `full_with_neighbors_capabilities_bridge` announce vectors
   - When each is decoded and re-encoded
   - Then the fields equal the vector's fields and the bytes equal `encodedHex`

2. **Malformed Keys Are Rejected**
   - Given an announce payload with a missing or wrong-length public key
   - When it is decoded
   - Then a typed error is returned

3. **Unknown Fields Are Tolerated**
   - Given an announce payload with an extra TLV of an unknown type
   - When it is decoded
   - Then the known fields decode correctly and no error is returned

4. **Fragmentation Vector Matches**
   - Given the inner frame, fragment ID and chunk size in the `fragmentation` vector
   - When the frame is fragmented
   - Then the fragment payloads equal `fragmentPayloadsHex`

5. **Reassembly in Any Order**
   - Given the fragments of a frame delivered shuffled and with duplicates
   - When they are fed to the reassembler
   - Then the original frame is yielded exactly once

6. **Incomplete Sets Expire**
   - Given a fragment set missing one fragment
   - When the injected clock advances past the lifetime
   - Then the set is discarded and a later arrival of the missing fragment yields nothing

7. **Bounds Are Enforced**
   - Given more concurrent sets than the configured maximum, or a set exceeding the size cap
   - When fragments are fed to the reassembler
   - Then the excess is refused with a typed error and memory use stays within the configured bounds

8. **Unit Test Coverage**
   - Given the announce and fragmentation code
   - When the test suite runs
   - Then each criterion above has at least one test

## Metadata
- **Complexity**: Medium
- **Labels**: Rust, Codec, TLV, Fragmentation, Robustness
- **Required Skills**: Rust, binary parsing, resource-bounded design, unit testing
