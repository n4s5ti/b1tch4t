# Task: Add Decode Command

## Description
Add a `meshd decode` subcommand that takes a hex-encoded frame and prints its decoded contents as JSON, decoding the inner payload when it is an announce. This wires the codec into the binary so the step ends with something runnable, and it becomes the tool used to inspect captures during the radio steps that follow.

## Background
Step 1 of the plan must end in a demonstration: decoding the announce from the golden vectors and showing the nickname and both public keys. Later steps capture real frames from an iPhone, and reading those by eye is slow. A decode command gives a quick, scriptable view. It has no radio or key material, so it is safe to run anywhere.

## Reference Documentation
**Required:**
- Design: .agents/planning/2026-12-19-private-bitchat-mesh/design/detailed-design.md

**Additional References (if relevant to this task):**
- .agents/planning/2026-12-19-private-bitchat-mesh/implementation/plan.md (Step 1 demo requirements)

**Note:** You MUST read the detailed design document before beginning implementation. Read additional references as needed for context.

## Technical Requirements
1. Add a command-line interface to the `meshd` binary with a `decode` subcommand.
2. Accept the hex input as an argument or on standard input when the argument is `-`, ignoring surrounding whitespace.
3. Accept either a padded or an unpadded frame.
4. Print one JSON object containing version, message type name and numeric value, TTL, timestamp, flags, sender ID, recipient ID and route when present, payload length, whether a signature is present, and the payload as hex.
5. When the frame type is announce, add a decoded `announcement` object with the nickname, both public keys as hex, the derived fingerprint, and any neighbours, capabilities and geohash.
6. Add a `--payload announce` option that decodes a bare announce payload, since the golden vectors provide announce payloads without an enclosing frame.
7. Exit with a non-zero status and a one-line error on standard error for invalid hex or an undecodable frame.
8. Add `--version` output that includes the pinned vector commit, so a capture can be tied to the codec that read it.

## Dependencies
- Tasks 02 and 03 (frame, announce and fragmentation codecs)
- `clap` for argument parsing
- `serde_json` for output
- `assert_cmd` or an equivalent for command-line tests

## Implementation Approach
1. Add the command-line parser and the `decode` subcommand.
2. Map codec types to a serialisable output structure kept separate from the wire types.
3. Add command-line tests that run the built binary against vector hex.
4. Document the command in the workspace README with the Step 1 demo invocation.

## Acceptance Criteria

1. **Frame Decodes to JSON**
   - Given the `unpaddedHex` of the `v1_public_message` vector
   - When `meshd decode <hex>` is run
   - Then the output is valid JSON whose TTL, type, sender ID and payload equal the vector's values

2. **Padded Input Is Accepted**
   - Given the `paddedHex` of the same vector
   - When `meshd decode <hex>` is run
   - Then the output equals the output for the unpadded input

3. **Announce Payload Is Shown**
   - Given the `encodedHex` of the `minimal` announce vector
   - When `meshd decode --payload announce <hex>` is run
   - Then the output shows the nickname `alice`, both public keys and a fingerprint equal to the SHA-256 of the Noise public key

4. **Standard Input Works**
   - Given vector hex piped to the command with trailing whitespace
   - When `meshd decode -` is run
   - Then the output equals the output for the same hex passed as an argument

5. **Errors Are Clean**
   - Given input that is not valid hex, or valid hex that is not a frame
   - When the command is run
   - Then it exits non-zero with a single-line message on standard error and nothing on standard output

6. **Version Names the Vectors**
   - Given the built binary
   - When `meshd --version` is run
   - Then the output includes the upstream vector commit hash recorded in the fixture's `SOURCE.md`

7. **Unit Test Coverage**
   - Given the decode command
   - When the test suite runs
   - Then command-line tests cover each criterion above

## Metadata
- **Complexity**: Low
- **Labels**: Rust, CLI, Tooling, Developer Experience
- **Required Skills**: Rust, clap, serde, command-line testing
