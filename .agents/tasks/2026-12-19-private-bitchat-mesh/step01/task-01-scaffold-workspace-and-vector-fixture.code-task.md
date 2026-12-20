# Task: Scaffold Workspace and Vector Fixture

## Description
Create the Rust workspace for the Linux mesh node and bring upstream BitChat's wire-format golden vectors into it as a pinned test fixture with a typed loader. Every later codec task tests against this fixture, so it has to exist first and it has to be traceable to an exact upstream commit.

## Background
The Linux node (`meshd`) must interoperate with a fork of the BitChat iOS app. Upstream publishes `docs/wire-format-test-vectors.json`, described in the file as cross-platform golden vectors for iOS, Android and Rust. Passing those vectors is requirement NFR-2 in the design and is the only way to check the codec without a radio. The vectors were audited at upstream commit `465d963812bfa5b2ca6048054c06b1453ec6e45c` and are byte-identical in this fork at `b0229c2`, under `docs/wire-format-test-vectors.json`.

## Reference Documentation
**Required:**
- Design: .agents/planning/2026-12-19-private-bitchat-mesh/design/detailed-design.md

**Additional References (if relevant to this task):**
- .agents/planning/2026-12-19-private-bitchat-mesh/research/bitchat-source-audit.md (section "Conformance oracle" for what the vectors cover)

**Note:** You MUST read the detailed design document before beginning implementation. Read additional references as needed for context.

## Technical Requirements
1. Create a Cargo workspace with a library crate `mesh-codec` and a binary crate `meshd` that depends on it.
2. Vendor `wire-format-test-vectors.json` under `mesh-codec/tests/fixtures/` together with a `SOURCE.md` recording the upstream repository URL, the commit hash and the retrieval date.
3. Implement a typed fixture loader in the test support code that deserialises every top-level group in the file and fails loudly on an unknown or missing group.
4. Check `schemaVersion` and fail the loader if it is not the version the loader was written for.
5. Add a continuous integration job that runs formatting, lints and tests for the workspace.
6. Add a `README.md` at the workspace root stating what the crates are and how to run the tests.

## Dependencies
- Rust stable toolchain and Cargo
- `serde` and `serde_json` for the fixture loader
- `hex` for decoding fixture values
- Upstream vectors file at the commit named above (public domain, Unlicense)

## Implementation Approach
1. Initialise the workspace and the two crates with a shared lint configuration.
2. Copy the vectors file from the pinned upstream commit and write `SOURCE.md` beside it.
3. Define one struct per vector group and a loader that returns them all.
4. Wire the continuous integration job and confirm it fails when a test fails.

## Acceptance Criteria

1. **Workspace Builds**
   - Given a clean checkout
   - When `cargo build --workspace` is run
   - Then both crates compile with no warnings under the configured lints

2. **Fixture Is Traceable**
   - Given the vendored vectors file
   - When `SOURCE.md` is read
   - Then it names the upstream repository, the exact commit hash and the retrieval date

3. **Loader Covers Every Group**
   - Given the vendored vectors file
   - When the fixture loader runs
   - Then every top-level group in the file is deserialised into a typed value

4. **Loader Rejects Drift**
   - Given a vectors file with an unexpected `schemaVersion` or an unknown top-level group
   - When the fixture loader runs
   - Then it returns an error that names the offending key

5. **Continuous Integration Gate**
   - Given a commit that breaks a test
   - When the continuous integration job runs
   - Then the job fails

6. **Unit Test Coverage**
   - Given the fixture loader
   - When the test suite runs
   - Then there are tests for a successful load, a wrong schema version and an unknown group

## Metadata
- **Complexity**: Low
- **Labels**: Rust, Workspace, Test Fixtures, Continuous Integration
- **Required Skills**: Rust, Cargo workspaces, serde, CI configuration
