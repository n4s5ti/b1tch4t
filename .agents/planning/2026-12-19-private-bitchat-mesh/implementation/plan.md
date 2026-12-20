# Implementation Plan: Private BitChat Mesh

Design: `../design/detailed-design.md`. Research: `../research/`. Requirements record: `../idea-honing.md`.

## Checklist

- [ ] Step 1: Wire-format codec that passes the upstream golden vectors
- [ ] Step 2: Linux radio that hears a stock iPhone's announces
- [ ] Step 3: Two-way private message between Linux and a stock iPhone
- [ ] Step 4: Private-profile fork installed on both iPhones
- [ ] Step 5: Linux node on the private profile with multi-hop relay
- [ ] Step 6: Signed roster and enforcement on Linux
- [ ] Step 7: Roster enforcement and Noise prologue in the iOS fork
- [ ] Step 8: Local API and MCP bridge with signed mesh events
- [ ] Step 9: Mesh events in the graph
- [ ] Step 10: Background behaviour and the XR anchor
- [ ] Step 11: SSH over the mesh
- [ ] Step 12: Operations hardening and end-to-end wiring

## Sequencing notes

- Steps 1 to 3 need no Apple build machine. They use the App Store build of BitChat on one phone as the reference peer, on the public test bench only, so the Linux node is proven against the real app before the fork exists.
- Step 4 is the first step that depends on open questions O1 and O2 (build machine and developer account). If those are unresolved when Step 3 finishes, Steps 6 and 8 can proceed on Linux alone, using two Linux nodes.
- Each step ends in something that can be shown working.

## Steps

### Step 1: Wire-format codec that passes the upstream golden vectors

**Objective:** Create the Rust workspace for the Linux node and implement the packet codec so that it reproduces upstream's golden vectors exactly.

**Implementation guidance:** Start a Cargo workspace with a `mesh-codec` library crate and a `meshd` binary crate. Implement binary protocol framing for v1 and v2, padding, fragmentation and reassembly, the announce TLV payload, and peer ID derivation. Vendor a pinned copy of `docs/wire-format-test-vectors.json` with the upstream commit recorded beside it. Add a `meshd decode <hex>` subcommand that prints a decoded frame as JSON.

**Test requirements:** One test per vector group covered by the codec. Round-trip property tests for frames. A fuzz-style test that decoding arbitrary bytes returns an error and never panics.

**Integration:** First step. Establishes the workspace, the vector fixture and the continuous integration job that later steps extend.

**Demo:** Run the test suite and show every vector group passing. Run `meshd decode` on the announce hex from the vectors and show the nickname and both public keys printed as JSON.

### Step 2: Linux radio that hears a stock iPhone's announces

**Objective:** Bring up the Bluetooth roles on Linux and receive verified announces from the unmodified BitChat app.

**Implementation guidance:** Add a `radio` module on `bluer`: advertise a configurable service UUID, serve the characteristic, scan, connect as central and subscribe. Read the UUIDs from a profile file; for this step the profile holds upstream's values. Feed received bytes through the Step 1 codec, reassemble fragments, verify announce signatures. Add `meshd doctor`, which reports whether the adapter supports advertising and the central role together.

**Test requirements:** Unit tests for announce signature verification using the vector keys. An integration test with a mocked link that delivers fragmented announces out of order.

**Integration:** Uses the Step 1 codec unchanged. Adds the profile file that Step 5 switches to private values.

**Demo:** With the App Store BitChat app open on one iPhone, run `meshd sniff` and show the phone's announce arriving with its nickname, fingerprint and a "signature valid" line. Run `meshd doctor` and show the adapter's capabilities.

### Step 3: Two-way private message between Linux and a stock iPhone

**Objective:** Complete a Noise XX session with the app and exchange a private message in each direction.

**Implementation guidance:** Add an `identity` module that generates and stores the node's keys with restricted file permissions. Send the node's own signed announce. Add a `noise` module using the Noise XX suite the app uses. Implement the encrypted payload types needed for a private message and its delivery acknowledgement. Add `meshd send <fingerprint> <text>` and print inbound messages.

**Test requirements:** Two in-process nodes complete a handshake and exchange messages. Golden vectors for Noise payloads and private messages pass. A test that a corrupted handshake message closes the session.

**Integration:** Builds on the Step 2 radio and the Step 1 codec. Produces the session layer that every later step relies on.

**Demo:** Send a message from the Linux terminal and show it appear in the app's private chat with the node. Reply from the phone and show the text printed by `meshd`.

### Step 4: Private-profile fork installed on both iPhones

**Objective:** Build the BitChat fork with private identifiers and no internet transports, and get it running on the XR and the 16e.

**Implementation guidance:** Fork upstream and create the `private-mesh` branch. Add the mesh profile file and the `PRIVATE_MESH` compilation condition. Replace the service and characteristic UUIDs and the restoration identifiers. Set bundle, group and keychain identifiers through `Configs/Local.xcconfig`. Force network activation off and disable each remaining internet service found in the source audit. Remove the push, associated-domains and push-to-talk entitlements. Set up the build job on a hosted macOS runner and the install script on Linux. Keep signing secrets out of the repository.

**Test requirements:** Upstream's test suite passes on the branch. New unit tests assert that network activation is never allowed under the private profile. Run the egress capture test from the design.

**Integration:** Independent of the Linux code so far, and joins it in Step 5 through the shared profile values.

**Demo:** With the fork on both phones, send a private message from the 16e to the XR over Bluetooth with Wi-Fi and cellular off. Show a third device running the stock app listing neither phone. Show the traffic capture with no connections from the fork.

### Step 5: Linux node on the private profile with multi-hop relay

**Objective:** Move the Linux node onto the private profile and make it relay between the two phones.

**Implementation guidance:** Switch the profile file to the private UUIDs. Add the `relay` module: TTL decrement, duplicate suppression, fragment forwarding, and forwarding of directed traffic. Honour the upstream limits recorded in the source audit.

**Test requirements:** Simulated three-node topology in process: a message crosses the middle node once and only once. TTL exhaustion stops forwarding. Duplicates are dropped.

**Integration:** Joins the Step 4 fork and the Step 3 node on one mesh. First point where all three device classes interoperate.

**Demo:** Place the phones out of direct range of each other with the Linux node between them. Send a message from the 16e to the XR and show it delivered, with `meshd` logging one relayed packet. Then show the Linux node and each phone exchanging messages directly.

### Step 6: Signed roster and enforcement on Linux

**Objective:** Create the roster tool and make the Linux node admit only rostered devices.

**Implementation guidance:** Build `meshctl` with root key creation, device add and revoke, signing with a serial number, and export. Add the `roster` and `admission` modules to `meshd`: verify and install rosters, check every verified announce and every completed handshake against the roster, drop links on failure, and relay only for admitted senders. Add `meshd identity show` to print what enrolment needs.

**Test requirements:** The roster cases listed in the design's testing strategy. Admission tests for unlisted, revoked and key-mismatch peers. A test that with no roster installed nobody is admitted.

**Integration:** Wraps the Step 3 session path and the Step 5 relay path with admission. From this step the Linux node is closed.

**Demo:** Enrol both phones and the node, sign roster serial 1 and install it. Show normal messaging. Start a second Linux node with an unlisted identity and show it rejected, with the rejection counted in `meshd status`. Revoke one phone, install serial 2, and show that phone cut off.

### Step 7: Roster enforcement and Noise prologue in the iOS fork

**Objective:** Enforce the same roster inside the iPhone fork and add the mesh prologue to live handshakes on every node.

**Implementation guidance:** Add roster storage, verification and import by QR and by file to the fork. Check verified announces in the announce handler and the remote static key at handshake completion. Pass the mesh identifier as the prologue for live XX sessions in the fork and in `meshd`, switching both in the same release since the two must match.

**Test requirements:** Unit tests in the fork for admission, serial rollback and revocation. In-process Noise tests on both codebases that mismatched prologues fail. Repeat the Step 5 radio demo as a regression check.

**Integration:** Brings the phones to the same admission rules as the Step 6 node. After this step all three layers from the design are active everywhere.

**Demo:** Import the roster on both phones by QR. Reset the XR's identity so it presents a fresh, unlisted key, and show the 16e and the Linux node ignoring it. Enrol the new key, distribute the roster, and show the XR admitted. Then revoke it and show the 16e and the node drop it.

### Step 8: Local API and MCP bridge with signed mesh events

**Objective:** Let agents on a Linux host use the mesh through a local API and an MCP server, with structured events.

**Implementation guidance:** Add the Unix-socket API to `meshd` with the methods in the design. Implement the mesh event envelope with counter and expiry checks. Build `mesh-mcp` with the three tools. Return inbound content labelled as untrusted with its origin fingerprint.

**Test requirements:** API contract tests against a `meshd` with a mocked radio. Event tests for counter reuse and expiry. A permissions test that a user outside the socket group is refused.

**Integration:** Sits on the closed mesh from Steps 6 and 7. Provides the interface that Steps 9 and 11 consume.

**Demo:** From an agent session, call `mesh_peers`, then `mesh_send` a `status.request` event to a second node, and show `mesh_receive` returning the reply. Send a plain text message from the phone and show the agent receiving it marked untrusted.

### Step 9: Mesh events in the graph

**Objective:** Record inbound mesh traffic in the graph with provenance.

**Implementation guidance:** Build the ingester as a subscriber to the local API. Write one node per message or event with the transport, trust marker, origin fingerprint and receive time, linked to the goal identifier when the event carries one. Make writes idempotent on the event identifier.

**Test requirements:** Ingest the same event twice and assert one node. Assert that message bodies are stored as data fields and that no field is derived from model output.

**Integration:** Consumes the Step 8 event stream. Connects the mesh to the oracle's context without giving the oracle a direct radio interface.

**Demo:** Send three events from the phone and from another node. Run a graph query that returns them in order with their origin fingerprints and the untrusted marker.

### Step 10: Background behaviour and the XR anchor

**Objective:** Establish what works with the phones backgrounded and set up the XR as a fixed anchor.

**Implementation guidance:** Confirm continuous advertising on Linux nodes. Run the radio matrix from the design on both phones, foreground and background, and record results in the repository. Fix what the matrix exposes in the fork's background handling. Configure the XR for anchor use: powered, app foregrounded, auto-lock behaviour documented.

**Test requirements:** The completed matrix is the test artefact. Add automated checks where a behaviour can be asserted from the Linux side, such as reconnect time after the phone screen locks.

**Integration:** Hardens the links built in Steps 4 to 7 under real usage conditions.

**Demo:** With the 16e locked in a pocket, send it a message from an agent and show delivery and the reply. Show the recorded matrix. Show the XR anchor reconnecting on its own after the Linux node restarts.

### Step 11: SSH over the mesh

**Objective:** Run an SSH session across a Noise session through a stream shim.

**Implementation guidance:** Add `stream.open` to the local API and build `meshpipe` with sequence numbers, cumulative acknowledgement, a bounded window and retransmission, keeping segments under one fragment. Restrict the server side to an allow-list of services, starting with the local `sshd`. Document a direct one-hop alternative with blessh between two Linux machines as the fallback when the mesh daemon is down.

**Test requirements:** The loss, reorder and duplication test from the design. A test that a non-allow-listed service is refused. A throughput measurement recorded for one hop and for two hops.

**Integration:** Uses the Step 8 API and the closed mesh. SSH keeps its own authentication.

**Demo:** Run `ssh -o ProxyCommand='meshpipe connect da3mon' da3mon uptime` from a second Linux node with its network interfaces down, and show the output. Show the measured throughput.

### Step 12: Operations hardening and end-to-end wiring

**Objective:** Make the mesh survive restarts, key events and upstream updates, and confirm the whole path works together.

**Implementation guidance:** Add service units with a dedicated user and restricted permissions. Write runbooks for enrolling a device, revoking a device, rotating the root key and rebasing the fork on upstream. Add a roster-expiry warning to `status` and to the phones. Run the day-long soak test. Carry roster updates over the mesh as a signed blob so offline nodes converge.

**Test requirements:** Restart tests for each service. A rehearsal of each runbook. The soak test report.

**Integration:** Wires every earlier step into one operated system, with nothing left running by hand.

**Demo:** Reboot a Linux node and show it rejoin the mesh and deliver the next agent message without intervention. From the phone, message an agent, show the event in the graph, and open an SSH session over the mesh, in one sitting. Revoke a device and show every node drop it after one roster refresh.
