# Project Summary: Private BitChat Mesh

Prepared 2026-12-19 following the Prompt-Driven Development SOP.

## How this run differed from the SOP

The SOP is interactive and gates each phase on confirmation. This run was done in one pass at Michael's request, using decisions he had already made in conversation.

- `idea-honing.md` records only answers he gave, in his words. Ten questions are still open and are listed there without answers.
- The research plan was not reviewed with him before the research was done.
- The design was written without the iteration checkpoint. It marks every requirement as Stated or Proposed.
- Step 1 code tasks were generated without the task-breakdown approval that the Code Task Generator SOP requires. Treat them as a proposal.

## Artifacts

Committed to the fork `n4s5ti/bitchat` on branch `docs/private-mesh-pdd`. Source line references were re-checked against the fork's `main` at `b0229c2`.

```
.agents/planning/2026-12-19-private-bitchat-mesh/
  rough-idea.md
  idea-honing.md
  research/
    bitchat-source-audit.md
    ios-constraints-and-build.md
    linux-node-options.md
    ssh-and-stream-transports.md
    stack-integration.md
  design/
    detailed-design.md
  implementation/
    plan.md
  summary.md
.agents/tasks/2026-12-19-private-bitchat-mesh/
  step01/
    task-01-scaffold-workspace-and-vector-fixture.code-task.md
    task-02-implement-frame-codec.code-task.md
    task-03-implement-announce-and-fragmentation.code-task.md
    task-04-add-decode-command.code-task.md
```

To keep the planning files in context in Kiro: `/context add .agents/planning/2026-12-19-private-bitchat-mesh/**/*.md`

## Design in brief

A closed Bluetooth LE mesh across two iPhones and several Linux hosts, built on the BitChat protocol.

- **Three layers of separation.** Private Bluetooth UUIDs keep stock BitChat devices from finding the nodes. A mesh identifier in the Noise handshake stops sessions with anything built for another mesh. A roster of device keys, signed by an offline root key, decides who is admitted; that roster is the security boundary.
- **iOS fork.** A `private-mesh` branch of BitChat with the identifiers replaced, every internet transport off, and the roster enforced on announces and handshakes.
- **Linux node.** A new Rust daemon, `meshd`, that advertises and scans, speaks the BitChat wire format, enforces the roster, relays, and exposes a local API.
- **Agent side.** An MCP server over that API, a graph ingester that records mesh traffic as untrusted input, and a stream shim that carries SSH.

## Implementation plan in brief

Twelve steps, each ending in a demonstration.

1. Steps 1 to 3 build the Linux codec, radio and session against the unmodified App Store app. They need no Apple build machine.
2. Step 4 produces the private fork on both phones. It is the first step blocked by open questions.
3. Steps 5 to 7 join the pieces into one closed mesh with the roster enforced everywhere.
4. Steps 8 and 9 give agents and the graph access.
5. Steps 10 to 12 cover background behaviour, SSH over the mesh, and operations.

## Findings that changed earlier advice

- **Minimum iOS is 17, and the earlier figure of 16 was wrong.** Both phones still qualify.
- **bitchat-tui is not a base to start from.** Its last commit is 2025-08-01 and it is central-only. The Linux node is new code, checked against upstream's golden vectors.
- **xtool cannot build this app as it stands.** It builds Swift packages, and the app is built from Xcode targets with two extensions. The plan assumes a hosted macOS runner.
- **Internet exposure is wider than Nostr.** The app also reaches a push gateway, media servers, a relay directory on GitHub and Cashu, and runs Tor by default.
- **"Check every packet's signature" is not possible.** Handshake and encrypted frames are unsigned by design. Admission attaches to the verified announce and the handshake.

## Next steps

1. Answer the open questions in `idea-honing.md`. O1 (build machine), O2 (developer account) and O3 (remove all internet transports) decide Step 4.
2. Review `design/detailed-design.md`, in particular the Proposed requirements and the roster format.
3. Approve or change the Step 1 task breakdown, then run the tasks in order. Step 1 has no dependencies and can start now.
4. Generate Step 2 tasks after Step 1 is done, so they reflect what the codec work turned up.

## Areas that need refinement

- **Unverified facts the plan relies on:** free-account signing of the stripped fork; a hosted runner with Xcode 27; background scanning on the 16e under iOS 27; simultaneous central and peripheral roles on each Linux adapter; whether every internet service in the app sits behind the one activation gate; `snow` interoperating with the app's Noise implementation.
- **Roster distribution to phones** is specified as QR or file import and has no detailed design yet.
- **The mesh event schema** is a first draft. Its capability field is a placeholder.
- **Throughput across more than one hop** has not been measured by anyone the research found.
- **Pace.** Steps 1 to 3 are plausible in days with agent help and a phone on the desk. The full plan is not a few-day job; Step 4 depends on Apple tooling and Step 10 on hardware testing.
- **Upstream drift.** BitChat moves quickly and has a peer-ID rotation scheme drafted and unshipped. The fork's change surface is kept small for that reason.
