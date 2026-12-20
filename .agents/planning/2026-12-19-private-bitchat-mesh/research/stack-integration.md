# Research: Stack Integration and Tooling

Web sources read on 2026-12-19. Descriptions of Michael's own systems come from what he has said in conversation, not from reading those repositories.

## Summary

- The mesh attaches to the stack at one place: a local API on each Linux node, wrapped as an MCP server.
- Mesh traffic enters the graph as untrusted input with provenance. A radio in range is an injection surface.
- None of the porting tools he raised are needed, because the phone app stays in Swift.

## Where the mesh meets the oracle and the graph

What he has said about the target: an oracle orchestrator that acts as project manager and does not write code, sitting above a three-tier Jev, advisor and oracle arrangement, with all context on one graph (gr4ph0s). His stated correction to an earlier design is that jobs feed a file or the graph and other jobs correlate; nothing pushes a bundle.

That shape fits a low-bandwidth mesh. Fragments are about 469 bytes, so the mesh carries small signed events (an intent, a goal reference, a content hash) and the bulk content is fetched over the tailnet when it is reachable.

```mermaid
flowchart LR
    subgraph Radio
        Phone[iPhone fork]
        Node[meshd on Linux]
    end
    Node --> API[Local API / MCP: send, receive, peers]
    API --> Agent[Agents on the host]
    API --> Ingest[Graph ingester]
    Ingest --> Graph[(gr4ph0s)]
    Graph --> Oracle[Oracle and advisors]
    Phone <-->|Noise session| Node
```

Security reading: content arriving over the mesh is attacker-reachable in principle, even on a closed mesh, because the roster authenticates devices and not the text a compromised or mistaken device sends. Events are stored with their origin and treated as data. This is the same split he uses elsewhere between a model proposing and a deterministic policy deciding.

## The unidentified "every agent gets API endpoints" repository

Best guess: AgentField (`Agent-Field/agentfield`, Apache-2.0, 2.7k stars on a copy dated 2026-12-16). Per its README as read earlier, every agent function becomes a REST endpoint, each agent gets a W3C DID with Ed25519 keys, and receipts can be verified offline. Its control plane routes all agent-to-agent calls, so it is a hub and is not decentralised. He has not confirmed this is the repository he meant. No past conversation mentioning it was found.

If it is the one: its per-agent Ed25519 keys could sign mesh events, and its REST calls need IP, which the mesh does not provide.

## Tools he raised

| Tool | Finding | Use here |
|---|---|---|
| rust-anything (`erkamyaman/rust-anything`, MIT) | Ports code to Rust and gates on recorded behaviour of the original. Swift is in its "Tested" tier, meaning fixtures only. | None. The app stays in Swift. |
| Rustify (`erkamyaman/rustify`, MIT, 37 stars) | Desktop wrapper for rust-anything on Apple silicon Macs. Swift is not in its language list. Windows and Linux are "planned". | None. |
| Cairn (`oritera/Cairn`, AGPLv3) | Per an earlier conversation of his: a graph of append-only facts, with proposed intents that workers claim, test and write back. | A fit for the interop loop, provided workers can reach a real radio. |
| Orchard Linux tools (`OrchardLinux/tools`, GPL-2.0-or-later) | Installs Linux on Apple A5 to A13 devices. The README's tested installs are an iPad (7th generation) and an iPad (6th generation). | Possible future route to make the XR (A12) a Linux node. XR support and Bluetooth under that system are unverified. |

## Agent test rig

Code generation is not the bottleneck in this project; radio behaviour is. For agent-driven work to converge, the test loop needs:

- a Linux host with a Bluetooth adapter that the agents can drive,
- at least one iPhone in range running the app in the foreground,
- the upstream golden vectors for everything that can be checked without a radio.

## References

- AgentField: https://github.com/agent-field/agentfield
- rust-anything: https://github.com/erkamyaman/rust-anything
- Rustify: https://github.com/erkamyaman/rustify
- Cairn: https://github.com/oritera/Cairn
- Orchard Linux tools: https://github.com/OrchardLinux/tools
