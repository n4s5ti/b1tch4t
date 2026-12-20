# Idea Honing: Private BitChat Mesh

Requirements clarification record. Part 1 holds questions that were asked and answered in conversation on 2026-12-19; answers are Michael's own words. Part 2 holds questions that are still open. No answer in Part 2 has been filled in on his behalf. Where the design needed a value to proceed, the working assumption is labelled as an assumption and is listed again in the design document.

## Part 1: Answered

### Q1. What is this for?

**Answer:** "I think it could be a fun project to Connect BitChat to my context mesh Experiment with some Bluetooth offline communication. Agent to agent, maybe some security protocols in there too?"

### Q2. Is staying compatible with the BitChat phone app a requirement, or only a nice demo?

**Answer:** "Seems like more than just a nice demo. Like, what if we combined it with like tail scale type? Where it's only my mesh direct to my mesh"

**Decision recorded:** phone-app compatibility is a requirement, combined with a Tailscale-style model where only his devices talk to his devices.

### Q3. Should strangers' phones carry your traffic for extra range, or should the mesh be fully closed so your nodes ignore everyone else?

**Answer:** "The second one for sure."

**Decision recorded:** fully closed mesh. No relaying for, or through, devices outside the roster.

**Alternative considered:** open relay through stock BitChat phones for range. Rejected by the answer above.

### Q4. iPhone or Android?

**Answer:** "iPhone."

### Q5. Which iPhones and iOS versions?

**Answer:** "I have an XR It is .6.2. And then this is a 16E and it is 27.3, I think."

**Note:** ".6.2" is read as iOS 18.6.2. This reading has not been confirmed.

### Q6. Port the app to Rust, or keep it in Swift?

**Answer:** "I would rather keep it swift then and do what you said and make it specific to me by changing the identifiers then im off the network even before I get on my ts mesh"

**Decision recorded:** keep the iPhone app in Swift. Fork it and replace its network identifiers, so it is off the public network before the roster layer applies.

**Alternative considered:** a Rust port using rust-anything / Rustify. Rejected by the answer above.

### Q7. SSH needs an ordered byte stream and BitChat's message layer does not provide one. Is carrying SSH over the mesh still wanted?

**Answer:** "There's no way that the Bluetooth protocol Can't withstand that. I'll shove a quick server in front of it if I have to"

**Decision recorded:** yes. A stream shim in front of the mesh is acceptable.

### Q8. Where does the mesh plug into the rest of the stack?

**Answer:** "especially with bitchat embedded into my oracle and graphos single graph mesh or that one repo where every agent gets api endpoints to facilitate decentralized coordination"

**Decision recorded:** integrate with the oracle orchestrator and the single graph (gr4ph0s). The third repo he refers to has not been identified (see O5).

## Part 2: Open

### O1. Do you have access to an Apple silicon Mac, or would you need a rented or CI one for the fork?

**Answer:** not yet answered (asked twice).

**Working assumption in the design:** no local Apple silicon Mac. The fork is built on a hosted macOS runner and installed from Linux over USB.

### O2. Will you use a paid Apple Developer account?

**Answer:** not yet answered.

**Working assumption in the design:** paid account. A free Apple ID gives 7-day profiles and a 3-app cap, and the app's current entitlements may not sign under a personal team at all.

### O3. Should the fork remove the internet transports entirely (Nostr relays, Tor, push gateway, Blossom media, Cashu, relay-directory fetch), or keep some behind a switch?

**Answer:** not yet answered. Removing them was proposed and not yet confirmed.

**Working assumption in the design:** all internet transports off at compile time in the private profile.

### O4. Is Bluetooth a fallback for when the tailnet is down, or is it for devices that never have internet?

**Answer:** not yet answered (first asked in the earlier BitChat conversation).

**Working assumption in the design:** both are supported, and nothing on the mesh path depends on the tailnet being reachable.

### O5. Is AgentField the "repo where every agent gets api endpoints"?

**Answer:** not yet answered.

**Working assumption in the design:** unknown. The agent interface is a local API plus an MCP server, which does not depend on the answer.

### O6. Should the XR stay on iOS as an always-on anchor, or become a Linux node (the Orchard Linux tools page was open in the browser when this was written)?

**Answer:** not yet answered.

**Working assumption in the design:** the XR stays on iOS. Orchard's README lists tested installs only on two iPad models; XR support and Bluetooth under that system are unverified.

### O7. Which Linux hosts carry a Bluetooth radio for the mesh, and with which adapters?

**Answer:** not yet answered.

**Working assumption in the design:** da3mon and the Pi 3B+ first, each checked by a capability probe before use.

### O8. Who holds the roster signing key, and how do roster updates reach devices that are offline?

**Answer:** not yet answered.

**Working assumption in the design:** one offline Ed25519 root key held by Michael. Updates travel over the tailnet when reachable, over the mesh itself as a signed blob, and into the phones by QR or file import.

### O9. Does the in-person "agents exchange keys and owners release information" idea from the earlier conversation belong in this project?

**Answer:** not yet answered.

**Working assumption in the design:** out of scope. This project is the private mesh between his own devices.

### O10. Is voice over the mesh (push-to-talk) wanted in the private build?

**Answer:** not yet asked.

**Working assumption in the design:** not in the first release. The push-to-talk entitlement is removed with the other capabilities that depend on Apple push.
