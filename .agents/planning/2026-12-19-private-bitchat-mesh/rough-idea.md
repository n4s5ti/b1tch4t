# Rough Idea: Private BitChat Mesh

Captured 2026-12-19 from the working conversation. Quotes are Michael's own words.

## The idea

Run a private, closed Bluetooth LE mesh across my own devices (two iPhones and my Linux machines) using a fork of BitChat, so my agents and I can talk device to device with no internet, and wire that mesh into my oracle orchestrator and single-graph context mesh.

> "I think it could be a fun project to Connect BitChat to my context mesh Experiment with some Bluetooth offline communication. Agent to agent, maybe some security protocols in there too?"

> "Seems like more than just a nice demo. Like, what if we combined it with like tail scale type? Where it's only my mesh direct to my mesh"

> "I would rather keep it swift then and do what you said and make it specific to me by changing the identifiers then im off the network even before I get on my ts mesh"

## What it should do

1. Keep the iPhone app in Swift: fork BitChat and give it my own identifiers so it never joins the public BitChat network.
2. Add a Tailscale-style admission layer: a roster of my device keys, and nothing outside the roster gets a session or a relay.
3. Put Linux nodes on the same mesh so agents on those hosts can send and receive.
4. Expose the mesh to my agents and feed mesh events into the one graph (gr4ph0s) that the oracle reads.
5. Carry an SSH session over the mesh for break-glass access.

> "There's no way that the Bluetooth protocol Can't withstand that. I'll shove a quick server in front of it if I have to"

## Devices named so far

- iPhone XR (stated as ".6.2", read as iOS 18.6.2, unconfirmed)
- iPhone 16e (stated as iOS 27.3, "I think")
- Linux hosts on the tailnet: da3mon (primary compute), the Beelink ("the bee"), a Raspberry Pi 3 Model B+, a Kali laptop

## Where it plugs in

> "especially with bitchat embedded into my oracle and graphos single graph mesh or that one repo where every agent gets api endpoints to facilitate decentralized coordination"

## Expectation on pace

> "cairn heat seeking missiles will get this built in a few days"
