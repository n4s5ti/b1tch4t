//
// BLEService+TriBandRadio.swift
// bitchat
//
// Implements `MeshTriBandTransporting` on `BLEService` so Band 1 (UWB),
// Band 2 (P2P Wi-Fi bulk bursts), and Band 3 (LoRa long-range bridge) ride
// cleanly on top of the BLE mesh's Noise sessions, capability announces,
// private media pipeline, and deduplicated packet ingress.
//
// This is free and unencumbered software released into the public domain.
// For more information, see <https://unlicense.org>
//

import BitFoundation
import BitLogger
import Foundation
import Network

extension BLEService {
    func peerAdvertisesCapability(_ capability: PeerCapabilities, peerID: PeerID) -> Bool {
        let shortPeer = peerID.toShort()
        return peerRegistry.read { registry in
            registry.info(for: shortPeer)?.capabilities.contains(capability) ?? false
        }
    }

    func reachablePeers(advertising capability: PeerCapabilities) -> [PeerID] {
        peerRegistry.reachablePeers(advertising: capability, now: Date())
    }

    // MARK: - Authenticated Noise Control Plane (0x23 / 0x24 / 0x25)

    func sendUWBHandshake(_ payload: Data, to peerID: PeerID) {
        sendNoisePayload(NoisePayload(type: .uwbHandshake, data: payload).encode(), to: peerID)
    }

    func sendWiFiBulkOffer(_ payload: Data, to peerID: PeerID) {
        sendNoisePayload(NoisePayload(type: .wifiBulkOffer, data: payload).encode(), to: peerID)
    }

    func sendWiFiBulkAccept(_ payload: Data, to peerID: PeerID) {
        sendNoisePayload(NoisePayload(type: .wifiBulkAccept, data: payload).encode(), to: peerID)
    }

    // MARK: - Band 2: P2P Wi-Fi Verified Private Media Delivery

    func deliverExternalPrivateFile(
        _ filePacket: BitchatFilePacket,
        from peerID: PeerID,
        transferID: String
    ) {
        guard !isPanicSuspended,
              let encoded = filePacket.encode() else {
            return
        }
        let timestamp = Date()
        messageQueue.async { [weak self] in
            guard let self, !self.isPanicSuspended else { return }
            self.fileTransferHandler.handlePrivatePayload(
                encoded,
                from: peerID.toShort(),
                timestamp: timestamp
            )
            SecureLogger.debug(
                "📶 WiFiBulk delivered verified private media \(transferID.prefix(8))… from \(peerID.id.prefix(8))…",
                category: .ble
            )
        }
    }

    // MARK: - Band 3: LoRa Inbound Packet Injection

    func injectExternalMeshPacket(_ packet: BitchatPacket) {
        guard !isPanicSuspended else { return }
        let senderPeer = PeerID(hexData: packet.senderID)
        // Enforce core ingress invariants on LoRa-bridged packets:
        // reject self-loopback, unsolicited sync-response (isRSR) flags,
        // and excessive future timestamp skew.
        guard senderPeer != myPeerID else {
            SecureLogger.debug("LoRa: dropped self-loopback packet", category: .ble)
            return
        }
        guard !packet.isRSR else {
            SecureLogger.warning("LoRa: dropped unsolicited isRSR packet from \(senderPeer.id.prefix(8))…", category: .security)
            return
        }
        let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
        if packet.timestamp > nowMs, packet.timestamp - nowMs > TransportConfig.bleMaxTimestampSkewMs {
            SecureLogger.warning("LoRa: dropped packet with excessive future timestamp skew from \(senderPeer.id.prefix(8))…", category: .security)
            return
        }
        handleReceivedPacket(packet, from: senderPeer)
    }

    /// Forwards eligible outbound mesh packets to an attached LoRa bridge
    /// without blocking the BLE engine queue.
    func forwardPacketToLoRaBridgeIfEligible(_ packet: BitchatPacket) {
        guard let sink = onOutboundMeshPacketForBridge else { return }
        guard LoRaRelayPolicy.admissionPriority(for: packet) != nil else { return }
        notifyUI {
            sink(packet)
        }
    }
}

// MARK: - Tailnet Mesh Link

/// Outbound-only TCP mesh link to one user-configured Tailscale node. Each
/// direction carries a 2-byte big-endian length followed by one ordinary mesh
/// binary frame. It never listens, and only connects through a VPN interface.
/// Connection state is confined to `queue`.
final class TailnetMeshLink: @unchecked Sendable {
    /// Synthetic ingress identity: the node binds, authenticates and retires
    /// like a BLE central, but is never a physical CoreBluetooth link.
    static let linkID = "tailnet"
    private static let port: NWEndpoint.Port = 45871
    private static let maxFrameBytes = Int(UInt16.max)
    private static let maxPendingBytes = 512 * 1024
    private static let connectTimeout: TimeInterval = 10
    private static let maxRetryDelay: TimeInterval = 30

    /// Callbacks are installed once, before the first `update`, and run on `queue`.
    var onReady: (() -> Void)?
    /// `resume` must be called once the frame is handed off; it paces reads.
    var onFrame: ((Data, _ resume: @escaping @Sendable () -> Void) -> Void)?
    var onDown: (() -> Void)?

    private let queue = DispatchQueue(label: "mesh.tailnet", qos: .userInitiated)
    private var running = false
    private var host: String?
    private var connection: NWConnection?
    private var retry: DispatchWorkItem?
    private var retryDelay: TimeInterval = 1

    private let lock = NSLock()
    private var ready: NWConnection?
    private var pendingBytes = 0

    var isUp: Bool { lock.withLock { ready != nil } }

    /// `running` follows the mesh services lifecycle (nil keeps it). A nil
    /// `host` disconnects. Synchronous, so a stop is complete on return.
    func update(running: Bool? = nil, host: String?) {
        queue.sync {
            if let running { self.running = running }
            let target = self.running ? host : nil
            guard target != self.host else { return }
            self.drop()
            self.host = target
            self.retryDelay = 1
            self.connect()
        }
    }

    /// Non-blocking teardown, safe from any queue including this one.
    func close() {
        queue.async {
            self.running = false
            self.drop()
        }
    }

    /// Best effort: dropped while disconnected, oversized or backlogged.
    func send(_ frame: Data) {
        guard !frame.isEmpty, frame.count <= Self.maxFrameBytes else { return }
        let count = frame.count + 2
        let target: NWConnection? = lock.withLock {
            guard let ready, pendingBytes + count <= Self.maxPendingBytes else { return nil }
            pendingBytes += count
            return ready
        }
        guard let target else { return }
        var wire = Data(capacity: count)
        wire.append(UInt8(frame.count >> 8))
        wire.append(UInt8(frame.count & 0xFF))
        wire.append(frame)
        target.send(
            content: wire,
            completion: .contentProcessed { [weak self, weak target] error in
                guard let self, let target else { return }
                self.lock.withLock {
                    if self.ready === target { self.pendingBytes -= count }
                }
                if error != nil {
                    self.queue.async { self.fail(target) }
                }
            })
    }

    private func connect() {
        guard let host, let address = IPv4Address(host) else { return }
        let parameters = NWParameters.tcp
        // VPN tunnels (utun) are `.other`. Without this, a 100.64/10 address
        // could be routed to a carrier NAT while Tailscale is off.
        parameters.requiredInterfaceType = .other
        let connection = NWConnection(host: .ipv4(address), port: Self.port, using: parameters)
        self.connection = connection
        connection.stateUpdateHandler = { [weak self, weak connection] state in
            guard let self, let connection, connection === self.connection else { return }
            switch state {
            case .ready:
                guard connection.currentPath?.usesInterfaceType(.other) == true else {
                    self.fail(connection)
                    return
                }
                self.retryDelay = 1
                self.lock.withLock {
                    self.ready = connection
                    self.pendingBytes = 0
                }
                self.receiveLength(on: connection)
                self.onReady?()
            case .failed, .cancelled:
                self.fail(connection)
            default:
                break
            }
        }
        connection.pathUpdateHandler = { [weak self, weak connection] path in
            guard let self, let connection,
                self.lock.withLock({ self.ready === connection }),
                path.status != .satisfied || !path.usesInterfaceType(.other)
            else { return }
            self.fail(connection)
        }
        connection.start(queue: queue)
        queue.asyncAfter(deadline: .now() + Self.connectTimeout) { [weak self, weak connection] in
            guard let self, let connection,
                !self.lock.withLock({ self.ready === connection })
            else { return }
            self.fail(connection)
        }
    }

    private func receiveLength(on connection: NWConnection) {
        connection.receive(minimumIncompleteLength: 2, maximumLength: 2) {
            [weak self, weak connection] data, _, _, _ in
            guard let self, let connection, connection === self.connection else { return }
            guard let data, data.count == 2 else {
                self.fail(connection)
                return
            }
            let length = Int(data[data.startIndex]) << 8 | Int(data[data.startIndex + 1])
            guard length > 0 else {
                self.fail(connection)
                return
            }
            self.receiveFrame(length: length, on: connection)
        }
    }

    private func receiveFrame(length: Int, on connection: NWConnection) {
        connection.receive(minimumIncompleteLength: length, maximumLength: length) {
            [weak self, weak connection] data, _, _, _ in
            guard let self, let connection, connection === self.connection else { return }
            guard let data, data.count == length else {
                self.fail(connection)
                return
            }
            self.onFrame?(data) { [weak self, weak connection] in
                self?.queue.async {
                    guard let self, let connection, connection === self.connection else { return }
                    self.receiveLength(on: connection)
                }
            }
        }
    }

    /// Cancels the current connection and any pending retry.
    private func drop() {
        retry?.cancel()
        retry = nil
        guard let connection else { return }
        self.connection = nil
        let wasReady = lock.withLock {
            defer { ready = nil }
            return ready != nil
        }
        connection.cancel()
        if wasReady { onDown?() }
    }

    private func fail(_ failed: NWConnection) {
        guard failed === connection else { return }
        drop()
        let work = DispatchWorkItem { [weak self] in self?.connect() }
        retry = work
        queue.asyncAfter(deadline: .now() + retryDelay, execute: work)
        retryDelay = min(retryDelay * 2, Self.maxRetryDelay)
    }
}

extension BLEService {
    /// True for a canonical dotted-quad in Tailscale's 100.64.0.0/10.
    static func validTailnetIPv4(_ text: String) -> Bool {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        let octets = parts.compactMap { part -> UInt8? in
            guard let value = UInt8(part), String(value) == part else { return nil }
            return value
        }
        return octets.count == 4 && octets[0] == 100 && (64...127).contains(octets[1])
    }

    func configureTailnetLink() {
        tailnetLink.onReady = { [weak self] in
            SecureLogger.info("Tailnet link connected", category: .ble)
            self?.sendAnnounce(forceSend: true)
        }
        tailnetLink.onFrame = { [weak self] data, resume in
            guard let self else { return }
            if let packet = BinaryProtocol.decode(data) {
                self.ingestDecodedPacket(
                    packet, link: .central(TailnetMeshLink.linkID), linkDescription: "tailnet")
            }
            // Queued behind the ingest, so a fast sender is throttled by TCP.
            self.messageQueue.async(execute: resume)
        }
        tailnetLink.onDown = { [weak self] in
            SecureLogger.info("Tailnet link disconnected", category: .ble)
            self?.emitLinkEvent(.centralLinkEnded(centralUUID: TailnetMeshLink.linkID))
        }
    }

    /// Applies lifecycle, foreground, privacy and address settings to the link.
    func refreshTailnetLink(running: Bool? = nil) {
        var host: String?
        #if os(iOS)
            if isAppActive, !isPanicSuspended, PrivacyModeSettings.currentMode() != .stealth,
                let text = UserDefaults.standard.string(forKey: "b1t.tailnetIPv4"),
                Self.validTailnetIPv4(text)
            {
                host = text
            }
        #endif
        tailnetLink.update(running: running, host: host)
    }

    @objc func tailnetSettingsDidChange() {
        refreshTailnetLink()
    }

    /// Engine-confined: whether the tailnet node announced itself as `peerID`.
    func isTailnetPeer(_ peerID: PeerID) -> Bool {
        tailnetLink.isUp && linkBindings.peer(forCentralUUID: TailnetMeshLink.linkID) == peerID
    }

    /// Engine-confined. Copies an outbound or relayed packet to the tailnet
    /// node unless the node is where it came from.
    @discardableResult
    func mirrorToTailnet(
        _ packet: BitchatPacket,
        pad: Bool,
        messageID: String? = nil,
        excludedPeerID: PeerID? = nil
    ) -> Bool {
        guard tailnetLink.isUp else { return false }
        // Our own frames go whole; their BLE fragments would duplicate them.
        if packet.type == MessageType.fragment.rawValue, packet.senderID == myPeerIDData {
            return false
        }
        if let excludedPeerID, isTailnetPeer(excludedPeerID) { return false }
        if !ingressLinks.isEmpty,
            ingressLinks.allLinks(
                forMessageID: messageID ?? BLEIngressLinkRegistry.messageID(for: packet)
            )
            .contains(.central(TailnetMeshLink.linkID))
        {
            return false
        }
        guard let data = packet.toBinaryData(padding: pad), data.count <= Int(UInt16.max) else {
            return false
        }
        tailnetLink.send(data)
        return true
    }
}
