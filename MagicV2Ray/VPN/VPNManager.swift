import Combine
import Foundation
import NetworkExtension

@MainActor
final class VPNManager: ObservableObject {
    static let shared = VPNManager()

    @Published private(set) var status: NEVPNStatus = .invalid
    @Published private(set) var stats = TunnelStatsSnapshot()
    @Published private(set) var uploadRateBps: Double = 0
    @Published private(set) var downloadRateBps: Double = 0
    @Published private(set) var activeProfileLabel: String = "No active profile"
    @Published var autoSpoofSNI: Bool = false
    @Published var decoyOptions: IOSDecoyOptions = IOSDecoyOptions.load()
    @Published var lastError: String?

    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var pollTimer: Timer?
    private var prevTx: Int64 = 0
    private var prevRx: Int64 = 0
    private var prevSampleDate: Date?

    private init() {
        AppConstants.ensureDirectories()
        syncSettingsFromDisk()
        observeVPNStatus()
        Task { await loadOrCreateManager() }
    }

    var isConnected: Bool { status == .connected }
    var isBusy: Bool { status == .connecting || status == .disconnecting || status == .reasserting }

    var statusText: String {
        switch status {
        case .connected: return "Connected"
        case .connecting: return "Connecting..."
        case .disconnecting: return "Disconnecting..."
        case .reasserting: return "Reconnecting..."
        case .disconnected: return "Disconnected"
        case .invalid: return "Not Configured"
        @unknown default: return "Unknown"
        }
    }

    func loadOrCreateManager() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first {
                self.manager = existing
                self.status = existing.connection.status
                updatePollingState()
                return
            }
            let created = NETunnelProviderManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = AppConstants.tunnelBundleID
            proto.serverAddress = "Magic V2Ray"
            created.protocolConfiguration = proto
            created.localizedDescription = AppConstants.vpnLocalizedName
            created.isEnabled = true
            try await created.saveToPreferences()
            try await created.loadFromPreferences()
            self.manager = created
            self.status = created.connection.status
        } catch {
            self.lastError = error.localizedDescription
        }
    }

    func startVPN() async {
        lastError = nil
        if manager == nil {
            await loadOrCreateManager()
        }
        guard let mgr = manager else { return }
        guard let payloads = loadConfigAndDecoyPayloads() else {
            lastError = "No active config.v3.json found. Select a node in Control Board first."
            return
        }
        do {
            let adv = loadMTUAndLanBypass()
            if let proto = mgr.protocolConfiguration as? NETunnelProviderProtocol {
                proto.providerConfiguration = [
                    "configJSON": payloads.config,
                    "decoyOptsJSON": payloads.decoyOpts,
                    "mtu": adv.mtu,
                    "lanBypass": adv.lanBypass
                ]
                mgr.protocolConfiguration = proto
            }
            mgr.isEnabled = true
            try await mgr.saveToPreferences()
            try await mgr.loadFromPreferences()

            let opts: [String: NSObject] = [
                "configJSON": payloads.config as NSString,
                "decoyOptsJSON": payloads.decoyOpts as NSString,
                "mtu": NSNumber(value: adv.mtu),
                "lanBypass": NSNumber(value: adv.lanBypass)
            ]
            try mgr.connection.startVPNTunnel(options: opts)
        } catch {
            lastError = error.localizedDescription
        }
    }

    func stopVPN() {
        manager?.connection.stopVPNTunnel()
    }

    func restartOrReloadVPN() async {
        if status == .connected, let session = manager?.connection as? NETunnelProviderSession {
            let payloads = loadConfigAndDecoyPayloads()
            let msg = TunnelIPCMessage(
                action: .reload,
                configJSON: payloads?.config,
                decoyOptsJSON: payloads?.decoyOpts
            )
            if let payload = try? JSONEncoder().encode(msg) {
                try? session.sendProviderMessage(payload) { _ in }
                return
            }
        }
        if status == .connected || status == .connecting {
            stopVPN()
            try? await Task.sleep(nanoseconds: 450_000_000)
        }
        await startVPN()
    }

    private func loadMTUAndLanBypass() -> (mtu: Int, lanBypass: Bool) {
        guard let b64 = try? String(contentsOf: AppConstants.settingsB64URL, encoding: .utf8)
                .trimmingCharacters(in: .whitespacesAndNewlines),
              let raw = Data(base64Encoded: b64),
              let obj = try? JSONSerialization.jsonObject(with: raw) as? [String: Any] else {
            return (1350, true)
        }
        let mtu = max(1280, min(9000, (obj["mtu"] as? Int) ?? Int(obj["mtu"] as? String ?? "") ?? 1350))
        let lanBypass = (obj["lan_bypass"] as? Bool) ?? true
        return (mtu, lanBypass)
    }

    func startOrRestartAndAwait(timeoutSeconds: Double = 8.0) async -> (ok: Bool, error: String?) {
        await restartOrReloadVPN()
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        var sawConnecting = (status == .connecting || status == .reasserting)
        while Date() < deadline {
            if status == .connected {
                return (true, nil)
            }
            if status == .connecting || status == .reasserting {
                sawConnecting = true
            } else if sawConnecting && status == .disconnected {
                return (false, lastError ?? readLastLogError() ?? "Tunnel exited during startup")
            }
            if let err = lastError, !err.isEmpty, status == .disconnected {
                return (false, err)
            }
            try? await Task.sleep(nanoseconds: 150_000_000)
        }
        return (status == .connected, lastError ?? readLastLogError() ?? "Timed out waiting for VPN")
    }

    private func loadConfigAndDecoyPayloads() -> (config: String, decoyOpts: String)? {
        let overrideURL = AppConstants.overrideDirURL.appendingPathComponent("config.v3.json")
        let cfgURL = FileManager.default.fileExists(atPath: overrideURL.path) ? overrideURL : AppConstants.configJSONURL
        guard let cfg = try? String(contentsOf: cfgURL, encoding: .utf8),
              !cfg.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return nil
        }
        let opts = (try? String(contentsOf: AppConstants.decoyOptionsURL, encoding: .utf8)) ?? "{}"
        return (cfg, opts)
    }

    private func readLastLogError() -> String? {
        guard let txt = try? String(contentsOf: AppConstants.xrayLogURL, encoding: .utf8) else { return nil }
        return txt.split(separator: "\n").reversed().first(where: { $0.contains("ERROR") }).map(String.init)
    }

    func sendIPC(_ message: TunnelIPCMessage, completion: @escaping (Data?) -> Void) {
        guard let session = manager?.connection as? NETunnelProviderSession,
              let payload = try? JSONEncoder().encode(message) else {
            completion(nil)
            return
        }
        do {
            try session.sendProviderMessage(payload, responseHandler: completion)
        } catch {
            completion(nil)
        }
    }

    // MARK: - Settings & Auto Spoof SNI Sync

    func syncSettingsFromDisk() {
        decoyOptions = IOSDecoyOptions.load()
        if let active = try? String(contentsOf: AppConstants.activeConfigURL, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines), !active.isEmpty {
            activeProfileLabel = active
        }
        if let b64 = try? String(contentsOf: AppConstants.settingsB64URL, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines),
           let raw = Data(base64Encoded: b64),
           let obj = try? JSONSerialization.jsonObject(with: raw) as? [String: Any] {
            autoSpoofSNI = (obj["auto_spoof_sni"] as? Bool) ?? false
        }
    }

    func updateAutoSpoofSNI(_ enabled: Bool) {
        autoSpoofSNI = enabled
        var obj: [String: Any] = [:]
        if let b64 = try? String(contentsOf: AppConstants.settingsB64URL, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines),
           let raw = Data(base64Encoded: b64),
           let existing = try? JSONSerialization.jsonObject(with: raw) as? [String: Any] {
            obj = existing
        }
        obj["auto_spoof_sni"] = enabled
        if let data = try? JSONSerialization.data(withJSONObject: obj) {
            try? data.base64EncodedString().write(to: AppConstants.settingsB64URL, atomically: true, encoding: .utf8)
        }
        patchActiveConfigSpoof(enabled: enabled)
    }

    func saveDecoyOptions(_ opts: IOSDecoyOptions) {
        decoyOptions = opts
        opts.save()
        if isConnected {
            Task { await restartOrReloadVPN() }
        }
    }

    /// Mirrors helper.js `_addAutoSpoof(outbound)` so toggling Auto Spoof SNI from
    /// native SwiftUI immediately updates config.v3.json even before reopening WebUI.
    private func patchActiveConfigSpoof(enabled: Bool) {
        guard let raw = try? Data(contentsOf: AppConstants.configJSONURL),
              var root = try? JSONSerialization.jsonObject(with: raw) as? [String: Any],
              var outbounds = root["outbounds"] as? [[String: Any]] else {
            return
        }
        for i in outbounds.indices {
            var ob = outbounds[i]
            guard var ss = ob["streamSettings"] as? [String: Any],
                  (ss["security"] as? String) == "tls",
                  var tls = ss["tlsSettings"] as? [String: Any] else { continue }

            let serverHost = extractAddress(from: ob)
            let sni = (tls["serverName"] as? String ?? "").lowercased()
            if enabled {
                if (tls["spoof"] as? String ?? "").isEmpty,
                   !serverHost.isEmpty,
                   !sni.isEmpty,
                   serverHost.lowercased() != sni,
                   isHostname(serverHost) {
                    tls["spoof"] = serverHost.lowercased()
                    tls["spoofMethod"] = "decoy222"
                    ss["tlsSettings"] = tls
                    ob["streamSettings"] = ss
                    outbounds[i] = ob
                }
            } else if (tls["spoofMethod"] as? String) == "decoy222" {
                tls.removeValue(forKey: "spoof")
                tls.removeValue(forKey: "spoofMethod")
                ss["tlsSettings"] = tls
                ob["streamSettings"] = ss
                outbounds[i] = ob
            }
        }
        root["outbounds"] = outbounds
        if let updated = try? JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted]) {
            try? updated.write(to: AppConstants.configJSONURL, options: .atomic)
        }
        if isConnected {
            Task { await restartOrReloadVPN() }
        }
    }

    private func extractAddress(from outbound: [String: Any]) -> String {
        guard let st = outbound["settings"] as? [String: Any] else { return "" }
        if let addr = st["address"] as? String, !addr.isEmpty { return addr }
        if let vnext = st["vnext"] as? [[String: Any]], let first = vnext.first,
           let addr = first["address"] as? String { return addr }
        if let servers = st["servers"] as? [[String: Any]], let first = servers.first,
           let addr = first["address"] as? String { return addr }
        return ""
    }

    private func isHostname(_ host: String) -> Bool {
        let h = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard h.contains("."), !h.contains(":") else { return false }
        var addr4 = in_addr()
        return inet_pton(AF_INET, h, &addr4) != 1
    }

    // MARK: - Status Observer & Stats Polling

    private func observeVPNStatus() {
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] note in
            guard let self, let conn = note.object as? NEVPNConnection else { return }
            Task { @MainActor in
                self.status = conn.status
                if conn.status == .disconnected {
                    if #available(iOS 16.0, *) {
                        conn.fetchLastDisconnectError { err in
                            Task { @MainActor in
                                if let err {
                                    self.lastError = err.localizedDescription
                                } else if let logErr = self.readLastLogError() {
                                    self.lastError = logErr
                                }
                            }
                        }
                    } else if let logErr = self.readLastLogError() {
                        self.lastError = logErr
                    }
                } else if conn.status == .connected {
                    self.lastError = nil
                }
                self.updatePollingState()
            }
        }
    }

    private func updatePollingState() {
        pollTimer?.invalidate()
        pollTimer = nil
        if status == .connected {
            pollTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
                Task { @MainActor in self?.pollStats() }
            }
            pollStats()
        } else {
            uploadRateBps = 0
            downloadRateBps = 0
            stats.running = false
        }
    }

    private func pollStats() {
        sendIPC(TunnelIPCMessage(action: .stats)) { [weak self] data in
            guard let self, let data,
                  let decoded = try? JSONDecoder().decode(TunnelStatsSnapshot.self, from: data) else {
                return
            }
            Task { @MainActor in
                let now = Date()
                if let prev = self.prevSampleDate {
                    let dt = max(0.2, now.timeIntervalSince(prev))
                    self.uploadRateBps = Double(max(0, decoded.txBytes - self.prevTx)) / dt
                    self.downloadRateBps = Double(max(0, decoded.rxBytes - self.prevRx)) / dt
                }
                self.prevTx = decoded.txBytes
                self.prevRx = decoded.rxBytes
                self.prevSampleDate = now
                self.stats = decoded
            }
        }
    }
}
