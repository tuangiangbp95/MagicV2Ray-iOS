import Foundation
import NetworkExtension
import LibXray

final class PacketTunnelProvider: NEPacketTunnelProvider, LibxrayPacketHandlerProtocol {
    private let ioQueue = DispatchQueue(label: "com.magicv2ray.ios.tunnel.io")
    private var isRunning = false
    private var currentMTU = 1350

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        AppConstants.ensureDirectories()

        // Point Xray geoip.dat / geosite.dat loader to the App Group location_assets folder.
        setenv("XRAY_LOCATION_ASSET", AppConstants.geoAssetsDirURL.path, 1)

        let protoCfg = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        let diskConfig = (try? String(contentsOf: resolvedConfigURL(), encoding: .utf8)) ?? ""
        let optConfig = (options?["configJSON"] as? String) ?? (protoCfg?["configJSON"] as? String) ?? ""
        let configJSON = !optConfig.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? optConfig : diskConfig

        guard !configJSON.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            appendLog("ERROR: Missing config.v3.json in shared container (\(AppConstants.configJSONURL.path)) and options.")
            completionHandler(NSError(
                domain: "com.magicv2ray.ios.tunnel",
                code: 1001,
                userInfo: [NSLocalizedDescriptionKey: "Missing active Xray configuration (config.v3.json)."]
            ))
            return
        }

        let adv = loadAdvancedSettings(options: options, protoCfg: protoCfg)
        let mtu = max(1280, min(9000, adv.mtu))
        currentMTU = mtu

        let diskOpts = (try? String(contentsOf: AppConstants.decoyOptionsURL, encoding: .utf8)) ?? ""
        let optDecoy = (options?["decoyOptsJSON"] as? String) ?? (protoCfg?["decoyOptsJSON"] as? String) ?? "{}"
        let decoyOptsJSON = !optDecoy.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? optDecoy : diskOpts

        appendLog("Starting tunnel (MTU=\(mtu), cfgBytes=\(configJSON.utf8.count))")

        let networkSettings = buildNetworkSettings(mtu: mtu, lanBypass: adv.lanBypass)
        setTunnelNetworkSettings(networkSettings) { [weak self] settingsErr in
            guard let self else { return }
            if let settingsErr {
                self.appendLog("ERROR: setTunnelNetworkSettings failed: \(settingsErr.localizedDescription)")
                completionHandler(settingsErr)
                return
            }

            var startErr: NSError?
            let started = LibxrayStartTunnel(configJSON, decoyOptsJSON, self, &startErr)
            if !started || startErr != nil {
                let err = startErr ?? NSError(
                    domain: "com.magicv2ray.ios.tunnel",
                    code: 1002,
                    userInfo: [NSLocalizedDescriptionKey: "LibxrayStartTunnel failed."]
                )
                self.appendLog("ERROR: \(err.localizedDescription)")
                completionHandler(err)
                return
            }

            self.isRunning = true
            self.appendLog("Tunnel started (MTU=\(mtu), DecoyMode=\(IOSDecoyOptions.load().waitMode.rawValue))")
            self.readPacketsLoop()
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        isRunning = false
        LibxrayStopTunnel()
        appendLog("Tunnel stopped (reason=\(reason.rawValue))")
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let msg = try? JSONDecoder().decode(TunnelIPCMessage.self, from: messageData) else {
            completionHandler?(nil)
            return
        }
        switch msg.action {
        case .stats:
            let statsJSON = LibxrayQueryStatsJSON()
            completionHandler?(statsJSON.data(using: .utf8))
        case .reload:
            let protoCfg = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
            let configJSON = msg.configJSON
                ?? (try? String(contentsOf: resolvedConfigURL(), encoding: .utf8))
                ?? (protoCfg?["configJSON"] as? String)
                ?? ""
            guard !configJSON.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                completionHandler?(Data("{\"ok\":false,\"error\":\"missing config\"}".utf8))
                return
            }
            let decoyOptsJSON = msg.decoyOptsJSON
                ?? (try? String(contentsOf: AppConstants.decoyOptionsURL, encoding: .utf8))
                ?? (protoCfg?["decoyOptsJSON"] as? String)
                ?? "{}"
            var err: NSError?
            let ok = LibxrayStartTunnel(configJSON, decoyOptsJSON, self, &err)
            if ok {
                appendLog("Tunnel config reloaded live.")
                completionHandler?(Data("{\"ok\":true}".utf8))
            } else {
                let msgErr = err?.localizedDescription ?? "reload failed"
                appendLog("ERROR reload: \(msgErr)")
                completionHandler?(Data("{\"ok\":false,\"error\":\"\(msgErr)\"}".utf8))
            }
        case .readLog:
            let text = readTailLog(lines: msg.lines ?? 200)
            completionHandler?(text.data(using: .utf8))
        case .clearLog:
            try? "".write(to: AppConstants.xrayLogURL, atomically: true, encoding: .utf8)
            completionHandler?(Data("{\"ok\":true}".utf8))
        }
    }

    // MARK: - LibxrayPacketHandlerProtocol

    func writePacket(_ pkt: Data?, proto: Int32) {
        guard isRunning, let pkt, !pkt.isEmpty else { return }
        let family = NSNumber(value: proto)
        packetFlow.writePackets([pkt], withProtocols: [family])
    }

    private func readPacketsLoop() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self, self.isRunning else { return }
            self.ioQueue.async {
                for pkt in packets {
                    LibxrayPushPacket(pkt)
                }
            }
            self.readPacketsLoop()
        }
    }

    // MARK: - Helpers

    private func resolvedConfigURL() -> URL {
        let overrideConfig = AppConstants.overrideDirURL.appendingPathComponent("config.v3.json")
        if FileManager.default.fileExists(atPath: overrideConfig.path) {
            return overrideConfig
        }
        return AppConstants.configJSONURL
    }

    private func buildNetworkSettings(mtu: Int, lanBypass: Bool) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "172.19.0.1")
        settings.mtu = NSNumber(value: mtu)

        let ipv4 = NEIPv4Settings(addresses: ["172.19.0.1"], subnetMasks: ["255.255.255.252"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        if lanBypass {
            ipv4.excludedRoutes = [
                NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
                NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
                NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
                NEIPv4Route(destinationAddress: "169.254.0.0", subnetMask: "255.255.0.0"),
                NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0")
            ]
        }
        settings.ipv4Settings = ipv4

        let ipv6 = NEIPv6Settings(addresses: ["fdfe:dcba:9876::1"], networkPrefixLengths: [126])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        if lanBypass {
            ipv6.excludedRoutes = [
                NEIPv6Route(destinationAddress: "fe80::", networkPrefixLength: 10),
                NEIPv6Route(destinationAddress: "fc00::", networkPrefixLength: 7)
            ]
        }
        settings.ipv6Settings = ipv6

        // Point tunnel DNS into Xray's clientDnsRule (port 53 -> dns-out).
        let dns = NEDNSSettings(servers: ["172.19.0.2", "1.1.1.1"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        return settings
    }

    private func loadAdvancedSettings(options: [String: NSObject]?, protoCfg: [String: Any]?) -> (mtu: Int, lanBypass: Bool) {
        if let m = (options?["mtu"] as? NSNumber)?.intValue ?? (protoCfg?["mtu"] as? Int) {
            let lb = (options?["lanBypass"] as? NSNumber)?.boolValue ?? (protoCfg?["lanBypass"] as? Bool) ?? true
            return (m, lb)
        }
        guard let b64 = try? String(contentsOf: AppConstants.settingsB64URL, encoding: .utf8)
                .trimmingCharacters(in: .whitespacesAndNewlines),
              let raw = Data(base64Encoded: b64),
              let obj = try? JSONSerialization.jsonObject(with: raw) as? [String: Any] else {
            return (1350, true)
        }
        let mtu = (obj["mtu"] as? Int) ?? Int(obj["mtu"] as? String ?? "") ?? 1350
        let lanBypass = (obj["lan_bypass"] as? Bool) ?? true
        return (mtu, lanBypass)
    }

    private func appendLog(_ line: String) {
        let ts = ISO8601DateFormatter().string(from: Date())
        let entry = "[\(ts)] \(line)\n"
        guard let data = entry.data(using: .utf8) else { return }
        if FileManager.default.fileExists(atPath: AppConstants.xrayLogURL.path),
           let fh = try? FileHandle(forWritingTo: AppConstants.xrayLogURL) {
            defer { try? fh.close() }
            _ = try? fh.seekToEnd()
            try? fh.write(contentsOf: data)
        } else {
            try? data.write(to: AppConstants.xrayLogURL, options: .atomic)
        }
    }

    private func readTailLog(lines: Int) -> String {
        guard let text = try? String(contentsOf: AppConstants.xrayLogURL, encoding: .utf8) else {
            return ""
        }
        let parts = text.split(separator: "\n", omittingEmptySubsequences: false)
        return parts.suffix(max(1, lines)).joined(separator: "\n")
    }
}
