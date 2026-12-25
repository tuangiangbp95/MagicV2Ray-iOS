import Foundation

enum AppConstants {
    static let appGroupID = "group.com.magicv2ray.ios"
    static let tunnelBundleID = "com.magicv2ray.ios.tunnel"
    static let vpnLocalizedName = "Magic V2Ray"

    static let sharedContainerURL: URL = resolveWritableSharedContainer()

    private static func resolveWritableSharedContainer() -> URL {
        let fm = FileManager.default
        if let groupURL = fm.containerURL(forSecurityApplicationGroupIdentifier: appGroupID) {
            let probeDir = groupURL.appendingPathComponent("datadir", isDirectory: true)
            let probeFile = probeDir.appendingPathComponent(".mv_probe")
            do {
                try fm.createDirectory(at: probeDir, withIntermediateDirectories: true)
                try Data("ok".utf8).write(to: probeFile, options: .atomic)
                try? fm.removeItem(at: probeFile)
                return groupURL
            } catch {
                // On some TrollStore/sideloaded setups App Group containerURL is non-nil
                // yet read-only; fall back cleanly to the app's own Application Support.
            }
        }
        let appSupport = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        try? fm.createDirectory(at: appSupport, withIntermediateDirectories: true)
        return appSupport
    }

    static var dataDirURL: URL {
        sharedContainerURL.appendingPathComponent("datadir", isDirectory: true)
    }

    static var stubDirURL: URL {
        sharedContainerURL.appendingPathComponent("stubs", isDirectory: true)
    }

    static var overrideDirURL: URL {
        sharedContainerURL.appendingPathComponent("override", isDirectory: true)
    }

    static var geoAssetsDirURL: URL {
        dataDirURL.appendingPathComponent("location_assets", isDirectory: true)
    }

    static var logsDirURL: URL {
        stubDirURL.appendingPathComponent("logs", isDirectory: true)
    }

    static var runDirURL: URL {
        stubDirURL.appendingPathComponent("run", isDirectory: true)
    }

    static var xrayLogURL: URL {
        logsDirURL.appendingPathComponent("xray.log")
    }

    static var configJSONURL: URL {
        dataDirURL.appendingPathComponent("config.v3.json")
    }

    static var settingsB64URL: URL {
        dataDirURL.appendingPathComponent("settings.base64")
    }

    static var profilesB64URL: URL {
        dataDirURL.appendingPathComponent("profiles.base64")
    }

    static var activeConfigURL: URL {
        dataDirURL.appendingPathComponent("active_config.txt")
    }

    static var decoyOptionsURL: URL {
        dataDirURL.appendingPathComponent("ios_decoy_opts.json")
    }

    static func ensureDirectories() {
        let fm = FileManager.default
        for dir in [dataDirURL, stubDirURL, overrideDirURL, geoAssetsDirURL, logsDirURL, runDirURL] {
            try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        }
    }
}

enum DecoyWaitMode: String, Codable, CaseIterable, Identifiable {
    case baitTTL = "bait-ttl"
    case baitHandshake = "bait-handshake"
    case sendfileProbe = "sendfile-probe"

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .baitTTL: return "Low-TTL Bait + Wait (Recommended)"
        case .baitHandshake: return "Full Decoy Handshake Wait"
        case .sendfileProbe: return "XNU Sendfile Probe + Fallback"
        }
    }

    var shortDescription: String {
        switch self {
        case .baitTTL:
            return "Sends exact-length decoy ClientHello with low TTL, waits via FIONWRITE + RTT before sending real SNI."
        case .baitHandshake:
            return "Completes decoy TLS ClientHello/ServerHello exchange on target IP before sending real TLS handshake."
        case .sendfileProbe:
            return "Probes same-connection XNU sendfile page swap and falls back automatically to Low-TTL Bait."
        }
    }
}

struct IOSDecoyOptions: Codable, Equatable {
    var waitMode: DecoyWaitMode = .baitTTL
    var fragmentAfterDecoy: Bool = true
    var baitTimeoutMs: Int = 1800

    static func load() -> IOSDecoyOptions {
        guard let data = try? Data(contentsOf: AppConstants.decoyOptionsURL),
              let decoded = try? JSONDecoder().decode(IOSDecoyOptions.self, from: data) else {
            return IOSDecoyOptions()
        }
        return decoded
    }

    func save() {
        AppConstants.ensureDirectories()
        if let data = try? JSONEncoder().encode(self) {
            try? data.write(to: AppConstants.decoyOptionsURL, options: .atomic)
        }
    }
}

struct DecoyTelemetry: Codable {
    var decoysSent: Int64 = 0
    var decoysSucceeded: Int64 = 0
    var decoysFailed: Int64 = 0
    var lastSpoofDomain: String = ""
    var lastTarget: String = ""
    var lastWaitMode: String = ""
    var lastHopCount: Int = 0
    var lastDecoyTtl: Int = 0
    var lastWaitMs: Int64 = 0
}

struct TunnelStatsSnapshot: Codable {
    var running: Bool = false
    var txBytes: Int64 = 0
    var rxBytes: Int64 = 0
    var decoy: DecoyTelemetry = DecoyTelemetry()
}

enum TunnelIPCAction: String, Codable {
    case stats
    case reload
    case readLog
    case clearLog
}

struct TunnelIPCMessage: Codable {
    var action: TunnelIPCAction
    var lines: Int?
    var configJSON: String?
    var decoyOptsJSON: String?
}
