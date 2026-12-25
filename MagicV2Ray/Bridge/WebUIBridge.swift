import Darwin
import Foundation
import Network
import UIKit
import WebKit
import LibXray

/// Bridges Magic V2Ray's WebUI (`window.ksu.*`) inside WKWebView to iOS native
/// storage (App Group), URLSession HTTP requests, LibXray probes, and VPNManager.
final class WebUIBridge: NSObject, WKScriptMessageHandler {
    private weak var webView: WKWebView?
    private let bgQueue = DispatchQueue(label: "com.magicv2ray.ios.bridge", qos: .userInitiated)
    private let stagedLock = NSLock()
    private var stagedChunks: [String: Data] = [:]

    func attach(to webView: WKWebView) {
        self.webView = webView
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.name == "magicV2Ray",
              let body = message.body as? [String: Any],
              let action = body["action"] as? String else {
            return
        }

        switch action {
        case "exec":
            let cmd = body["command"] as? String ?? ""
            let cb = body["callback"] as? String ?? ""
            handleExec(command: cmd, callback: cb)

        case "httpRequest":
            let optsJSON = body["options"] as? String ?? "{}"
            let cb = body["callback"] as? String ?? ""
            handleHTTPRequest(optionsJSON: optsJSON, callback: cb)

        case "httpDownload":
            let optsJSON = body["options"] as? String ?? "{}"
            let cb = body["callback"] as? String ?? ""
            handleHTTPDownload(optionsJSON: optsJSON, callback: cb)

        case "latencyProbe":
            let cb = body["callback"] as? String ?? ""
            handleLatencyProbe(url: "http://gstatic.com/generate_204", timeoutMs: 4000, callback: cb)

        case "setAppSettings":
            let json = body["json"] as? String ?? ""
            UserDefaults.standard.set(json, forKey: "mv_app_settings")

        case "setIOSDecoyOpts":
            if let optsStr = body["json"] as? String,
               let data = optsStr.data(using: .utf8),
               let opts = try? JSONDecoder().decode(IOSDecoyOptions.self, from: data) {
                Task { @MainActor in
                    VPNManager.shared.saveDecoyOptions(opts)
                }
            }

        case "openUrl":
            if let raw = body["url"] as? String, let url = URL(string: raw),
               ["http", "https"].contains(url.scheme?.lowercased() ?? "") {
                DispatchQueue.main.async {
                    UIApplication.shared.open(url)
                }
            }

        case "clipboardWrite":
            let text = body["text"] as? String ?? ""
            DispatchQueue.main.async {
                UIPasteboard.general.string = text
            }

        case "toast":
            // Handled visually inside WebUI; no-op fallback on iOS.
            break

        default:
            break
        }
    }

    // MARK: - Synchronous Boot State for ios-shim.js

    func buildBootstrapScript() -> String {
        AppConstants.ensureDirectories()
        let appSettings = UserDefaults.standard.string(forKey: "mv_app_settings") ?? ""
        let decoyOpts = (try? String(contentsOf: AppConstants.decoyOptionsURL, encoding: .utf8)) ?? "{}"
        let dnsServers = currentSystemDNSServers()
        let localIPs = currentLocalIPAddresses()
        let clipboard = UIPasteboard.general.string ?? ""

        let state: [String: Any] = [
            "datadir": AppConstants.dataDirURL.path,
            "moddir": AppConstants.sharedContainerURL.path,
            "stubdir": AppConstants.stubDirURL.path,
            "overrideDir": AppConstants.overrideDirURL.path,
            "socksLoopback": "127.0.0.1:10808",
            "appSettings": appSettings,
            "iosDecoyOpts": decoyOpts,
            "systemDns": dnsServers,
            "localAddresses": localIPs,
            "clipboard": clipboard
        ]
        let jsonData = (try? JSONSerialization.data(withJSONObject: state)) ?? Data("{}".utf8)
        let jsonLiteral = String(data: jsonData, encoding: .utf8) ?? "{}"
        return "window.__MV_IOS_BOOT__ = \(jsonLiteral);"
    }

    // MARK: - Shell Command Router (Safe Whitelisted Parser)

    private func handleExec(command: String, callback: String) {
        let cmd = command.trimmingCharacters(in: .whitespacesAndNewlines)

        // 1. writeFileB64 single-shot: umask 077; printf '%s' '<b64>' | base64 -d > '<path>' && chmod 600 '<path>'
        if let m = matchFirst(#"^umask\s+077;\s*printf\s+'%s'\s+'([A-Za-z0-9+/=]*)'\s*\|\s*base64\s+-d\s*>\s*'([^']+)'"#, in: cmd) {
            let b64 = m[1], path = m[2]
            guard isAllowedPath(path), let data = Data(base64Encoded: b64) else {
                return emitCallback(callback, args: [1, "", "invalid base64 or path"])
            }
            bgQueue.async {
                do {
                    let url = URL(fileURLWithPath: path)
                    try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
                    try data.write(to: url, options: .atomic)
                    if ["settings.base64", "active_config.txt", "config.v3.json"].contains(url.lastPathComponent) {
                        Task { @MainActor in VPNManager.shared.syncSettingsFromDisk() }
                    }
                    self.emitCallback(callback, args: [0, "", ""])
                } catch {
                    Task { @MainActor in
                        VPNManager.shared.lastError = "Write \(url.lastPathComponent): \(error.localizedDescription)"
                    }
                    self.emitCallback(callback, args: [1, "", error.localizedDescription])
                }
            }
            return
        }

        // 2. writeFileB64 chunked staging: umask 077; printf '%s' '<b64>' >|>> '<stage>'
        if let m = matchFirst(#"^umask\s+077;\s*printf\s+'%s'\s+'([A-Za-z0-9+/=]*)'\s*(>>?)\s*'([^']+)'$"#, in: cmd) {
            let b64 = m[1], op = m[2], stagePath = m[3]
            guard isAllowedPath(stagePath) else {
                return emitCallback(callback, args: [1, "", "disallowed stage path"])
            }
            stagedLock.lock()
            if op == ">" {
                stagedChunks[stagePath] = Data(b64.utf8)
            } else {
                var cur = stagedChunks[stagePath] ?? Data()
                cur.append(Data(b64.utf8))
                stagedChunks[stagePath] = cur
            }
            stagedLock.unlock()
            return emitCallback(callback, args: [0, "", ""])
        }

        // 3. writeFileB64 commit: umask 077; base64 -d '<stage>' > '<path>' ...
        if let m = matchFirst(#"^umask\s+077;\s*base64\s+-d\s+'([^']+)'\s*>\s*'([^']+)'"#, in: cmd) {
            let stagePath = m[1], targetPath = m[2]
            guard isAllowedPath(targetPath) else {
                return emitCallback(callback, args: [1, "", "disallowed target path"])
            }
            stagedLock.lock()
            let b64Data = stagedChunks.removeValue(forKey: stagePath)
            stagedLock.unlock()
            guard let b64Data,
                  let b64Str = String(data: b64Data, encoding: .utf8),
                  let decoded = Data(base64Encoded: b64Str) else {
                return emitCallback(callback, args: [1, "", "invalid staged base64"])
            }
            bgQueue.async {
                do {
                    let url = URL(fileURLWithPath: targetPath)
                    try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
                    try decoded.write(to: url, options: .atomic)
                    if ["settings.base64", "active_config.txt", "config.v3.json"].contains(url.lastPathComponent) {
                        Task { @MainActor in VPNManager.shared.syncSettingsFromDisk() }
                    }
                    self.emitCallback(callback, args: [0, "", ""])
                } catch {
                    Task { @MainActor in
                        VPNManager.shared.lastError = "Write \(url.lastPathComponent): \(error.localizedDescription)"
                    }
                    self.emitCallback(callback, args: [1, "", error.localizedDescription])
                }
            }
            return
        }

        // 4. cat '<path>' 2>/dev/null || echo '<fallback>'
        if let m = matchFirst(#"^cat\s+'([^']+)'\s+2>/dev/null(?:\s*\|\|\s*echo\s*(?:'([^']*)')?)?$"#, in: cmd) {
            let path = m[1], fb = m.count > 2 ? m[2] : ""
            guard isAllowedPath(path) else {
                return emitCallback(callback, args: [0, fb, ""])
            }
            bgQueue.async {
                if let text = try? String(contentsOfFile: path, encoding: .utf8), !text.isEmpty {
                    self.emitCallback(callback, args: [0, text, ""])
                } else {
                    self.emitCallback(callback, args: [0, fb.isEmpty ? "" : fb + "\n", ""])
                }
            }
            return
        }

        // 5. rm -f '<path>'
        if let m = matchFirst(#"^rm\s+-f\s+'([^']+)'"#, in: cmd) {
            let path = m[1]
            stagedLock.lock()
            stagedChunks.removeValue(forKey: path)
            stagedLock.unlock()
            if isAllowedPath(path) {
                try? FileManager.default.removeItem(atPath: path)
            }
            return emitCallback(callback, args: [0, "", ""])
        }

        // 6. proxy_control <verb> (quoted or unquoted binary path)
        if let m = matchFirst(#"xhuskydg_helper['"]?\s+proxy_control\s+([a-z_]+)(?:\s+([0-9]+))?"#, in: cmd) {
            let verb = m[1]
            let arg = m.count > 2 ? m[2] : ""
            handleProxyControl(verb: verb, arg: arg, callback: callback)
            return
        }

        // 7. dnsjson '<domain>' '<server>'
        if let m = matchFirst(#"xhuskydg_helper['"]?\s+dnsjson\s+'([^']+)'\s+'([^']*)'"#, in: cmd) {
            let domain = m[1]
            bgQueue.async {
                let json = self.resolveHostJSON(domain)
                self.emitCallback(callback, args: [0, json, ""])
            }
            return
        }

        // 8. tail -n N <log> / : > <log>
        if let m = matchFirst(#"^tail\s+-n\s+([0-9]{1,4})\s+'([^']+)'"#, in: cmd) {
            let lines = Int(m[1]) ?? 200
            handleProxyControl(verb: "log_read", arg: "\(lines)", callback: callback)
            return
        }
        if cmd.hasPrefix(": > ") {
            handleProxyControl(verb: "log_flush", arg: "", callback: callback)
            return
        }

        // 9. tcping 'host' port timeoutMs
        if let m = matchFirst(#"xhuskydg_helper['"]?\s+tcping\s+'([^']+)'\s+([0-9]{1,5})\s+([0-9]{1,5})"#, in: cmd) {
            let host = m[1], port = Int(m[2]) ?? 443, timeoutMs = Int(m[3]) ?? 3000
            bgQueue.async {
                let hosts = host.split(separator: ",").map(String.init)
                var best = -1
                for h in hosts {
                    let ms = LibxrayTCPing(h, port, timeoutMs)
                    if ms > 0 { best = ms; break }
                }
                self.emitCallback(callback, args: [best > 0 ? 0 : 1, "\(best)", ""])
            }
            return
        }

        // 10. if [ -f '<path>' ]; then echo 1; cat '<path>'; else echo 0; fi
        if let m = matchFirst(#"^if\s+\[\s+-f\s+'([^']+)'\s+\];\s*then\s+echo\s+1;\s*cat\s+'[^']+';\s*else\s+echo\s+0;\s*fi$"#, in: cmd) {
            let path = m[1]
            if isAllowedPath(path), let txt = try? String(contentsOfFile: path, encoding: .utf8) {
                return emitCallback(callback, args: [0, "1\n" + txt, ""])
            }
            return emitCallback(callback, args: [0, "0\n", ""])
        }

        // 11. Geo assets listing / mkdir / version / file exists checks
        if cmd.contains("location_assets") && cmd.contains("*.dat") {
            let list = listGeoDatFiles()
            return emitCallback(callback, args: [0, list, ""])
        }
        if cmd.hasPrefix("grep -m1 '^version='") {
            return emitCallback(callback, args: [0, "1.0.0-ios\n", ""])
        }
        if cmd.hasPrefix("mkdir -p ") || cmd.hasPrefix("rm -rf ") {
            return emitCallback(callback, args: [0, "", ""])
        }
        if cmd.contains("&& echo 1 || echo 0") {
            return emitCallback(callback, args: [0, "0\n", ""])
        }

        emitCallback(callback, args: [0, "", ""])
    }

    private func handleProxyControl(verb: String, arg: String, callback: String) {
        switch verb {
        case "status":
            Task { @MainActor in
                let running = VPNManager.shared.isConnected
                self.emitCallback(callback, args: [running ? 0 : 1, running ? "running\n" : "stopped\n", ""])
            }
        case "reapply":
            // main.js invokes reapply right BEFORE applyActiveConfig writes config.v3.json;
            // restart/start will follow immediately after the file write completes.
            emitCallback(callback, args: [0, "", ""])
        case "start", "restart":
            Task { @MainActor in
                let res = await VPNManager.shared.startOrRestartAndAwait(timeoutSeconds: 8.0)
                if res.ok {
                    self.emitCallback(callback, args: [0, "running\n", ""])
                } else {
                    self.emitCallback(callback, args: [2, "stopped\n", res.error ?? "start failed"])
                }
            }
        case "stop":
            Task { @MainActor in
                VPNManager.shared.stopVPN()
                self.emitCallback(callback, args: [0, "stopped\n", ""])
            }
        case "reload":
            Task { @MainActor in
                await VPNManager.shared.restartOrReloadVPN()
                self.emitCallback(callback, args: [0, "running\n", ""])
            }
        case "log_read":
            let lines = Int(arg) ?? 200
            Task { @MainActor in
                VPNManager.shared.sendIPC(TunnelIPCMessage(action: .readLog, lines: lines)) { data in
                    if let data, let txt = String(data: data, encoding: .utf8), !txt.isEmpty {
                        self.emitCallback(callback, args: [0, txt, ""])
                    } else {
                        let fallback = (try? String(contentsOf: AppConstants.xrayLogURL, encoding: .utf8)) ?? ""
                        self.emitCallback(callback, args: [0, fallback, ""])
                    }
                }
            }
        case "log_flush":
            try? "".write(to: AppConstants.xrayLogURL, atomically: true, encoding: .utf8)
            Task { @MainActor in
                VPNManager.shared.sendIPC(TunnelIPCMessage(action: .clearLog)) { _ in
                    self.emitCallback(callback, args: [0, "", ""])
                }
            }
        case "traffic_poll", "traffic_readonly":
            Task { @MainActor in
                let s = VPNManager.shared.stats
                let line = "total \(s.txBytes) \(s.rxBytes)\n"
                self.emitCallback(callback, args: [0, line, ""])
            }
        default:
            emitCallback(callback, args: [0, "", ""])
        }
    }

    // MARK: - HTTP Bridge (Subscriptions & Geo Assets)

    private func handleHTTPRequest(optionsJSON: String, callback: String) {
        guard let optsData = optionsJSON.data(using: .utf8),
              let opts = try? JSONSerialization.jsonObject(with: optsData) as? [String: Any],
              let urlStr = opts["url"] as? String,
              let url = URL(string: urlStr) else {
            return emitCallback(callback, args: [1, "", "{\"ok\":false,\"error\":\"invalid url\"}"])
        }
        var req = URLRequest(url: url, timeoutInterval: 25)
        req.httpMethod = (opts["method"] as? String ?? "GET").uppercased()
        if let headers = opts["headers"] as? [String: String] {
            for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
        }
        if let bodyStr = opts["body"] as? String {
            req.httpBody = bodyStr.data(using: .utf8)
        }

        let started = Date()
        URLSession.shared.dataTask(with: req) { data, resp, err in
            if let err {
                let meta = "{\"ok\":false,\"error\":\(self.jsonString(err.localizedDescription))}"
                self.emitCallback(callback, args: [1, "", meta])
                return
            }
            let ttfbMs = max(1, Int(Date().timeIntervalSince(started) * 1000))
            let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
            let body = data.flatMap { String(data: $0, encoding: .utf8) } ?? ""
            let meta = "{\"ok\":\(status >= 200 && status < 400),\"status\":\(status),\"ttfbMs\":\(ttfbMs)}"
            self.emitCallback(callback, args: [status >= 200 && status < 400 ? 0 : 1, body, meta])
        }.resume()
    }

    private func handleHTTPDownload(optionsJSON: String, callback: String) {
        guard let optsData = optionsJSON.data(using: .utf8),
              let opts = try? JSONSerialization.jsonObject(with: optsData) as? [String: Any],
              let urlStr = opts["url"] as? String,
              let url = URL(string: urlStr) else {
            return emitCallback(callback, args: [1, "", "{\"ok\":false,\"error\":\"invalid url\"}"])
        }
        URLSession.shared.downloadTask(with: url) { tmpURL, resp, err in
            if let err {
                self.emitCallback(callback, args: [1, "", "{\"ok\":false,\"error\":\(self.jsonString(err.localizedDescription))}"])
                return
            }
            guard let tmpURL else {
                self.emitCallback(callback, args: [1, "", "{\"ok\":false,\"error\":\"empty file\"}"])
                return
            }
            let dest = AppConstants.geoAssetsDirURL.appendingPathComponent(url.lastPathComponent.isEmpty ? "geo.dat" : url.lastPathComponent)
            try? FileManager.default.removeItem(at: dest)
            do {
                try FileManager.default.moveItem(at: tmpURL, to: dest)
                let size = (try? FileManager.default.attributesOfItem(atPath: dest.path)[.size] as? Int64) ?? 0
                self.emitCallback(callback, args: [0, dest.path, "{\"ok\":true,\"size\":\(size)}"])
            } catch {
                self.emitCallback(callback, args: [1, "", "{\"ok\":false,\"error\":\(self.jsonString(error.localizedDescription))}"])
            }
        }.resume()
    }

    private func handleLatencyProbe(url: String, timeoutMs: Int, callback: String) {
        bgQueue.async {
            let cfg = (try? String(contentsOf: AppConstants.configJSONURL, encoding: .utf8)) ?? ""
            let opts = (try? String(contentsOf: AppConstants.decoyOptionsURL, encoding: .utf8)) ?? "{}"
            let ms = cfg.isEmpty ? -1 : LibxrayProbeNodeLatency(cfg, opts, url, timeoutMs)
            self.emitCallback(callback, args: [ms])
        }
    }

    // MARK: - Helpers

    private func resolveHostJSON(_ domain: String) -> String {
        var v4: [String] = []
        var v6: [String] = []
        var hints = addrinfo(
            ai_flags: 0,
            ai_family: AF_UNSPEC,
            ai_socktype: SOCK_STREAM,
            ai_protocol: 0,
            ai_addrlen: 0,
            ai_canonname: nil,
            ai_addr: nil,
            ai_next: nil
        )
        var res: UnsafeMutablePointer<addrinfo>?
        if getaddrinfo(domain, nil, &hints, &res) == 0, let first = res {
            defer { freeaddrinfo(first) }
            var cur: UnsafeMutablePointer<addrinfo>? = first
            while let p = cur {
                if let sa = p.pointee.ai_addr {
                    var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    if getnameinfo(sa, socklen_t(p.pointee.ai_addrlen), &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NUMERICHOST) == 0 {
                        let ip = String(cString: hostBuf)
                        if p.pointee.ai_family == AF_INET, !v4.contains(ip) {
                            v4.append(ip)
                        } else if p.pointee.ai_family == AF_INET6, !v6.contains(ip) {
                            v6.append(ip)
                        }
                    }
                }
                cur = p.pointee.ai_next
            }
        }
        let obj: [String: Any] = ["ipv4": v4, "ipv6": v6]
        guard let data = try? JSONSerialization.data(withJSONObject: obj),
              let s = String(data: data, encoding: .utf8) else {
            return "{\"ipv4\":[],\"ipv6\":[]}"
        }
        return s
    }

    private func isAllowedPath(_ rawPath: String) -> Bool {
        func norm(_ p: String) -> String {
            var s = URL(fileURLWithPath: p).standardizedFileURL.path
            if s.hasPrefix("/private/var/") {
                s = String(s.dropFirst("/private".count))
            }
            return s
        }
        let std = norm(rawPath)
        let base = norm(AppConstants.sharedContainerURL.path)
        return std == base || std.hasPrefix(base + "/")
    }

    private func listGeoDatFiles() -> String {
        let fm = FileManager.default
        guard let items = try? fm.contentsOfDirectory(at: AppConstants.geoAssetsDirURL, includingPropertiesForKeys: [.fileSizeKey]) else {
            return ""
        }
        return items.filter { $0.pathExtension == "dat" }.compactMap { url in
            let sz = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
            return "\(url.lastPathComponent)\t\(sz)"
        }.joined(separator: "\n")
    }

    private func currentSystemDNSServers() -> [String] {
        // Fallback standard resolvers if network path interface queries aren't populated.
        return ["1.1.1.1", "8.8.8.8"]
    }

    private func currentLocalIPAddresses() -> [String] {
        var addrs: [String] = []
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return addrs }
        defer { freeifaddrs(ifaddr) }
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let p = ptr {
            if let sa = p.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) {
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(sa, socklen_t(sa.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let ip = String(cString: host)
                    if !ip.hasPrefix("127.") { addrs.append(ip) }
                }
            }
            ptr = p.pointee.ifa_next
        }
        return addrs
    }

    private func emitCallback(_ callbackName: String, args: [Any]) {
        guard !callbackName.isEmpty else { return }
        let encodedArgs = args.map { arg -> String in
            if let num = arg as? Int { return "\(num)" }
            return jsonString(String(describing: arg))
        }.joined(separator: ", ")
        let js = "if (typeof window[\(jsonString(callbackName))] === 'function') { window[\(jsonString(callbackName))](\(encodedArgs)); }"
        DispatchQueue.main.async { [weak self] in
            self?.webView?.evaluateJavaScript(js, completionHandler: nil)
        }
    }

    private func jsonString(_ value: String) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: [value]),
              let arrStr = String(data: data, encoding: .utf8),
              arrStr.count >= 2 else { return "\"\"" }
        return String(arrStr.dropFirst().dropLast())
    }

    private func matchFirst(_ pattern: String, in input: String) -> [String]? {
        guard let regex = try? NSRegularExpression(pattern: pattern),
              let match = regex.firstMatch(in: input, range: NSRange(input.startIndex..., in: input)) else {
            return nil
        }
        return (0..<match.numberOfRanges).map { idx in
            let r = match.range(at: idx)
            guard r.location != NSNotFound, let range = Range(r, in: input) else { return "" }
            return String(input[range])
        }
    }
}
