import SwiftUI
import WebKit

struct WebViewContainer: UIViewRepresentable {
    @ObservedObject var vpnManager: VPNManager

    func makeCoordinator() -> Coordinator {
        Coordinator()
    }

    func makeUIView(context: Context) -> WKWebView {
        let ucc = WKUserContentController()
        let bridge = context.coordinator.bridge

        // 1. Inject synchronous bootstrap constants before ios-shim.js runs.
        let bootScript = WKUserScript(
            source: bridge.buildBootstrapScript(),
            injectionTime: .atDocumentStart,
            forMainFrameOnly: true
        )
        ucc.addUserScript(bootScript)

        // 2. Inject ios-shim.js at document start so window.ksu exists before vars.js / helper.js.
        if let shimURL = Bundle.main.url(forResource: "ios-shim", withExtension: "js"),
           let shimSource = try? String(contentsOf: shimURL, encoding: .utf8) {
            ucc.addUserScript(WKUserScript(
                source: shimSource,
                injectionTime: .atDocumentStart,
                forMainFrameOnly: true
            ))
        }

        ucc.add(bridge, name: "magicV2Ray")

        let cfg = WKWebViewConfiguration()
        cfg.userContentController = ucc
        cfg.allowsInlineMediaPlayback = true

        let webView = WKWebView(frame: .zero, configuration: cfg)
        webView.isOpaque = false
        webView.backgroundColor = .clear
        webView.scrollView.contentInsetAdjustmentBehavior = .automatic
        bridge.attach(to: webView)
        context.coordinator.webView = webView

        if let indexURL = Bundle.main.url(forResource: "index", withExtension: "html", subdirectory: "webroot") {
            webView.loadFileURL(indexURL, allowingReadAccessTo: indexURL.deletingLastPathComponent())
        }
        return webView
    }

    func updateUIView(_ uiView: WKWebView, context: Context) {
        // Push live tunnel stats + Decoy SNI telemetry into window.__MV_IOS_STATS__
        let snapshot = vpnManager.stats
        if let data = try? JSONEncoder().encode(snapshot),
           let json = String(data: data, encoding: .utf8) {
            let connected = vpnManager.isConnected ? "true" : "false"
            let js = """
            window.__MV_IOS_STATS__ = \(json);
            if (window.__MV_PREV_CONNECTED__ !== \(connected)) {
                window.__MV_PREV_CONNECTED__ = \(connected);
                if (typeof updateStatusDisplay === 'function') { updateStatusDisplay(); }
            }
            """
            uiView.evaluateJavaScript(js, completionHandler: nil)
        }
    }

    final class Coordinator {
        let bridge = WebUIBridge()
        weak var webView: WKWebView?
    }
}
