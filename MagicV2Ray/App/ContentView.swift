import SwiftUI

struct ContentView: View {
    @StateObject private var vpnManager = VPNManager.shared
    @State private var selectedTab = 0

    var body: some View {
        TabView(selection: $selectedTab) {
            NativeDashboardView(vpnManager: vpnManager) {
                selectedTab = 1
            }
            .tabItem {
                Label("VPN", systemImage: "bolt.shield")
            }
            .tag(0)

            WebViewContainer(vpnManager: vpnManager)
                .ignoresSafeArea(.container, edges: .bottom)
                .tabItem {
                    Label("Control Board", systemImage: "square.grid.2x2")
                }
                .tag(1)
        }
    }
}
