import SwiftUI

struct NativeDashboardView: View {
    @ObservedObject var vpnManager: VPNManager
    var onOpenControlBoard: () -> Void

    @State private var importFeedback: String?

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                connectionCard
                decoySniCard
                telemetryCard
                quickActionsCard
            }
            .padding()
        }
        .background(Color(.systemGroupedBackground))
    }

    private var connectionCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Magic V2Ray")
                        .font(.title2.bold())
                    Text(vpnManager.activeProfileLabel)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer()
                StatusPill(statusText: vpnManager.statusText, isConnected: vpnManager.isConnected)
            }

            HStack(spacing: 12) {
                Button {
                    Task {
                        if vpnManager.isConnected {
                            vpnManager.stopVPN()
                        } else {
                            await vpnManager.startVPN()
                        }
                    }
                } label: {
                    Label(
                        vpnManager.isConnected ? "Disconnect" : "Connect VPN",
                        systemImage: vpnManager.isConnected ? "stop.circle.fill" : "play.circle.fill"
                    )
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 12)
                }
                .buttonStyle(.borderedProminent)
                .tint(vpnManager.isConnected ? .red : .green)
                .disabled(vpnManager.isBusy)
            }

            if let err = vpnManager.lastError {
                Text(err)
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            HStack {
                StatMetric(title: "Upload", rate: formatRate(vpnManager.uploadRateBps), total: formatBytes(vpnManager.stats.txBytes))
                Divider().frame(height: 36)
                StatMetric(title: "Download", rate: formatRate(vpnManager.downloadRateBps), total: formatBytes(vpnManager.stats.rxBytes))
            }
        }
        .padding()
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 16))
    }

    private var decoySniCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Auto Spoof SNI (decoy222)", systemImage: "shield.lefthalf.filled")
                    .font(.headline)
                Spacer()
                Toggle("", isOn: Binding(
                    get: { vpnManager.autoSpoofSNI },
                    set: { vpnManager.updateAutoSpoofSNI($0) }
                ))
                .labelsHidden()
            }

            Text("Wait for decoy SNI bait to complete on the wire before sending the real TLS ClientHello.")
                .font(.caption)
                .foregroundStyle(.secondary)

            Divider()

            VStack(alignment: .leading, spacing: 6) {
                Text("iOS Decoy Wait Mode")
                    .font(.subheadline.weight(.medium))
                Picker("Decoy Wait Mode", selection: Binding(
                    get: { vpnManager.decoyOptions.waitMode },
                    set: { mode in
                        var opts = vpnManager.decoyOptions
                        opts.waitMode = mode
                        vpnManager.saveDecoyOptions(opts)
                    }
                )) {
                    ForEach(DecoyWaitMode.allCases) { mode in
                        Text(mode.displayName).tag(mode)
                    }
                }
                .pickerStyle(.menu)

                Text(vpnManager.decoyOptions.waitMode.shortDescription)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            Toggle("Pair with TLS Fragment after Decoy", isOn: Binding(
                get: { vpnManager.decoyOptions.fragmentAfterDecoy },
                set: { frag in
                    var opts = vpnManager.decoyOptions
                    opts.fragmentAfterDecoy = frag
                    vpnManager.saveDecoyOptions(opts)
                }
            ))
            .font(.subheadline)
        }
        .padding()
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 16))
    }

    private var telemetryCard: some View {
        let d = vpnManager.stats.decoy
        return VStack(alignment: .leading, spacing: 10) {
            Text("Decoy SNI Telemetry")
                .font(.headline)
            Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 6) {
                GridRow {
                    Text("Baits Sent / OK").foregroundStyle(.secondary)
                    Text("\(d.decoysSent) / \(d.decoysSucceeded)")
                }
                GridRow {
                    Text("Last Spoof SNI").foregroundStyle(.secondary)
                    Text(d.lastSpoofDomain.isEmpty ? "—" : d.lastSpoofDomain)
                }
                GridRow {
                    Text("Measured Hops / TTL").foregroundStyle(.secondary)
                    Text(d.lastDecoyTtl > 0 ? "\(d.lastHopCount) hops / TTL \(d.lastDecoyTtl)" : "—")
                }
                GridRow {
                    Text("Bait Wait Duration").foregroundStyle(.secondary)
                    Text(d.lastWaitMs > 0 ? "\(d.lastWaitMs) ms" : "—")
                }
            }
            .font(.caption)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding()
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 16))
    }

    private var quickActionsCard: some View {
        VStack(spacing: 10) {
            Button {
                onOpenControlBoard()
            } label: {
                Label("Open Full Magic V2Ray Control Board", systemImage: "slider.horizontal.3")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)

            if let importFeedback {
                Text(importFeedback)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding()
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 16))
    }

    private func formatRate(_ bps: Double) -> String {
        if bps < 1024 { return String(format: "%.0f B/s", bps) }
        if bps < 1024 * 1024 { return String(format: "%.1f KB/s", bps / 1024) }
        return String(format: "%.2f MB/s", bps / (1024 * 1024))
    }

    private func formatBytes(_ bytes: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: bytes, countStyle: .binary)
    }
}

private struct StatusPill: View {
    let statusText: String
    let isConnected: Bool

    var body: some View {
        Text(statusText)
            .font(.caption.bold())
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background((isConnected ? Color.green : Color.secondary).opacity(0.18), in: Capsule())
            .foregroundStyle(isConnected ? .green : .secondary)
    }
}

private struct StatMetric: View {
    let title: String
    let rate: String
    let total: String

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text(rate).font(.subheadline.bold().monospacedDigit())
            Text(total).font(.caption2).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
