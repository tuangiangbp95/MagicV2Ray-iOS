# Magic V2Ray for iOS (Decoy SNI / Auto Spoof SNI Edition)

iOS VPN client (`NEPacketTunnelProvider` + Go `xray-core` + `gVisor` TUN netstack + bundled Magic V2Ray Control Board) implementing **Auto Spoof SNI (`decoy222`)** and bait-before-data SNI sequencing on iOS.

## Architecture

1. **Go Core (`Core/xray-decoy-ios/`)**:
   - `decoy/tls_hello.go`: Parses TLS `ClientHello` records and constructs exact-length decoy `ClientHello` packets (`BuildDecoyClientHello`) with randomized `Random`/`SessionID` and spoofed SNI (`www.speedtest.net`, etc.), plus HTTP decoy builder (`BuildDecoyHTTPRequest`).
   - `decoy/platform_darwin.go`: Darwin/XNU socket engine using `IP_TTL` / `IPV6_UNICAST_HOPS` binary-search hop probing (`measureHopDarwin`), `ioctl(FIONWRITE)` + `getsockopt(IPPROTO_TCP, TCP_CONNECTION_INFO)` (`tcpi_srtt`, `tcpi_rttvar`) completion waiting (`waitSentDarwin`), and `SO_LINGER` teardown.
   - `decoy/engine.go`: Wraps outbound TLS TCP connections via `internet.UseAlternativeSystemDialer` (`iosbridge.go`) and executes the configured iOS Decoy Wait Mode **before** sending the real TLS `ClientHello`:
     - `bait-ttl` (default): Dials a bait TCP socket to `dstIP:port` with `IP_TTL < hops`, writes the exact-length decoy `ClientHello`, waits until `FIONWRITE == 0` and `(SRTT + RTTVAR)` elapses so the decoy SNI hits the middlebox and expires before the server, aborts the bait socket, then sends the real `ClientHello` (optionally fragmented).
     - `bait-handshake`: Completes a decoy TLS `ClientHello` / `ServerHello` exchange on `dstIP:port` before sending the real `ClientHello`.
     - `sendfile-probe`: Attempts XNU `sendfile` same-connection probe with automatic fallback to `bait-ttl` via `TTLCache`.
   - `tun/stack.go`: `gVisor` L3/L4 packet stack bridging `NEPacketTunnelFlow` packets into `xray-core` (`core.Dial` with `inboundTag = "tun-in"` so Magic V2Ray DNS hijack and routing rules apply identically).
   - `config_prep.go`: Extracts `tlsSettings.spoof`, `spoofMethod`, `spoofCount`, `spoofTTL` from Magic V2Ray's `config.v3.json` and strips non-upstream keys so stock `xray-core` loads cleanly.

2. **iOS App & NetworkExtension (`MagicV2Ray/` + `MagicV2RayTunnel/`)**:
   - `MagicV2Ray/App/`: Native SwiftUI VPN toggle, live upload/download telemetry, **Auto Spoof SNI (`decoy222`)** switch, **iOS Decoy SNI Wait Mode** picker, and Decoy SNI telemetry card.
   - `MagicV2Ray/Bridge/` + `MagicV2Ray/Resources/ios-shim.js`: Hosts the full Magic V2Ray Control Board (`webroot/index.html`) inside `WKWebView`, bridging `window.ksu` calls to `AppConstants` App Group storage, `URLSession`, `LibXray`, and `VPNManager`.
   - `MagicV2RayTunnel/PacketTunnelProvider.swift`: Runs `LibXray` inside `NEPacketTunnelProvider` with MTU, LAN bypass `excludedRoutes`, DNS, and live IPC telemetry.

## Technical Note on iOS Kernel Boundaries

- On Linux (`memfd_create` + `vmsplice` + `SIOCOUTQNSD`) and Windows (`WinDivert` / `TransmitFile`), `decoy222` mutates zero-copy send buffers in-place so TCP RTO retransmits the real `ClientHello` on the exact same TCP sequence numbers.
- On non-jailbroken iOS (`NEPacketTunnelProvider` sandbox):
  - `SOCK_RAW` for TCP/IP returns `EPERM`.
  - XNU lacks `memfd_create` / `vmsplice` and copies small `sendfile()` payloads into `mbuf` clusters in `so_snd`, so an unprivileged app cannot mutate already-queued TCP `mbuf` bytes mid-RTO on the same sequence number.
- Therefore, `MagicV2Ray-iOS` implements true **wait-for-decoy-then-send** (`bait-ttl` via `IP_TTL` + `FIONWRITE` + `TCP_CONNECTION_INFO`, and `bait-handshake`), optionally paired with **TLS ClientHello fragmentation** on the real socket so middleboxes that whitelist `(srcIP, dstIP)` or inspect unfragmented SNIs pass the connection cleanly.

## Build on macOS (Xcode 15+ & iOS 15+)

Prerequisites:
- Xcode 15+ with iOS SDK
- Go 1.24+
- `xcodegen` (`brew install xcodegen`)
- Apple Developer account with **Network Extensions (`packet-tunnel-provider`)** and **App Groups (`group.com.magicv2ray.ios`)** capabilities (or TrollStore/AltStore signing matching your team ID).

```bash
cd MagicV2Ray-iOS
chmod +x scripts/build_core.sh scripts/generate_project.sh
./scripts/generate_project.sh
open MagicV2Ray.xcodeproj
```

Before archiving or running on device:
1. Select your **Development Team** on both `MagicV2Ray` and `MagicV2RayTunnel` targets.
2. Ensure Bundle IDs (`com.magicv2ray.ios` / `com.magicv2ray.ios.tunnel`) and App Group (`group.com.magicv2ray.ios`) match your provisioning profiles.
3. Build & run `MagicV2Ray` on a physical iPhone (NetworkExtension `NEPacketTunnelProvider` requires a real device or simulator with limitations).
