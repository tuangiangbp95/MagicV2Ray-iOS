package libxray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/magicv2ray/xray-decoy-ios/decoy"
	"github.com/magicv2ray/xray-decoy-ios/tun"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/transport/internet"
)

// PacketHandler mirrors tun.PacketSink with gomobile-compatible types.
type PacketHandler interface {
	WritePacket(pkt []byte, proto int32)
}

var (
	runtimeMu    sync.Mutex
	activeXray   *core.Instance
	activeStack  *tun.Stack
	decoyEngine  = decoy.NewEngine()
	activeDialer = &decoySystemDialer{engine: decoyEngine}
)

func init() {
	internet.UseAlternativeSystemDialer(activeDialer)
}

type decoySystemDialer struct {
	engine *decoy.Engine
	mu     sync.RWMutex
	rules  []decoy.Rule
	dnsIPs map[string][]string
}

func (d *decoySystemDialer) SetRules(rules []decoy.Rule) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rules = append([]decoy.Rule(nil), rules...)
	d.dnsIPs = make(map[string][]string)
	for _, r := range rules {
		if net.ParseIP(r.TargetHost) == nil {
			if ips, err := net.LookupHost(r.TargetHost); err == nil {
				d.dnsIPs[r.TargetHost] = ips
			}
		}
	}
}

func (d *decoySystemDialer) DestIpAddress() net.IP {
	return nil
}

func (d *decoySystemDialer) MergeRules(extra []decoy.Rule) {
	if len(extra) == 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dnsIPs == nil {
		d.dnsIPs = make(map[string][]string)
	}
	for _, r := range extra {
		d.rules = append(d.rules, r)
		if net.ParseIP(r.TargetHost) == nil {
			if ips, err := net.LookupHost(r.TargetHost); err == nil {
				d.dnsIPs[r.TargetHost] = ips
			}
		}
	}
}
	return nil
}

func (d *decoySystemDialer) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	network := "tcp"
	if dest.Network == xnet.Network_UDP {
		network = "udp"
	}
	addr := net.JoinHostPort(dest.Address.String(), dest.Port.String())
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	if src != nil && src.Family().IsIP() {
		if network == "tcp" {
			dialer.LocalAddr = &net.TCPAddr{IP: src.IP()}
		} else {
			dialer.LocalAddr = &net.UDPAddr{IP: src.IP()}
		}
	}
	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if dest.Network != xnet.Network_TCP {
		return conn, nil
	}

	d.mu.RLock()
	rules := d.rules
	dnsIPs := d.dnsIPs
	d.mu.RUnlock()

	if rule, ok := matchRule(rules, dest.Address.String(), int(dest.Port), dnsIPs); ok {
		return d.engine.WrapConn(conn, addr, rule), nil
	}
	return conn, nil
}

// StartTunnel parses Magic V2Ray's config JSON, configures the iOS Decoy SNI
// rules, starts Xray-core, and attaches the gVisor packet stack to handler.
func StartTunnel(configJSON string, iosOptsJSON string, handler PacketHandler) error {
	runtimeMu.Lock()
	defer runtimeMu.Unlock()

	stopLocked()

	var opts IOSDecoyOptions
	if strings.TrimSpace(iosOptsJSON) != "" {
		_ = json.Unmarshal([]byte(iosOptsJSON), &opts)
	}
	prepared, err := PreprocessConfig(configJSON, opts)
	if err != nil {
		return err
	}

	activeDialer.SetRules(prepared.Rules)

	cfg, err := core.LoadConfig("json", strings.NewReader(prepared.CleanJSON))
	if err != nil {
		return fmt.Errorf("xray load config: %w", err)
	}
	inst, err := core.New(cfg)
	if err != nil {
		return fmt.Errorf("xray new instance: %w", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return fmt.Errorf("xray start: %w", err)
	}

	stk, err := tun.New(prepared.MTU, inst, handler)
	if err != nil {
		_ = inst.Close()
		return fmt.Errorf("tun start: %w", err)
	}

	activeXray = inst
	activeStack = stk
	return nil
}

// StopTunnel tears down the gVisor stack and Xray-core instance cleanly.
func StopTunnel() {
	runtimeMu.Lock()
	defer runtimeMu.Unlock()
	stopLocked()
}

func stopLocked() {
	if activeStack != nil {
		activeStack.Close()
		activeStack = nil
	}
	if activeXray != nil {
		_ = activeXray.Close()
		activeXray = nil
	}
}

// PushPacket feeds one raw IPv4/IPv6 packet from NEPacketTunnelFlow into gVisor.
func PushPacket(pkt []byte) {
	runtimeMu.Lock()
	stk := activeStack
	runtimeMu.Unlock()
	if stk != nil {
		stk.PushPacket(pkt)
	}
}

// QueryStatsJSON returns live tunnel byte counters and Decoy SNI telemetry as JSON.
func QueryStatsJSON() string {
	runtimeMu.Lock()
	stk := activeStack
	running := activeXray != nil && stk != nil
	runtimeMu.Unlock()

	var tx, rx int64
	if stk != nil {
		tx = stk.TxBytes.Load()
		rx = stk.RxBytes.Load()
	}

	payload := struct {
		Running bool            `json:"running"`
		TxBytes int64           `json:"txBytes"`
		RxBytes int64           `json:"rxBytes"`
		Decoy   decoy.Telemetry `json:"decoy"`
	}{
		Running: running,
		TxBytes: tx,
		RxBytes: rx,
		Decoy:   decoyEngine.Snapshot(),
	}
	b, _ := json.Marshal(payload)
	return string(b)
}

// ProbeNodeLatency spins up an ephemeral Xray instance for one node config,
// dials targetURL (e.g. http://cp.cloudflare.com/generate_204) through SOCKS5 or
// core.Dial, and returns latency in milliseconds (-1 on failure).
func ProbeNodeLatency(configJSON string, iosOptsJSON string, targetURL string, timeoutMs int) int {
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	if targetURL == "" {
		targetURL = "http://cp.cloudflare.com/generate_204"
	}

	var opts IOSDecoyOptions
	if strings.TrimSpace(iosOptsJSON) != "" {
		_ = json.Unmarshal([]byte(iosOptsJSON), &opts)
	}
	prepared, err := PreprocessConfig(configJSON, opts)
	if err != nil {
		return -1
	}

	runtimeMu.Lock()
	tunnelIdle := activeXray == nil
	runtimeMu.Unlock()
	if tunnelIdle {
		activeDialer.SetRules(prepared.Rules)
	} else {
		activeDialer.MergeRules(prepared.Rules)
	}

	cfg, err := core.LoadConfig("json", strings.NewReader(prepared.CleanJSON))
	if err != nil {
		return -1
	}
	inst, err := core.New(cfg)
	if err != nil {
		return -1
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return -1
	}
	defer inst.Close()

	u, err := url.Parse(targetURL)
	if err != nil {
		return -1
	}
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	if p := u.Port(); p != "" {
		if n, perr := net.LookupPort("tcp", p); perr == nil {
			port = n
		}
	}

	timeout := time.Duration(timeoutMs) * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(c context.Context, network, addr string) (net.Conn, error) {
				h, pStr, _ := net.SplitHostPort(addr)
				pNum := port
				if pStr != "" {
					if v, err := net.LookupPort("tcp", pStr); err == nil {
						pNum = v
					}
				}
				return core.Dial(c, inst, xnet.TCPDestination(xnet.ParseAddress(h), xnet.Port(pNum)))
			},
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return -1
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return -1
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 500 {
		return -1
	}
	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms
}

// TCPing measures direct TCP connect latency in milliseconds (-1 on timeout/error).
func TCPing(host string, port int, timeoutMs int) int {
	if timeoutMs <= 0 {
		timeoutMs = 3000
	}
	if host == "" || port <= 0 || port > 65535 {
		return -1
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	start := time.Now()
	c, err := net.DialTimeout("tcp", addr, time.Duration(timeoutMs)*time.Millisecond)
	if err != nil {
		return -1
	}
	_ = c.Close()
	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms
}

func Version() string {
	return "MagicV2Ray-iOS-Decoy/1.0.0"
}

var _ = errors.New
