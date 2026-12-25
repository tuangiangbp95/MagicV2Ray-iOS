package libxray

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/magicv2ray/xray-decoy-ios/decoy"
)

var privateCIDRs = []string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"100.64.0.0/10",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
}

// IOSDecoyOptions carries iOS-specific Decoy SNI wait preferences saved from UI.
type IOSDecoyOptions struct {
	WaitMode           decoy.WaitMode `json:"waitMode"`
	FragmentAfterDecoy bool           `json:"fragmentAfterDecoy"`
	BaitTimeoutMs      int            `json:"baitTimeoutMs"`
}

// PreparedConfig holds the cleaned Xray-core JSON (safe for upstream xray-core
// deserializers) together with extracted decoy222 rules and MTU.
type PreparedConfig struct {
	CleanJSON string
	Rules     []decoy.Rule
	MTU       int
}

func hasGeoAsset(filename string) bool {
	dir := strings.TrimSpace(os.Getenv("XRAY_LOCATION_ASSET"))
	if dir == "" {
		return false
	}
	st, err := os.Stat(filepath.Join(dir, filename))
	return err == nil && !st.IsDir() && st.Size() > 0
}

// PreprocessConfig extracts Magic V2Ray's custom tlsSettings/realitySettings
// spoof fields (`spoof`, `spoofMethod`, `spoofCount`, `spoofTTL`), strips Android
// Linux-only `tun` inbound (handled instead by gVisor NEPacketTunnelFlow),
// resolves missing geoip/geosite assets safely, and returns clean Xray JSON.
func PreprocessConfig(rawJSON string, opts IOSDecoyOptions) (*PreparedConfig, error) {
	var root map[string]any
	if err := json.Unmarshal([]byte(rawJSON), &root); err != nil {
		return nil, fmt.Errorf("invalid xray json: %w", err)
	}
	delete(root, "_mv_dyn_dns")

	mtu := 1350
	if inbounds, ok := root["inbounds"].([]any); ok {
		kept := make([]any, 0, len(inbounds))
		for _, item := range inbounds {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if proto, _ := m["protocol"].(string); proto == "tun" {
				if st, ok := m["settings"].(map[string]any); ok {
					if v, ok := asInt(st["MTU"]); ok && v >= 1280 {
						mtu = v
					} else if v, ok := asInt(st["mtu"]); ok && v >= 1280 {
						mtu = v
					}
				}
				continue
			}
			kept = append(kept, m)
		}
		root["inbounds"] = kept
	}

	var rules []decoy.Rule
	if outbounds, ok := root["outbounds"].([]any); ok {
		for _, item := range outbounds {
			ob, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if r := extractAndStripSpoof(ob, opts); r != nil {
				rules = append(rules, *r)
			}
		}
	}

	hasGeoIP := hasGeoAsset("geoip.dat")
	hasGeoSite := hasGeoAsset("geosite.dat")
	sanitizeDNS(root, hasGeoIP, hasGeoSite)
	sanitizeRouting(root, hasGeoIP, hasGeoSite)

	cleaned, err := json.Marshal(root)
	if err != nil {
		return nil, err
	}
	return &PreparedConfig{
		CleanJSON: string(cleaned),
		Rules:     rules,
		MTU:       mtu,
	}, nil
}

func sanitizeDNS(root map[string]any, hasGeoIP, hasGeoSite bool) {
	dnsMap, ok := root["dns"].(map[string]any)
	if !ok {
		return
	}

	if hosts, ok := dnsMap["hosts"].(map[string]any); ok {
		for k, v := range hosts {
			if s, ok := v.(string); ok && s == "gateway.magicv2ray.huskydg.internal" {
				hosts[k] = []string{"127.0.0.1"}
			}
			if !hasGeoSite && strings.HasPrefix(strings.ToLower(k), "geosite:") {
				delete(hosts, k)
			}
		}
		if _, ok := hosts["localdns"]; !ok {
			hosts["localdns"] = []string{"1.1.1.1", "8.8.8.8"}
		}
	}

	servers, ok := dnsMap["servers"].([]any)
	if !ok {
		return
	}
	cleanedServers := make([]any, 0, len(servers))
	for _, item := range servers {
		m, ok := item.(map[string]any)
		if !ok {
			cleanedServers = append(cleanedServers, item)
			continue
		}
		delete(m, "purpose")
		if addr, _ := m["address"].(string); addr == "localdns" {
			// Ensure localdns maps cleanly even if hosts isn't consulted.
			if hosts, ok := dnsMap["hosts"].(map[string]any); !ok || hosts["localdns"] == nil {
				m["address"] = "1.1.1.1"
			}
		}
		if !hasGeoSite {
			if doms, ok := m["domains"].([]any); ok {
				filtered := filterGeoItems(doms, false, false)
				if len(filtered) == 0 {
					// If a server was strictly scoped to geosite domains, skip it when geosite.dat is absent.
					continue
				}
				m["domains"] = filtered
			}
		}
		if !hasGeoIP {
			for _, key := range []string{"expectIPs", "expectedIPs", "unexpectedIPs"} {
				if arr, ok := m[key].([]any); ok {
					filtered := filterGeoItems(arr, false, false)
					if len(filtered) == 0 {
						delete(m, key)
					} else {
						m[key] = filtered
					}
				}
			}
		}
		cleanedServers = append(cleanedServers, m)
	}
	if len(cleanedServers) == 0 {
		cleanedServers = append(cleanedServers, "1.1.1.1", "8.8.8.8")
	}
	dnsMap["servers"] = cleanedServers
}

func sanitizeRouting(root map[string]any, hasGeoIP, hasGeoSite bool) {
	routing, ok := root["routing"].(map[string]any)
	if !ok {
		return
	}
	rules, ok := routing["rules"].([]any)
	if !ok {
		return
	}
	out := make([]any, 0, len(rules))
	for _, item := range rules {
		r, ok := item.(map[string]any)
		if !ok {
			out = append(out, item)
			continue
		}
		hadGeoOnly := false
		if !hasGeoIP {
			if ips, ok := r["ip"].([]any); ok {
				expanded := expandOrFilterGeoIP(ips)
				if len(expanded) == 0 {
					delete(r, "ip")
					hadGeoOnly = true
				} else {
					r["ip"] = expanded
				}
			}
		}
		if !hasGeoSite {
			if doms, ok := r["domain"].([]any); ok {
				expanded := expandOrFilterGeoSite(doms)
				if len(expanded) == 0 {
					delete(r, "domain")
					hadGeoOnly = true
				} else {
					r["domain"] = expanded
				}
			}
		}
		if hadGeoOnly && r["ip"] == nil && r["domain"] == nil && r["port"] == nil && r["inboundTag"] == nil && r["network"] == nil {
			continue
		}
		out = append(out, r)
	}
	routing["rules"] = out
}

func expandOrFilterGeoIP(items []any) []any {
	out := make([]any, 0, len(items))
	for _, v := range items {
		s, ok := v.(string)
		if !ok {
			continue
		}
		low := strings.ToLower(strings.TrimSpace(s))
		if low == "geoip:private" {
			for _, cidr := range privateCIDRs {
				out = append(out, cidr)
			}
			continue
		}
		if strings.HasPrefix(low, "geoip:") || strings.HasPrefix(low, "ext:") {
			continue
		}
		out = append(out, s)
	}
	return out
}

func expandOrFilterGeoSite(items []any) []any {
	out := make([]any, 0, len(items))
	for _, v := range items {
		s, ok := v.(string)
		if !ok {
			continue
		}
		low := strings.ToLower(strings.TrimSpace(s))
		if low == "geosite:private" {
			out = append(out, "localhost", "domain:local")
			continue
		}
		if strings.HasPrefix(low, "geosite:") || strings.HasPrefix(low, "ext:") {
			continue
		}
		out = append(out, s)
	}
	return out
}

func filterGeoItems(items []any, allowGeoIP, allowGeoSite bool) []any {
	out := make([]any, 0, len(items))
	for _, v := range items {
		s, ok := v.(string)
		if !ok {
			continue
		}
		low := strings.ToLower(strings.TrimSpace(s))
		if !allowGeoIP && strings.HasPrefix(low, "geoip:") {
			continue
		}
		if !allowGeoSite && (strings.HasPrefix(low, "geosite:") || strings.HasPrefix(low, "ext:")) {
			continue
		}
		out = append(out, s)
	}
	return out
}

func extractAndStripSpoof(ob map[string]any, opts IOSDecoyOptions) *decoy.Rule {
	ss, ok := ob["streamSettings"].(map[string]any)
	if !ok {
		return nil
	}

	var secMap map[string]any
	if tls, ok := ss["tlsSettings"].(map[string]any); ok {
		secMap = tls
	} else if reality, ok := ss["realitySettings"].(map[string]any); ok {
		secMap = reality
	}
	if secMap == nil {
		return nil
	}

	spoofDomain, _ := secMap["spoof"].(string)
	spoofMethod, _ := secMap["spoofMethod"].(string)
	spoofTTL, _ := asInt(secMap["spoofTTL"])

	delete(secMap, "spoof")
	delete(secMap, "spoofMethod")
	delete(secMap, "spoofCount")
	delete(secMap, "spoofTTL")

	if strings.TrimSpace(spoofDomain) == "" {
		return nil
	}
	if spoofMethod == "" {
		spoofMethod = "decoy222"
	}

	realSNI, _ := secMap["serverName"].(string)
	host, port := extractTargetEndpoint(ob)
	if host == "" || port <= 0 {
		return nil
	}

	waitMode := opts.WaitMode
	if waitMode == "" {
		waitMode = decoy.ModeBaitTTL
	}
	timeoutMs := opts.BaitTimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = 1800
	}

	return &decoy.Rule{
		TargetHost:         strings.ToLower(strings.TrimSuffix(host, ".")),
		TargetPort:         port,
		RealSNI:            realSNI,
		SpoofDomain:        strings.TrimSpace(spoofDomain),
		Method:             spoofMethod,
		SpoofTTL:           spoofTTL,
		WaitMode:           waitMode,
		FragmentAfterDecoy: opts.FragmentAfterDecoy,
		BaitTimeoutMs:      timeoutMs,
	}
}

func extractTargetEndpoint(ob map[string]any) (string, int) {
	st, ok := ob["settings"].(map[string]any)
	if !ok {
		return "", 0
	}
	if addr, _ := st["address"].(string); addr != "" {
		p, _ := asInt(st["port"])
		return addr, p
	}
	if vnext, ok := st["vnext"].([]any); ok && len(vnext) > 0 {
		if v, ok := vnext[0].(map[string]any); ok {
			addr, _ := v["address"].(string)
			p, _ := asInt(v["port"])
			return addr, p
		}
	}
	if servers, ok := st["servers"].([]any); ok && len(servers) > 0 {
		if s, ok := servers[0].(map[string]any); ok {
			addr, _ := s["address"].(string)
			p, _ := asInt(s["port"])
			return addr, p
		}
	}
	return "", 0
}

func asInt(v any) (int, bool) {
	switch x := v.(type) {
	case float64:
		return int(x), true
	case int:
		return x, true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(x))
		return n, err == nil
	default:
		return 0, false
	}
}

// matchRule finds a DecoyRule matching destination host/IP and port.
func matchRule(rules []decoy.Rule, destHost string, destPort int, resolvedIPs map[string][]string) (decoy.Rule, bool) {
	h := strings.ToLower(strings.TrimSuffix(destHost, "."))
	for _, r := range rules {
		if r.TargetPort != destPort {
			continue
		}
		if r.TargetHost == h {
			return r, true
		}
		if ips, ok := resolvedIPs[r.TargetHost]; ok {
			for _, ip := range ips {
				if ip == h {
					return r, true
				}
			}
		}
	}
	for _, r := range rules {
		if r.TargetPort == destPort {
			if net.ParseIP(h) != nil && net.ParseIP(r.TargetHost) == nil {
				return r, true
			}
		}
	}
	return decoy.Rule{}, false
}
