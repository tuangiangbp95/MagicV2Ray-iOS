package libxray

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/magicv2ray/xray-decoy-ios/decoy"
)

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

// PreprocessConfig extracts Magic V2Ray's custom tlsSettings/realitySettings
// spoof fields (`spoof`, `spoofMethod`, `spoofCount`, `spoofTTL`), strips Android
// Linux-only `tun` inbound (handled instead by gVisor NEPacketTunnelFlow), and
// returns clean Xray JSON plus decoy rules for DecoySystemDialer.
func PreprocessConfig(rawJSON string, opts IOSDecoyOptions) (*PreparedConfig, error) {
	var root map[string]any
	if err := json.Unmarshal([]byte(rawJSON), &root); err != nil {
		return nil, fmt.Errorf("invalid xray json: %w", err)
	}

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
				// gVisor Stack handles TUN packets via core.Dial on iOS.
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
			r := extractAndStripSpoof(ob, opts)
			if r != nil {
				rules = append(rules, *r)
			}
		}
	}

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

	// Always strip Magic V2Ray fork-only keys so upstream xray-core parses cleanly.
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
	// Fallback: if single decoy rule exists for that port (e.g. DNS resolved before DialSystem).
	for _, r := range rules {
		if r.TargetPort == destPort {
			// Verify destHost is an IP address if TargetHost was a hostname.
			if net.ParseIP(h) != nil && net.ParseIP(r.TargetHost) == nil {
				return r, true
			}
		}
	}
	return decoy.Rule{}, false
}
