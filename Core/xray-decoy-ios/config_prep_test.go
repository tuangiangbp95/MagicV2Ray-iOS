package libxray

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/magicv2ray/xray-decoy-ios/decoy"
	"github.com/xtls/xray-core/core"
)

func TestPreprocessConfigExtractsDecoy222AndLoadsIntoXrayCore(t *testing.T) {
	t.Setenv("XRAY_LOCATION_ASSET", t.TempDir())

	sample := `{
		"log": {"loglevel": "warning"},
		"dns": {
			"hosts": {
				"gateway.local": "gateway.magicv2ray.huskydg.internal",
				"localdns": ["1.1.1.1"]
			},
			"servers": [
				{"id": "outbound-dns-1", "tag": "outbound-dns-1", "address": "localdns", "purpose": ["outbound"], "timeoutMs": 3000, "skipFallback": true},
				"8.8.8.8",
				"1.1.1.1"
			],
			"tag": "dns-module"
		},
		"inbounds": [
			{"tag": "tun-in", "protocol": "tun", "settings": {"name": "xraytun0", "MTU": 1400}},
			{"tag": "socks-test-in", "protocol": "socks", "listen": "127.0.0.1", "port": 0, "settings": {"auth": "noauth", "udp": true}}
		],
		"outbounds": [
			{
				"tag": "proxy",
				"protocol": "vless",
				"settings": {"address": "www.speedtest.net", "port": 443, "id": "00000000-0000-0000-0000-000000000000", "encryption": "none"},
				"streamSettings": {
					"network": "ws",
					"security": "tls",
					"tlsSettings": {
						"serverName": "real.vpn.example",
						"spoof": "www.speedtest.net",
						"spoofMethod": "decoy222",
						"spoofCount": 1,
						"spoofTTL": 4
					}
				}
			},
			{"protocol": "freedom", "tag": "direct"},
			{"protocol": "freedom", "tag": "block", "settings": {"firewall": [{"action": "block", "delay": 0, "logLevel": "none", "reply": {"type": "http"}}]}},
			{"protocol": "dns", "tag": "dns-out"}
		],
		"routing": {
			"domainStrategy": "AsIs",
			"rules": [
				{"type": "field", "inboundTag": ["socks-test-in", "tun-in"], "port": 53, "outboundTag": "dns-out"},
				{"type": "field", "ip": ["geoip:private"], "domain": ["geosite:private"], "outboundTag": "direct"},
				{"type": "field", "inboundTag": ["socks-test-in", "tun-in"], "network": "tcp,udp", "outboundTag": "proxy"}
			]
		}
	}`

	prep, err := PreprocessConfig(sample, IOSDecoyOptions{
		WaitMode:           decoy.ModeBaitTTL,
		FragmentAfterDecoy: true,
	})
	if err != nil {
		t.Fatalf("PreprocessConfig failed: %v", err)
	}
	if prep.MTU != 1400 {
		t.Fatalf("MTU = %d, want 1400", prep.MTU)
	}
	if len(prep.Rules) != 1 {
		t.Fatalf("len(Rules) = %d, want 1", len(prep.Rules))
	}
	r := prep.Rules[0]
	if r.TargetHost != "www.speedtest.net" || r.TargetPort != 443 || r.SpoofDomain != "www.speedtest.net" || r.RealSNI != "real.vpn.example" || r.SpoofTTL != 4 || !r.FragmentAfterDecoy {
		t.Fatalf("unexpected rule: %+v", r)
	}
	if strings.Contains(prep.CleanJSON, `"spoofMethod"`) || strings.Contains(prep.CleanJSON, `"protocol":"tun"`) || strings.Contains(prep.CleanJSON, `"geoip:private"`) || strings.Contains(prep.CleanJSON, `"geosite:private"`) {
		t.Fatalf("CleanJSON still contains fork/tun/missing-geo fields: %s", prep.CleanJSON)
	}

	var parsed map[string]any
	if err := json.Unmarshal([]byte(prep.CleanJSON), &parsed); err != nil {
		t.Fatalf("CleanJSON invalid JSON: %v", err)
	}

	cfg, err := core.LoadConfig("json", strings.NewReader(prep.CleanJSON))
	if err != nil {
		t.Fatalf("core.LoadConfig failed on Magic V2Ray config.v3.json: %v", err)
	}
	inst, err := core.New(cfg)
	if err != nil {
		t.Fatalf("core.New failed: %v", err)
	}
	_ = inst.Close()
}
