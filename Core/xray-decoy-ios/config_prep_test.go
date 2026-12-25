package libxray

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/magicv2ray/xray-decoy-ios/decoy"
)

func TestPreprocessConfigExtractsDecoy222AndStripsTun(t *testing.T) {
	sample := `{
		"inbounds": [
			{"tag": "tun-in", "protocol": "tun", "settings": {"name": "xraytun0", "MTU": 1400}},
			{"tag": "socks-test-in", "protocol": "socks", "listen": "127.0.0.1", "port": 10808}
		],
		"outbounds": [
			{
				"tag": "proxy",
				"protocol": "vless",
				"settings": {"address": "www.speedtest.net", "port": 443, "id": "00000000-0000-0000-0000-000000000000"},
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
			}
		]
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
	if strings.Contains(prep.CleanJSON, `"spoofMethod"`) || strings.Contains(prep.CleanJSON, `"protocol":"tun"`) {
		t.Fatalf("CleanJSON still contains fork/tun fields: %s", prep.CleanJSON)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(prep.CleanJSON), &parsed); err != nil {
		t.Fatalf("CleanJSON invalid JSON: %v", err)
	}
}
