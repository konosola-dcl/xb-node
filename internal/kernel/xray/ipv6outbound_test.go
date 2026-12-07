package xray

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/xtls/xray-core/infra/conf/serial"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/panel"
)

func assertXrayAccepts(t *testing.T, cfg M) {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	if _, err := serial.LoadJSONConfig(bytes.NewReader(data)); err != nil {
		t.Fatalf("xray rejected config: %v", err)
	}
}

func directStreamSettings(t *testing.T, cfg M) any {
	t.Helper()
	direct := cfg["outbounds"].([]M)[0]
	if direct["tag"] != "direct" {
		t.Fatalf("first outbound: got %#v, want the generated direct outbound", direct)
	}
	return direct["streamSettings"]
}

func TestBuildConfig_IPv4OnlyByDefault(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "hysteria",
		Version:    2,
		ServerPort: 443,
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"example.com"}, Action: "block"},
		},
	}
	cfg := buildConfig(testKernelCfg, testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})

	wantStream := M{"sockopt": M{"domainStrategy": "ForceIPv4"}}
	if got := directStreamSettings(t, cfg); !reflect.DeepEqual(got, wantStream) {
		t.Errorf("direct streamSettings: got %#v, want %#v", got, wantStream)
	}
	wantDNS := M{"servers": []string{"8.8.8.8", "1.1.1.1"}}
	if !reflect.DeepEqual(cfg["dns"], wantDNS) {
		t.Errorf("dns: got %#v, want %#v", cfg["dns"], wantDNS)
	}

	// Appended after the panel routes, so any route that sends IPv6 elsewhere wins.
	rules := cfg["routing"].(M)["rules"].([]M)
	wantRule := M{"type": "field", "ip": []string{"::/0"}, "outboundTag": "block"}
	if got := rules[len(rules)-1]; !reflect.DeepEqual(got, wantRule) {
		t.Errorf("last routing rule: got %#v, want %#v", got, wantRule)
	}
	assertXrayAccepts(t, cfg)
}

func TestBuildConfig_IPv6OutboundEnabled(t *testing.T) {
	on := true
	kcfg := config.KernelConfig{Type: "xray", LogLevel: "warn", IPv6Outbound: &on}
	nc := &panel.NodeConfig{Protocol: "hysteria", Version: 2, ServerPort: 443}
	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})

	// Still resolved through Xray's DNS, preferring IPv6.
	wantStream := M{"sockopt": M{"domainStrategy": "ForceIPv6v4"}}
	if got := directStreamSettings(t, cfg); !reflect.DeepEqual(got, wantStream) {
		t.Errorf("direct streamSettings: got %#v, want %#v", got, wantStream)
	}
	for _, rule := range cfg["routing"].(M)["rules"].([]M) {
		if reflect.DeepEqual(rule["ip"], []string{"::/0"}) {
			t.Errorf("IPv6 must not be blocked when ipv6_outbound is on: %#v", rule)
		}
	}
	assertXrayAccepts(t, cfg)
}

func TestBuildConfig_CustomDNSReplacesDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "custom.json")
	if err := os.WriteFile(path, []byte(`{"dns":{"servers":["9.9.9.9"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	kcfg := config.KernelConfig{Type: "xray", LogLevel: "warn", CustomConfig: path}
	nc := &panel.NodeConfig{Protocol: "hysteria", Version: 2, ServerPort: 443}
	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})

	data, err := json.Marshal(cfg["dns"])
	if err != nil {
		t.Fatalf("marshal dns: %v", err)
	}
	if want := `{"servers":["9.9.9.9"]}`; string(data) != want {
		t.Errorf("dns: got %s, want %s", data, want)
	}
	assertXrayAccepts(t, cfg)
}
