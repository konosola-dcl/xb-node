package xray

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/xtls/xray-core/infra/conf/serial"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/panel"
)

func TestBuildConfig_IPv4Only(t *testing.T) {
	on := true
	kcfg := config.KernelConfig{Type: "xray", LogLevel: "warn", IPv4Only: &on}
	nc := &panel.NodeConfig{
		Protocol:   "hysteria",
		Version:    2,
		ServerPort: 443,
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"example.com"}, Action: "block"},
		},
	}
	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})

	direct := cfg["outbounds"].([]M)[0]
	if direct["tag"] != "direct" {
		t.Fatalf("first outbound: got %#v, want the generated direct outbound", direct)
	}
	wantStream := M{"sockopt": M{"domainStrategy": "ForceIPv4"}}
	if !reflect.DeepEqual(direct["streamSettings"], wantStream) {
		t.Errorf("direct streamSettings: got %#v, want %#v", direct["streamSettings"], wantStream)
	}

	// Appended after the panel routes, so any route that sends IPv6 elsewhere wins.
	rules := cfg["routing"].(M)["rules"].([]M)
	wantRule := M{"type": "field", "ip": []string{"::/0"}, "outboundTag": "block"}
	if got := rules[len(rules)-1]; !reflect.DeepEqual(got, wantRule) {
		t.Errorf("last routing rule: got %#v, want %#v", got, wantRule)
	}

	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	if _, err := serial.LoadJSONConfig(bytes.NewReader(data)); err != nil {
		t.Fatalf("xray rejected config: %v", err)
	}
}

func TestBuildConfig_IPv4OnlyOffByDefault(t *testing.T) {
	nc := &panel.NodeConfig{Protocol: "hysteria", Version: 2, ServerPort: 443}
	cfg := buildConfig(testKernelCfg, testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})

	if stream, ok := cfg["outbounds"].([]M)[0]["streamSettings"]; ok {
		t.Errorf("direct outbound must keep the default dialer, got streamSettings %#v", stream)
	}
	for _, rule := range cfg["routing"].(M)["rules"].([]M) {
		if reflect.DeepEqual(rule["ip"], []string{"::/0"}) {
			t.Errorf("IPv6 must not be blocked by default: %#v", rule)
		}
	}
}
