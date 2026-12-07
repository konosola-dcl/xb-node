package singbox

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/panel"
)

func ipv4OnlyKernelConfig() config.KernelConfig {
	on := true
	return config.KernelConfig{LogLevel: "info", IPv4Only: &on}
}

func routeRules(t *testing.T, cfg M) []M {
	t.Helper()
	route, ok := cfg["route"].(M)
	if !ok {
		t.Fatalf("route: got %T", cfg["route"])
	}
	rules, ok := route["rules"].([]M)
	if !ok || len(rules) == 0 {
		t.Fatalf("route.rules: got %#v", route["rules"])
	}
	return rules
}

func TestBuildConfig_IPv4Only(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		Routes: []panel.RouteRule{
			{ID: 1, Match: []string{"example.com"}, Action: "block"},
		},
	}
	cfg := buildConfig(ipv4OnlyKernelConfig(), testNodeSpec(nc), testUsers, kernel.TLSCert{})

	assertMapValue(t, cfg["dns"].(M), "strategy", "ipv4_only")
	// Appended after the panel routes, so any route that sends IPv6 elsewhere wins.
	rules := routeRules(t, cfg)
	want := M{"ip_cidr": []string{"::/0"}, "outbound": "block"}
	if got := rules[len(rules)-1]; !reflect.DeepEqual(got, want) {
		t.Errorf("last route rule: got %#v, want %#v", got, want)
	}
	assertSingboxAccepts(t, cfg)
}

func TestBuildConfig_IPv4OnlyAppliesToCustomDNS(t *testing.T) {
	path := filepath.Join(t.TempDir(), "custom.json")
	custom := `{"dns":{"servers":[{"type":"udp","tag":"custom","server":"1.1.1.1"}]}}`
	if err := os.WriteFile(path, []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}
	kcfg := ipv4OnlyKernelConfig()
	kcfg.CustomConfig = path
	nc := &panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 111, Cipher: "aes-128-gcm"}
	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})

	dns := cfg["dns"].(M)
	assertMapValue(t, dns, "strategy", "ipv4_only")
	if servers, ok := dns["servers"].([]any); !ok || len(servers) != 1 {
		t.Errorf("custom dns servers should be kept: got %#v", dns["servers"])
	}
	assertSingboxAccepts(t, cfg)
}

func TestBuildConfig_IPv4OnlyOffByDefault(t *testing.T) {
	nc := &panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 111, Cipher: "aes-128-gcm"}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})

	if strategy, ok := cfg["dns"].(M)["strategy"]; ok {
		t.Errorf("dns.strategy must be unset by default, got %v", strategy)
	}
	for _, rule := range routeRules(t, cfg) {
		if reflect.DeepEqual(rule["ip_cidr"], []string{"::/0"}) {
			t.Errorf("IPv6 must not be blocked by default: %#v", rule)
		}
	}
}
