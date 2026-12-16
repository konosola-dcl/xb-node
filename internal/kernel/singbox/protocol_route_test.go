package singbox

import (
	"reflect"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/panel"
)

func TestBuildRoutes_ProtocolMatch(t *testing.T) {
	rules := []panel.RouteRule{{
		ID:     1,
		Match:  []string{"protocol:bittorrent", " Protocol:BitTorrent ", "protocol:unknown", "protocol:", "*.example.com"},
		Action: "block",
	}}

	allRules := buildRoutes(testRouteRules(rules), nil, nil)["rules"].([]M)

	// 2 default private-IP rules + 1 protocol rule + 1 domain rule
	if len(allRules) != 4 {
		t.Fatalf("rules count: got %d, want 4: %v", len(allRules), allRules)
	}
	proto := allRules[2]
	if !reflect.DeepEqual(proto["protocol"], []string{"bittorrent"}) {
		t.Errorf("protocol = %v, want [bittorrent] (deduplicated, unknown names dropped)", proto["protocol"])
	}
	assertMapValue(t, proto, "outbound", "block")
	if _, ok := proto["domain_suffix"]; ok {
		t.Errorf("protocol rule must not carry domains: %v", proto)
	}
	if !reflect.DeepEqual(allRules[3]["domain_suffix"], []string{"example.com"}) {
		t.Errorf("domain_suffix = %v, want [example.com]", allRules[3]["domain_suffix"])
	}
}

func protocolTestNode(routes []panel.RouteRule) *panel.NodeConfig {
	return &panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 111, Cipher: "aes-128-gcm", Routes: routes}
}

func TestBuildConfig_ProtocolRouteAddsSniffFirst(t *testing.T) {
	kcfg := config.KernelConfig{
		LogLevel: "warn",
		// google-location.sh style: its own sniff and a domain block go first
		// in kernel.custom_route; the protocol sniff must still come before them.
		CustomRoute: []map[string]any{
			{"port": []any{80, 443}, "action": "sniff"},
			{"domain": []any{"geolocation.googleapis.com"}, "action": "reject"},
		},
	}
	nc := protocolTestNode([]panel.RouteRule{{ID: 1, Match: []string{"protocol:bittorrent"}, Action: "block"}})
	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	assertSingboxAccepts(t, cfg)

	rules := cfg["route"].(M)["rules"].([]M)
	assertMapValue(t, rules[0], "action", "sniff")
	if !reflect.DeepEqual(rules[0]["sniffer"], []string{"bittorrent"}) {
		t.Errorf("sniffer = %v, want only [bittorrent]", rules[0]["sniffer"])
	}
	if _, ok := rules[0]["override_destination"]; ok {
		t.Errorf("sniff must not override the destination: %v", rules[0])
	}
	if _, ok := rules[1]["port"]; !ok {
		t.Errorf("custom sniff rule should follow the protocol sniff, got %v", rules[1])
	}
}

func TestBuildConfig_NoProtocolRouteKeepsSniffOff(t *testing.T) {
	nc := protocolTestNode([]panel.RouteRule{{ID: 1, Match: []string{"*.example.com"}, Action: "block"}})
	cfg := buildConfig(config.KernelConfig{LogLevel: "warn"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})

	for _, rule := range cfg["route"].(M)["rules"].([]M) {
		if rule["action"] == "sniff" {
			t.Fatalf("unexpected sniff rule without a protocol route: %v", rule)
		}
	}
}

func TestBuildConfig_LocalProtocolRouteAddsSniff(t *testing.T) {
	kcfg := config.KernelConfig{
		LogLevel: "warn",
		CustomRoute: []map[string]any{
			{"protocol": []any{"bittorrent", "not-a-sniffer"}, "action": "reject"},
		},
	}
	nc := protocolTestNode([]panel.RouteRule{{ID: 1, Match: []string{"protocol:bittorrent"}, Action: "block"}})
	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	assertSingboxAccepts(t, cfg)

	rules := cfg["route"].(M)["rules"].([]M)
	assertMapValue(t, rules[0], "action", "sniff")
	// Deduplicated across panel and local rules; a name sing-box has no
	// sniffer for is left out so the config still loads.
	if !reflect.DeepEqual(rules[0]["sniffer"], []string{"bittorrent"}) {
		t.Errorf("sniffer = %v, want [bittorrent]", rules[0]["sniffer"])
	}
}
