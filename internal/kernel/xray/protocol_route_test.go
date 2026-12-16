package xray

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/panel"
	"github.com/xtls/xray-core/infra/conf/serial"
)

func TestBuildRouting_ProtocolMatch(t *testing.T) {
	rules := []panel.RouteRule{{
		ID:     1,
		Match:  []string{"protocol:bittorrent", " Protocol:BitTorrent ", "protocol:unknown", "protocol:", "*.example.com"},
		Action: "block",
	}}

	xrayRules := buildRouting(testRouteRules(rules), nil, nil)["rules"].([]M)

	// 1 default private-IP rule + 1 protocol rule + 1 domain rule
	if len(xrayRules) != 3 {
		t.Fatalf("expected 3 rules, got %d: %v", len(xrayRules), xrayRules)
	}
	proto := xrayRules[1]
	if !reflect.DeepEqual(proto["protocol"], []string{"bittorrent"}) {
		t.Errorf("protocol = %v, want [bittorrent] (deduplicated, unknown names dropped)", proto["protocol"])
	}
	if proto["outboundTag"] != "block" {
		t.Errorf("protocol rule outboundTag = %v, want block", proto["outboundTag"])
	}
	if _, ok := proto["domain"]; ok {
		t.Errorf("protocol rule must not carry domains: %v", proto)
	}
	if !reflect.DeepEqual(xrayRules[2]["domain"], []string{"domain:example.com"}) {
		t.Errorf("domain rule = %v, want [domain:example.com]", xrayRules[2]["domain"])
	}
}

func TestBuildRouting_ProtocolMatchFollowsAction(t *testing.T) {
	rules := []panel.RouteRule{{ID: 1, Match: []string{"protocol:bittorrent"}, Action: "proxy", ActionValue: "warp"}}

	xrayRules := buildRouting(testRouteRules(rules), nil, nil)["rules"].([]M)
	if got := xrayRules[len(xrayRules)-1]["outboundTag"]; got != "warp" {
		t.Fatalf("outboundTag = %v, want warp", got)
	}
}

func protocolTestNode(routes []panel.RouteRule) *panel.NodeConfig {
	return &panel.NodeConfig{Protocol: "vmess", ServerPort: 10086, Network: "tcp", Routes: routes}
}

func loadInXray(t *testing.T, cfg M) {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	if _, err := serial.LoadJSONConfig(bytes.NewReader(data)); err != nil {
		t.Fatalf("xray rejected config: %v\n%s", err, data)
	}
}

func TestBuildConfig_ProtocolRouteEnablesSniffing(t *testing.T) {
	nc := protocolTestNode([]panel.RouteRule{{ID: 1, Match: []string{"protocol:bittorrent"}, Action: "block"}})
	cfg := buildConfig(testKernelCfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	loadInXray(t, cfg)

	sniffing, ok := cfg["inbounds"].([]M)[0]["sniffing"].(M)
	if !ok {
		t.Fatal("inbound has no sniffing although a route matches on protocol")
	}
	if sniffing["enabled"] != true || sniffing["routeOnly"] != true {
		t.Errorf("sniffing = %v, want enabled and routeOnly", sniffing)
	}
	// An empty destOverride keeps the destination untouched: sniffing only
	// labels the connection's protocol.
	if _, ok := sniffing["destOverride"]; ok {
		t.Errorf("sniffing must not set destOverride: %v", sniffing)
	}
}

func TestBuildConfig_NoProtocolRouteKeepsSniffingOff(t *testing.T) {
	nc := protocolTestNode([]panel.RouteRule{{ID: 1, Match: []string{"*.example.com"}, Action: "block"}})
	cfg := buildConfig(testKernelCfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})

	if s, ok := cfg["inbounds"].([]M)[0]["sniffing"]; ok {
		t.Fatalf("sniffing = %v, want none without a protocol route", s)
	}
}

func TestBuildConfig_LocalProtocolRouteEnablesSniffing(t *testing.T) {
	kcfg := config.KernelConfig{
		Type:     "xray",
		LogLevel: "warn",
		CustomRoute: []map[string]any{
			{"type": "field", "protocol": []any{"bittorrent"}, "outboundTag": "block"},
		},
	}
	cfg := buildConfig(kcfg, testNodeSpec(protocolTestNode(nil)), testUsers, kernel.TLSCert{})
	loadInXray(t, cfg)

	if _, ok := cfg["inbounds"].([]M)[0]["sniffing"].(M); !ok {
		t.Fatal("inbound has no sniffing although kernel.custom_route matches on protocol")
	}
}
