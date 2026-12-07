package singbox

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/panel"
)

const (
	testWGPrivateKey = "eGJvYXJkLW5vZGUtd2lyZWd1YXJkLXRlc3Qta2V5MDE="
	testWGPublicKey  = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
)

// assertSingboxAccepts parses cfg the way startLocked does, so a schema
// mismatch with the bundled sing-box fails here instead of on a live node.
func assertSingboxAccepts(t *testing.T, cfg M) {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if _, err := singJSON.UnmarshalExtendedContext[option.Options](include.Context(context.Background()), data); err != nil {
		t.Fatalf("sing-box rejected generated config: %v\n%s", err, data)
	}
}

func singleEndpoint(t *testing.T, cfg M) M {
	t.Helper()
	endpoints, ok := cfg["endpoints"].([]M)
	if !ok || len(endpoints) != 1 {
		t.Fatalf("endpoints: got %#v, want exactly one", cfg["endpoints"])
	}
	return endpoints[0]
}

func assertNoWireGuardOutbound(t *testing.T, cfg M) {
	t.Helper()
	for _, o := range cfg["outbounds"].([]M) {
		if o["type"] == "wireguard" {
			t.Errorf("wireguard must not be generated as an outbound: %#v", o)
		}
	}
}

func TestBuildConfig_WireGuardXrayStyleBecomesEndpoint(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		CustomOutbounds: []panel.OutboundConfig{
			{
				Tag:      "warp",
				Protocol: "wireguard",
				Settings: map[string]any{
					"secretKey": testWGPrivateKey,
					"address":   []any{"172.16.0.2", "2606:4700:110:8a36::1/128"},
					"peers": []any{map[string]any{
						"publicKey": testWGPublicKey,
						"endpoint":  "162.159.192.1:2408",
					}},
					"reserved":       []any{float64(1), float64(2), float64(3)},
					"mtu":            float64(1280),
					"domainStrategy": "ForceIPv4",
				},
			},
			{
				Tag:      "via-warp",
				Protocol: "socks",
				Settings: map[string]any{"server": "1.2.3.4", "server_port": float64(1080)},
				ProxyTag: "warp",
			},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})

	assertNoWireGuardOutbound(t, cfg)
	want := M{
		"type":        "wireguard",
		"tag":         "warp",
		"private_key": testWGPrivateKey,
		"address":     []any{"172.16.0.2/32", "2606:4700:110:8a36::1/128"},
		"mtu":         float64(1280),
		"peers": []M{{
			"address":     "162.159.192.1",
			"port":        2408,
			"public_key":  testWGPublicKey,
			"allowed_ips": []any{"0.0.0.0/0", "::/0"},
			"reserved":    []any{float64(1), float64(2), float64(3)},
		}},
	}
	if got := singleEndpoint(t, cfg); !reflect.DeepEqual(got, want) {
		t.Errorf("endpoint:\n got %#v\nwant %#v", got, want)
	}

	for _, o := range cfg["outbounds"].([]M) {
		if o["tag"] != "via-warp" {
			continue
		}
		assertMapValue(t, o, "detour", "warp")
		if _, ok := o["proxy_tag"]; ok {
			t.Errorf("proxy_tag must be translated to detour: %#v", o)
		}
	}
	assertSingboxAccepts(t, cfg)
}

func TestBuildConfig_WireGuardLegacyOutboundBecomesEndpoint(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		CustomOutbounds: []panel.OutboundConfig{{
			Tag:      "warp",
			Protocol: "wireguard",
			Settings: map[string]any{
				"server":          "162.159.192.1",
				"server_port":     float64(2408),
				"local_address":   []any{"172.16.0.2/32"},
				"private_key":     testWGPrivateKey,
				"peer_public_key": testWGPublicKey,
				"reserved":        []any{float64(0), float64(0), float64(0)},
				"mtu":             float64(1280),
			},
		}},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})

	assertNoWireGuardOutbound(t, cfg)
	want := M{
		"type":        "wireguard",
		"tag":         "warp",
		"private_key": testWGPrivateKey,
		"address":     []any{"172.16.0.2/32"},
		"mtu":         float64(1280),
		"peers": []M{{
			"address":     "162.159.192.1",
			"port":        float64(2408),
			"public_key":  testWGPublicKey,
			"allowed_ips": []any{"0.0.0.0/0", "::/0"},
			"reserved":    []any{float64(0), float64(0), float64(0)},
		}},
	}
	if got := singleEndpoint(t, cfg); !reflect.DeepEqual(got, want) {
		t.Errorf("endpoint:\n got %#v\nwant %#v", got, want)
	}
	assertSingboxAccepts(t, cfg)
}

func TestBuildConfig_WireGuardEndpointSchemaPassesThrough(t *testing.T) {
	settings := map[string]any{
		"address":     []any{"172.16.0.2/32"},
		"private_key": testWGPrivateKey,
		"peers": []any{map[string]any{
			"address":     "162.159.192.1",
			"port":        float64(2408),
			"public_key":  testWGPublicKey,
			"allowed_ips": []any{"0.0.0.0/0"},
		}},
	}
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		CustomOutbounds: []panel.OutboundConfig{
			{Tag: "warp", Protocol: "wireguard", Settings: settings},
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})

	want := M{
		"type":        "wireguard",
		"tag":         "warp",
		"private_key": testWGPrivateKey,
		"address":     []any{"172.16.0.2/32"},
		"peers": []M{{
			"address":     "162.159.192.1",
			"port":        float64(2408),
			"public_key":  testWGPublicKey,
			"allowed_ips": []any{"0.0.0.0/0"},
		}},
	}
	if got := singleEndpoint(t, cfg); !reflect.DeepEqual(got, want) {
		t.Errorf("endpoint:\n got %#v\nwant %#v", got, want)
	}
	assertSingboxAccepts(t, cfg)
}

func TestBuildConfig_LocalWireGuardOutboundBecomesEndpoint(t *testing.T) {
	kcfg := config.KernelConfig{
		LogLevel: "info",
		CustomOutbound: []map[string]any{{
			"type":        "wireguard",
			"tag":         "wg-local",
			"address":     "10.0.0.2",
			"private_key": testWGPrivateKey,
			"peers": []any{map[string]any{
				"address":    "203.0.113.1",
				"port":       51820,
				"public_key": testWGPublicKey,
			}},
		}},
	}
	nc := &panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 111, Cipher: "aes-128-gcm"}
	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})

	assertNoWireGuardOutbound(t, cfg)
	ep := singleEndpoint(t, cfg)
	assertMapValue(t, ep, "tag", "wg-local")
	if got, want := ep["address"], []any{"10.0.0.2/32"}; !reflect.DeepEqual(got, want) {
		t.Errorf("address: got %#v, want %#v", got, want)
	}
	assertSingboxAccepts(t, cfg)
}

func TestWireGuardPrefix(t *testing.T) {
	for in, want := range map[string]string{
		"172.16.0.2":     "172.16.0.2/32",
		"172.16.0.2/32":  "172.16.0.2/32",
		"fd00::1":        "fd00::1/128",
		" 2606:4700::1 ": "2606:4700::1/128",
		"10.0.0.0/8":     "10.0.0.0/8",
		"not-an-address": "not-an-address",
	} {
		if got := wireguardPrefix(in); got != want {
			t.Errorf("wireguardPrefix(%q) = %q, want %q", in, got, want)
		}
	}
}
