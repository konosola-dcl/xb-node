package singbox

import (
	"context"
	"encoding/base64"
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

func realityNode() *panel.NodeConfig {
	return &panel.NodeConfig{
		Protocol:   "vless",
		ServerPort: 443,
		Flow:       "xtls-rprx-vision",
		TLS:        2,
		TLSSettings: map[string]interface{}{
			"private_key": base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
			"short_id":    "0123456789abcdef",
			"server_name": "www.example.com",
		},
	}
}

// parsedReality parses cfg with the bundled sing-box and returns the inbound's
// Reality options, so the test fails if sing-box does not know the generated
// fields.
func parsedReality(t *testing.T, cfg M) *option.InboundRealityOptions {
	t.Helper()
	assertSingboxAccepts(t, cfg)
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	opts, err := singJSON.UnmarshalExtendedContext[option.Options](include.Context(context.Background()), data)
	if err != nil {
		t.Fatalf("sing-box rejected generated config: %v", err)
	}
	if len(opts.Inbounds) != 1 {
		t.Fatalf("inbounds: got %d, want 1", len(opts.Inbounds))
	}
	vless, ok := opts.Inbounds[0].Options.(*option.VLESSInboundOptions)
	if !ok {
		t.Fatalf("inbound options: got %T, want *option.VLESSInboundOptions", opts.Inbounds[0].Options)
	}
	if vless.TLS == nil || vless.TLS.Reality == nil {
		t.Fatal("generated VLESS inbound has no Reality options")
	}
	return vless.TLS.Reality
}

func TestBuildConfig_RealityFallbackLimitedByDefault(t *testing.T) {
	cfg := buildConfig(config.KernelConfig{LogLevel: "info"}, testNodeSpec(realityNode()), testUsers, kernel.TLSCert{})
	reality := parsedReality(t, cfg)

	want := &option.InboundRealityLimitFallbackOptions{BytesPerSec: 125000}
	if !reflect.DeepEqual(reality.LimitFallbackUpload, want) {
		t.Errorf("limit_fallback_upload: got %#v, want %#v (1 Mbps)", reality.LimitFallbackUpload, want)
	}
	if !reflect.DeepEqual(reality.LimitFallbackDownload, want) {
		t.Errorf("limit_fallback_download: got %#v, want %#v (1 Mbps)", reality.LimitFallbackDownload, want)
	}
}

func TestBuildConfig_RealityFallbackConfigured(t *testing.T) {
	two := 2.0
	kcfg := config.KernelConfig{LogLevel: "info", RealityFallbackMbps: &two}
	reality := parsedReality(t, buildConfig(kcfg, testNodeSpec(realityNode()), testUsers, kernel.TLSCert{}))

	if got := reality.LimitFallbackUpload; got == nil || got.BytesPerSec != 250000 {
		t.Errorf("limit_fallback_upload: got %#v, want 250000 B/s (2 Mbps)", got)
	}
	if got := reality.LimitFallbackDownload; got == nil || got.BytesPerSec != 250000 {
		t.Errorf("limit_fallback_download: got %#v, want 250000 B/s (2 Mbps)", got)
	}
}

func TestBuildConfig_RealityFallbackDisabled(t *testing.T) {
	zero := 0.0
	kcfg := config.KernelConfig{LogLevel: "info", RealityFallbackMbps: &zero}
	reality := parsedReality(t, buildConfig(kcfg, testNodeSpec(realityNode()), testUsers, kernel.TLSCert{}))

	if reality.LimitFallbackUpload != nil || reality.LimitFallbackDownload != nil {
		t.Errorf("limits must be absent when reality_fallback_mbps is 0: upload %#v, download %#v",
			reality.LimitFallbackUpload, reality.LimitFallbackDownload)
	}
}

func TestLimitRealityFallback_IgnoresTLSInbound(t *testing.T) {
	inbound := M{"tls": M{"enabled": true, "server_name": "example.com"}}
	limitRealityFallback(inbound, 125000)
	if _, ok := inbound["tls"].(M)["reality"]; ok {
		t.Errorf("a TLS inbound must not get reality options: %#v", inbound["tls"])
	}
}
