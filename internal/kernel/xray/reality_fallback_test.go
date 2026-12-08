package xray

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet/reality"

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

// buildRealityProto builds the inbound's realitySettings the way xray does, so
// the test fails if xray does not read the generated field names.
func buildRealityProto(t *testing.T, cfg M) (M, *reality.Config) {
	t.Helper()
	ss := cfg["inbounds"].([]M)[0]["streamSettings"].(M)
	settings := ss["realitySettings"].(M)
	data, err := json.Marshal(settings)
	if err != nil {
		t.Fatalf("marshal realitySettings: %v", err)
	}
	var rc conf.REALITYConfig
	if err := json.Unmarshal(data, &rc); err != nil {
		t.Fatalf("xray could not parse realitySettings: %v", err)
	}
	msg, err := rc.Build()
	if err != nil {
		t.Fatalf("xray rejected realitySettings: %v", err)
	}
	return settings, msg.(*reality.Config)
}

func TestBuildConfig_RealityFallbackLimitedByDefault(t *testing.T) {
	cfg := buildConfig(testKernelCfg, testNodeSpec(realityNode()), testUsers, kernel.TLSCert{})
	assertXrayAccepts(t, cfg)

	_, rc := buildRealityProto(t, cfg)
	for name, limit := range map[string]*reality.LimitFallback{
		"upload":   rc.LimitFallbackUpload,
		"download": rc.LimitFallbackDownload,
	} {
		if limit.GetBytesPerSec() != 125000 {
			t.Errorf("%s bytesPerSec: got %d, want 125000 (1 Mbps)", name, limit.GetBytesPerSec())
		}
		if limit.GetAfterBytes() != 0 {
			t.Errorf("%s afterBytes: got %d, want 0", name, limit.GetAfterBytes())
		}
	}
}

func TestBuildConfig_RealityFallbackConfigured(t *testing.T) {
	two := 2.0
	kcfg := config.KernelConfig{Type: "xray", LogLevel: "warn", RealityFallbackMbps: &two}
	cfg := buildConfig(kcfg, testNodeSpec(realityNode()), testUsers, kernel.TLSCert{})

	_, rc := buildRealityProto(t, cfg)
	if got := rc.LimitFallbackUpload.GetBytesPerSec(); got != 250000 {
		t.Errorf("upload bytesPerSec: got %d, want 250000 (2 Mbps)", got)
	}
	if got := rc.LimitFallbackDownload.GetBytesPerSec(); got != 250000 {
		t.Errorf("download bytesPerSec: got %d, want 250000 (2 Mbps)", got)
	}
}

func TestBuildConfig_RealityFallbackDisabled(t *testing.T) {
	zero := 0.0
	kcfg := config.KernelConfig{Type: "xray", LogLevel: "warn", RealityFallbackMbps: &zero}
	cfg := buildConfig(kcfg, testNodeSpec(realityNode()), testUsers, kernel.TLSCert{})

	settings, rc := buildRealityProto(t, cfg)
	for _, key := range []string{"limitFallbackUpload", "limitFallbackDownload"} {
		if v, ok := settings[key]; ok {
			t.Errorf("%s must be absent when reality_fallback_mbps is 0, got %#v", key, v)
		}
	}
	if got := rc.LimitFallbackUpload.GetBytesPerSec(); got != 0 {
		t.Errorf("upload bytesPerSec: got %d, want 0 (no limit)", got)
	}
}

func TestLimitRealityFallback_IgnoresOtherSecurity(t *testing.T) {
	inbound := M{"streamSettings": M{"security": "tls", "tlsSettings": M{}}}
	limitRealityFallback(inbound, 125000)
	ss := inbound["streamSettings"].(M)
	if _, ok := ss["realitySettings"]; ok {
		t.Errorf("a TLS inbound must not get realitySettings: %#v", ss)
	}
}
