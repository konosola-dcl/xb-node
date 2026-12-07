package xray

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/xtls/xray-core/infra/conf/serial"

	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/panel"
)

func TestBuildConfig_ProxyTagUsesDialerProxy(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "hysteria",
		Version:    2,
		ServerPort: 443,
		CustomOutbounds: []panel.OutboundConfig{
			{Tag: "exit", Protocol: "freedom"},
			{Tag: "chained", Protocol: "freedom", ProxyTag: "exit"},
		},
	}
	cfg := buildConfig(testKernelCfg, testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})

	var chained M
	for _, o := range cfg["outbounds"].([]M) {
		if o["tag"] == "chained" {
			chained = o
		}
	}
	if chained == nil {
		t.Fatal("chained outbound not generated")
	}
	if _, ok := chained["proxySettings"]; ok {
		t.Errorf("proxySettings was removed from Xray and must not be generated: %#v", chained)
	}
	want := M{"sockopt": M{"dialerProxy": "exit"}}
	if !reflect.DeepEqual(chained["streamSettings"], want) {
		t.Errorf("streamSettings: got %#v, want %#v", chained["streamSettings"], want)
	}

	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	if _, err := serial.LoadJSONConfig(bytes.NewReader(data)); err != nil {
		t.Fatalf("xray rejected config: %v", err)
	}
}
