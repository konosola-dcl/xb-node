package kernel

import (
	"reflect"
	"testing"
)

func TestParseProtocolMatch(t *testing.T) {
	cases := []struct {
		in       string
		wantName string
		wantOK   bool
	}{
		{"protocol:bittorrent", "bittorrent", true},
		{"  Protocol: BitTorrent ", "bittorrent", true},
		{"protocol:", "", true},
		{"bittorrent", "", false},
		{"proto", "", false},
		{"*.protocol.com", "", false},
		{"geosite:cn", "", false},
	}
	for _, tc := range cases {
		name, ok := ParseProtocolMatch(tc.in)
		if name != tc.wantName || ok != tc.wantOK {
			t.Errorf("ParseProtocolMatch(%q) = %q, %v; want %q, %v", tc.in, name, ok, tc.wantName, tc.wantOK)
		}
	}
}

func TestHasRuleKey(t *testing.T) {
	typed := []map[string]any{{"domain": "a"}, {"protocol": []string{"bittorrent"}}}
	if !HasRuleKey(typed, "protocol") {
		t.Error("typed list: want protocol found")
	}
	untyped := []any{"junk", map[string]any{"protocol": "bittorrent"}}
	if !HasRuleKey(untyped, "protocol") {
		t.Error("untyped list: want protocol found")
	}
	if HasRuleKey(typed, "port") || HasRuleKey(nil, "protocol") {
		t.Error("want no match for a missing key or a nil list")
	}
}

func TestRuleStrings(t *testing.T) {
	if got := RuleStrings("bittorrent"); !reflect.DeepEqual(got, []string{"bittorrent"}) {
		t.Errorf("string: got %v", got)
	}
	if got := RuleStrings([]any{"tls", 1, "quic"}); !reflect.DeepEqual(got, []string{"tls", "quic"}) {
		t.Errorf("[]any: got %v", got)
	}
	if got := RuleStrings(42); got != nil {
		t.Errorf("non-string: got %v", got)
	}
}
