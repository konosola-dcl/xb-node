package singbox

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// sing-box 1.13 removed the WireGuard outbound: WireGuard only exists as an
// endpoint now, and a config that still lists {"type": "wireguard"} under
// outbounds fails to start. Endpoints share the outbound tag namespace, so
// route rules and detours that point at the tag keep working once the entry
// moves to the endpoints list.

// defaultWireGuardAllowedIPs sends all traffic through the tunnel, which is
// what the removed outbound did for a peer without allowed_ips.
var defaultWireGuardAllowedIPs = []any{"0.0.0.0/0", "::/0"}

// wireguardIgnoredKeys have no sing-box endpoint equivalent (Xray-only knobs
// and legacy outbound options). They are dropped, because sing-box rejects
// unknown fields.
var wireguardIgnoredKeys = []string{"domainStrategy", "kernelMode", "noKernelTun", "gso", "network"}

// wireguardEndpoint converts a WireGuard outbound definition into a sing-box
// WireGuard endpoint. The settings may use the endpoint schema itself, the
// legacy sing-box outbound schema (local_address, server, server_port,
// peer_public_key, ...) or Xray-style keys (secretKey, peers[].endpoint,
// publicKey, allowedIPs, keepAlive). Keys it does not recognise are passed
// through unchanged, so sing-box reports them instead of them vanishing.
func wireguardEndpoint(tag string, settings map[string]any, detour string) M {
	s := make(map[string]any, len(settings))
	for k, v := range settings {
		s[k] = v
	}
	for _, k := range wireguardIgnoredKeys {
		delete(s, k)
	}

	ep := M{"type": "wireguard", "tag": tag}
	if v, ok := takeAlias(s, "private_key", "secret_key", "secretKey"); ok {
		ep["private_key"] = v
	}
	if v, ok := takeAlias(s, "address", "local_address"); ok {
		ep["address"] = wireguardPrefixes(v)
	}
	if v, ok := takeAlias(s, "system", "system_interface"); ok {
		ep["system"] = v
	}
	if v, ok := takeAlias(s, "name", "interface_name"); ok {
		ep["name"] = v
	}

	// Xray and the legacy outbound keep reserved next to the private key; the
	// endpoint wants it on each peer.
	reserved, hasReserved := takeAlias(s, "reserved")

	var peers []M
	if raw, ok := takeAlias(s, "peers"); ok {
		for _, p := range toMapSlice(raw) {
			peers = append(peers, wireguardPeer(p, reserved, hasReserved))
		}
	}
	// The legacy outbound could describe its single peer at the top level.
	legacy := make(map[string]any)
	for _, k := range []string{"server", "server_port", "peer_public_key", "pre_shared_key"} {
		if v, ok := takeAlias(s, k); ok {
			legacy[k] = v
		}
	}
	if len(legacy) > 0 && len(peers) == 0 {
		if v, ok := takeAlias(legacy, "peer_public_key"); ok {
			legacy["public_key"] = v
		}
		peers = append(peers, wireguardPeer(legacy, reserved, hasReserved))
	}
	if len(peers) > 0 {
		ep["peers"] = peers
	}

	for k, v := range s {
		ep[k] = v
	}
	if detour != "" {
		ep["detour"] = detour
	}
	return ep
}

// wireguardPeer normalises one peer to the endpoint schema.
func wireguardPeer(src map[string]any, reserved any, hasReserved bool) M {
	p := make(map[string]any, len(src))
	for k, v := range src {
		p[k] = v
	}

	peer := M{}
	// Xray writes the peer as "host:port".
	if v, ok := takeAlias(p, "endpoint"); ok {
		if s, ok := v.(string); ok {
			if host, port, err := net.SplitHostPort(s); err == nil {
				peer["address"] = host
				if n, err := strconv.Atoi(port); err == nil {
					peer["port"] = n
				}
			} else {
				peer["address"] = s
			}
		}
	}
	if v, ok := takeAlias(p, "address", "server"); ok {
		peer["address"] = v
	}
	if v, ok := takeAlias(p, "port", "server_port"); ok {
		peer["port"] = v
	}
	if v, ok := takeAlias(p, "public_key", "publicKey"); ok {
		peer["public_key"] = v
	}
	if v, ok := takeAlias(p, "pre_shared_key", "preSharedKey"); ok {
		peer["pre_shared_key"] = v
	}
	if v, ok := takeAlias(p, "allowed_ips", "allowedIPs"); ok {
		peer["allowed_ips"] = v
	} else {
		peer["allowed_ips"] = append([]any(nil), defaultWireGuardAllowedIPs...)
	}
	if v, ok := takeAlias(p, "persistent_keepalive_interval", "keepAlive"); ok {
		peer["persistent_keepalive_interval"] = v
	}
	if v, ok := takeAlias(p, "reserved"); ok {
		peer["reserved"] = v
	} else if hasReserved {
		peer["reserved"] = reserved
	}
	for k, v := range p {
		peer[k] = v
	}
	return peer
}

// takeAlias removes every key in keys from m and returns the value of the
// first one present, so aliases of a consumed field never leak through.
func takeAlias(m map[string]any, keys ...string) (any, bool) {
	var value any
	found := false
	for _, k := range keys {
		v, ok := m[k]
		if !ok {
			continue
		}
		if !found {
			value, found = v, true
		}
		delete(m, k)
	}
	return value, found
}

func toMapSlice(v any) []map[string]any {
	switch list := v.(type) {
	case []map[string]any:
		return list
	case []any:
		out := make([]map[string]any, 0, len(list))
		for _, item := range list {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

// wireguardPrefixes turns interface addresses into prefixes: sing-box parses
// them as netip.Prefix and rejects the bare IPs that Xray configs often use.
func wireguardPrefixes(v any) any {
	switch val := v.(type) {
	case string:
		return []any{wireguardPrefix(val)}
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			if s, ok := item.(string); ok {
				out[i] = wireguardPrefix(s)
			} else {
				out[i] = item
			}
		}
		return out
	case []string:
		out := make([]any, len(val))
		for i, s := range val {
			out[i] = wireguardPrefix(s)
		}
		return out
	}
	return v
}

func wireguardPrefix(s string) string {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		return s
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	if addr.Is4() {
		return s + "/32"
	}
	return s + "/128"
}
