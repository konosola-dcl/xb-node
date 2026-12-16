# Custom Routes

## Quick Example

```json
{
  "custom_route_rules": [
    {
      "name": "direct-example",
      "match": {"domain_suffixes": ["example.com"]},
      "action": {"type": "direct"}
    },
    {
      "name": "block-ads",
      "match": {"domains": ["ads.example.com"]},
      "action": {"type": "block"}
    },
    {
      "name": "route-warp",
      "match": {"ip_cidrs": ["1.1.1.0/24"], "ports": ["80", "443"]},
      "action": {"type": "route", "target": "warp-out"}
    }
  ]
}
```

## Match Conditions

| Condition | Description | Example |
|-----------|-------------|---------|
| `domains` | Exact domain match | `["api.example.com"]` |
| `domain_suffixes` | Suffix match | `["example.com"]` |
| `ip_cidrs` | IP CIDR ranges | `["10.0.0.0/8"]` |
| `ports` | Port (single or range) | `["443", "8000-9000"]` |
| `networks` | Protocol | `["tcp"]` or `["udp"]` |
| `source_cidrs` | Source IP CIDR | `["192.168.1.0/24"]` |
| `source_ports` | Source port | `["1024-65535"]` |

## Action Types

| Action | Description |
|--------|-------------|
| `{"type": "direct"}` | Direct connection, bypass proxy |
| `{"type": "block"}` | Block connection |
| `{"type": "route", "target": "tag"}` | Route to specified outbound (by tag) |

## Matching by Protocol (Panel Routes)

A panel route match entry written as `protocol:<name>` matches connections by
the application protocol the kernel sniffs from their first bytes, not by
destination. For example, to block BitTorrent create a panel route with match
`protocol:bittorrent` and action `block`, then bind it to the nodes.

| Name | Xray | Sing-box |
|------|------|----------|
| `bittorrent` | TCP handshake, uTP | TCP handshake, uTP, UDP tracker |
| `http`, `tls`, `quic` | ✅ | ✅ |
| `dns`, `stun`, `dtls`, `ssh`, `rdp`, `ntp` | ❌ | ✅ |

- Sniffing is turned on only when a route matches on protocol, so other nodes
  are unaffected. It only labels connections: destinations and domain matching
  are unchanged. Xray sniffs on the inbound; sing-box gets a `sniff` rule first
  in the route that runs only the sniffers those routes name.
- Names the kernel cannot sniff are dropped with a warning in the log, so the
  kernel still starts.
- Encrypted BitTorrent (MSE/PE) and DHT are not recognised by either kernel.
- Raw `custom_routes` and local `kernel.custom_route` rules that set
  `protocol` turn on sniffing the same way.
- Older xb-node versions read `protocol:bittorrent` as a domain suffix, so it
  never matches there: upgrade the nodes before relying on the route.

## Application Order

1. Structured `custom_route_rules` (highest priority)
2. Raw `custom_routes`
3. Built-in blocklist rules
4. Panel routes

## Kernel Compatibility

| Feature | Xray | Sing-box |
|---------|------|----------|
| All match conditions | ✅ | ✅ |
| direct / block / route | ✅ | ✅ |

## Best Practices

- **Prefer** `custom_route_rules`: cross-kernel compatible, panel-managed
- **Use** `custom_routes` only: when native features are needed (e.g., load balancing)
