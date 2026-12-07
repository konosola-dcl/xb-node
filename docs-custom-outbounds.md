# Custom Outbounds

## Quick Example

```json
{
  "custom_outbounds": [
    {
      "tag": "warp",
      "protocol": "wireguard",
      "settings": {
        "peers": [{"address": "162.159.195.1"}],
        "private_key": "aMzA..."
      }
    },
    {
      "tag": "us-proxy",
      "protocol": "socks",
      "settings": {"servers": [{"address": "1.2.3.4", "port": 1080}]},
      "proxy_tag": "warp"
    }
  ]
}
```

## Supported Protocols

| Protocol | Xray | Sing-box |
|----------|------|----------|
| vmess | ✅ | ✅ |
| vless | ✅ | ✅ |
| trojan | ✅ | ✅ |
| shadowsocks | ✅ | ✅ |
| socks | ✅ | ✅ |
| http | ✅ | ✅ |
| wireguard | ✅ | ✅ |
| tuic | ❌ | ✅ |
| hysteria2 | ❌ | ✅ |
| anytls | ❌ | ✅ |
| naive | ❌ | ✅ |
| mieru | ❌ | ✅ |

## Core Fields

| Field | Required | Description |
|-------|----------|-------------|
| `tag` | ✅ | Outbound tag, referenced in routes |
| `protocol` | ✅ | Protocol type |
| `settings` | ✅ | Protocol-specific configuration |
| `proxy_tag` | ❌ | Chain to another outbound (references its tag). Written as `detour` on sing-box and `streamSettings.sockopt.dialerProxy` on Xray |

## WireGuard on sing-box

sing-box 1.13 removed the WireGuard outbound, so on sing-box nodes every `wireguard` entry (panel `custom_outbounds` or local `kernel.custom_outbound`) is generated as a WireGuard **endpoint**. The tag stays the same, so routes and `proxy_tag` chains that point at it keep working.

`settings` may use any of these layouts:

| Layout | Keys |
|--------|------|
| sing-box endpoint | `address`, `private_key`, `peers[].address` / `port` / `public_key` / `allowed_ips` / `reserved`, `mtu` |
| Legacy sing-box outbound | `local_address`, `private_key`, `server`, `server_port`, `peer_public_key`, `reserved`, `mtu` |
| Xray | `secretKey`, `address`, `peers[].endpoint` (`host:port`) / `publicKey` / `allowedIPs` / `keepAlive`, `reserved`, `mtu` |

Bare interface addresses get `/32` or `/128`, peers without `allowed_ips` get `0.0.0.0/0` and `::/0`, a top-level `reserved` moves onto each peer, and Xray-only keys (`domainStrategy`, `kernelMode`, `noKernelTun`) are dropped. On sing-box, `proxy_tag` is written as the dial field `detour`.

## Best Practices

- **Prefer** `custom_outbounds`: panel-managed, cross-kernel compatible
- **Use** `kernel.custom_outbound` only: when native fields are needed
