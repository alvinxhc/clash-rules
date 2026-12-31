# Clash Rules

This public repository contains user-owned Mihomo rule sets for MarcoMovie and personal traffic routing.

It contains domain and IP rules only. It does not contain proxy nodes, UUIDs, passwords, private keys, subscription tokens, cookies, media files, or playback credentials. The validator treats exact direct/reject intersections as errors. Broad `DOMAIN-KEYWORD` rules that could intersect reject suffixes, exact domains, or other keyword rules are emitted as review warnings so the intentionally broad `m-team` direct rule remains visible without blocking the repository check.

Run the checks from the repository root.

```bash
python -m pytest tests/test_validate_rules.py -q
python scripts/validate_rules.py .
```

The validator scans all readable non-binary repository files, excluding VCS and local generated metadata, for credential-shaped values, proxy URIs, subscription parameters, and private endpoints. It prints review warnings for broad keyword intersections.

| File | Intended target | Contents |
|---|---|---|
| `marco-direct.yaml` | `DIRECT` | Hosts and IPs extracted from the cleaned MarcoMovie playlist and the current TVBox configuration. It includes manifest, key, and segment CDN families. |
| `marco-block.yaml` | `REJECT` | Hosts and IPs confirmed as fake sources, advertising pools, short video placeholders, or known bad relay pools. |
| `custom-direct.yaml` | `DIRECT` | User-owned direct-routing entries from the maintained Clash configuration. |
| `custom-v4.yaml` | `🌐v4` on `clash-all.yaml`, `🔱自动选择` on the older local profiles | Entries that previously targeted the IPv4 proxy group. |
| `custom-green.yaml` | `Green专线` where that group exists | Entries that previously targeted the Green dedicated group. |
| `custom-tiktok.yaml` | `🎵TikTok` on `clash-all.yaml`, `📱TikTok解锁` on the older local profiles | Overseas ByteDance and related service entries. |
| `custom-proxy.yaml` | `🌍选择代理` | User-owned entries that need the general proxy group. |
| `custom-reject.yaml` | `⛔广告拦截` | User-owned domain and IP reject entries. |

Special rules that refer to the user's own domains, internal names, VPS node ranges, WireGuard networks, or subscription services remain in the main configuration. Composite rules such as the Google UDP 443 fallback rules also remain in the main configuration because they are not simple domain payloads.

## MarcoMovie direct evidence

The direct list includes the current cleaned playlist and the TVBox sites configuration. Separate segment hosts were added after chain tests showed that a manifest host and its media segment host can differ. The initial tested cases included `v.gsuus.com` with `gs.gszyi.com` segments, `v.fengbao15.com`, `player.yzzyvip-35.com`, `vod1.maowushi.com`, `modujx17.com`, `huyall.com` with `baisiweiting.com` segments, and `bfikuncdn.com`.

## MarcoMovie block evidence

The block list includes hosts that produced mp4 placeholders, 400-number advertising frames, or randomly redirected to `/applive/` and `/appadhw/` advertising pools during repeated chain tests. `/audio/` is a path-level application blacklist and is intentionally kept in the application configuration because a domain rule cannot express that path match.

## Use from Mihomo

The rule providers should be declared with `behavior: classical` because the payload contains full `DOMAIN`, `DOMAIN-SUFFIX`, and `IP-CIDR` rule lines. The MarcoMovie block and direct providers must appear before broad `tld-not-cn` rules.

The raw files are available at:

```text
https://raw.githubusercontent.com/alvinxhc/clash-rules/main/marco-direct.yaml
https://raw.githubusercontent.com/alvinxhc/clash-rules/main/marco-block.yaml
https://raw.githubusercontent.com/alvinxhc/clash-rules/main/custom-direct.yaml
https://raw.githubusercontent.com/alvinxhc/clash-rules/main/custom-v4.yaml
https://raw.githubusercontent.com/alvinxhc/clash-rules/main/custom-green.yaml
https://raw.githubusercontent.com/alvinxhc/clash-rules/main/custom-tiktok.yaml
https://raw.githubusercontent.com/alvinxhc/clash-rules/main/custom-proxy.yaml
https://raw.githubusercontent.com/alvinxhc/clash-rules/main/custom-reject.yaml
```

## Verification record

The current review covers the latest branch tip against `main`. The source was the MarcoMovie Clash rules migration plan and the client-visible configuration contract. The repository checks completed with `25` passing tests and `validated 8 rule files`. The deployed `clash-all.yaml` was checked independently through its subscription address, and its public response matched the verified source hash.

Rules were first assembled on 2026-12-30. Every future change should include its source and verification result in the commit message or this document.
