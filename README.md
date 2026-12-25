# Proxy Rules

Personal, public rule sets shared by [Surge](https://nssurge.com/) and
[Mihomo](https://wiki.metacubex.one/). They supplement third-party upstream
lists without copying those lists. This repository intentionally publishes only
non-sensitive custom rules; private company, LAN, Tailscale, Ponte, and device
rules remain in local profiles.

## Published rule sets

| Rule set | Policy supplied by the profile | Raw URL |
| --- | --- | --- |
| `Apple.list` | `Apple` | `https://raw.githubusercontent.com/cyenxchen/proxy-rules/main/rules/Apple.list` |
| `Claude.list` | `💎 Selected-IP` | `https://raw.githubusercontent.com/cyenxchen/proxy-rules/main/rules/Claude.list` |
| `Gemini.list` | `Gemini` | `https://raw.githubusercontent.com/cyenxchen/proxy-rules/main/rules/Gemini.list` |
| `Direct.list` | `DIRECT` | `https://raw.githubusercontent.com/cyenxchen/proxy-rules/main/rules/Direct.list` |
| `IndependentIP.list` | `💎 Selected-IP` | `https://raw.githubusercontent.com/cyenxchen/proxy-rules/main/rules/IndependentIP.list` |
| `JP.list` | `🇯🇵 JP` | `https://raw.githubusercontent.com/cyenxchen/proxy-rules/main/rules/JP.list` |
| `PlayStation.list` | `PlayStation` | `https://raw.githubusercontent.com/cyenxchen/proxy-rules/main/rules/PlayStation.list` |
| `Proxy.list` | `👻 Proxy` | `https://raw.githubusercontent.com/cyenxchen/proxy-rules/main/rules/Proxy.list` |
| `Reject.list` | `REJECT` | `https://raw.githubusercontent.com/cyenxchen/proxy-rules/main/rules/Reject.list` |
| `SGP.list` | `🇸🇬 SGP` | `https://raw.githubusercontent.com/cyenxchen/proxy-rules/main/rules/SGP.list` |
| `UK.list` | `Other` | `https://raw.githubusercontent.com/cyenxchen/proxy-rules/main/rules/UK.list` |
| `US.list` | `🇺🇸 US` | `https://raw.githubusercontent.com/cyenxchen/proxy-rules/main/rules/US.list` |

Surge example:

```ini
RULE-SET,https://raw.githubusercontent.com/cyenxchen/proxy-rules/main/rules/Reject.list,REJECT,extended-matching,"update-interval=86400"
RULE-SET,https://raw.githubusercontent.com/cyenxchen/proxy-rules/main/rules/Claude.list,"💎 Selected-IP",extended-matching,"update-interval=86400"
RULE-SET,https://raw.githubusercontent.com/cyenxchen/proxy-rules/main/rules/IndependentIP.list,"💎 Selected-IP",extended-matching,"update-interval=86400"
RULE-SET,https://raw.githubusercontent.com/cyenxchen/proxy-rules/main/rules/Proxy.list,"👻 Proxy",extended-matching,"update-interval=86400"
```

Mihomo uses the same raw files as classical text providers:

```yaml
rule-providers:
  customProxy:
    type: http
    behavior: classical
    format: text
    url: https://raw.githubusercontent.com/cyenxchen/proxy-rules/main/rules/Proxy.list
    path: ./rule_provider/custom-Proxy.list
    interval: 86400

rules:
  - RULE-SET,customProxy,👻 Proxy
```

Each file contains rules for one profile-supplied policy because a Surge
`RULE-SET` applies one policy to every sub-rule. Keep these custom rule sets
before broader upstream rule sets. Surge evaluates rules from top to bottom and
uses the first matching policy.

Keep `Reject.list` before the other custom rule sets and broader Bilibili or
China rules so domain blocking takes precedence over proxy and direct routing.
It includes a `DOMAIN-WILDCARD` entry; preserve that pattern rather than widening
it to a domain suffix or keyword match.

Policy names are supplied by each client and may differ. For example,
`Apple.list` uses `🍎 Apple` in Surge and `🍎 AppleStore` in Mihomo. Direct
rules use the built-in `DIRECT` policy on both clients.

Every Surge reference to these rule sets must enable `extended-matching`.
This lets Surge also match TLS SNI and HTTP Host when available, reducing
missed domain matches. Keep the option on the profile's `RULE-SET` reference;
each public list remains policy-free. The integration validator rejects
references that omit it.

### Gemini model APIs

`Gemini.list` covers the Gemini Developer API (REST, OpenAI-compatible API,
and Live WebSocket), plus the global, regional, and location-specific Vertex AI
API endpoints and their mTLS variants. Vertex AI hostnames can also serve other
models through the same API. See the [Gemini API reference](https://aistudio.google.com/api-reference)
and [Vertex AI endpoint documentation](https://docs.cloud.google.com/docs/security/compliance/restrict-endpoint-usage).

The list also covers Gemini web, Google AI Studio, the AI-specific web
endpoints retained from the previous Gemini rule set, and the Antigravity
CLI's AICode and Cloud Code API hosts. Use it ahead of the general Google
rules. Shared Google authentication, profile, and download hosts follow the
general Google rules. See the [Antigravity deployment documentation](https://docs.cloud.google.com/docs/security/compliance/deploy-antigravity-us-public-sector#disable-optional-apis).

Google [dynamically allocates public API IP addresses across services](https://docs.cloud.google.com/vpc/docs/access-apis-external-ip#ip-addresses-for-default-domains).
The list uses hostnames. Google-wide ranges and DNS snapshots cannot identify
Gemini traffic at the IP level.

### Steam routing boundary

`Direct.list` sends Steam game downloads and the CM/CDN selection path through
the built-in `DIRECT` policy. The broader upstream Steam and SteamCN lists must
follow it and use the general proxy policy, so store, community, friends,
authentication, broadcasts, and game traffic are not made direct by default.

The Steam client uses `api.steampowered.com` to discover login servers. Keep
this shared API out of `Direct.list` so the upstream Steam rules route it
through the general proxy. Game content downloads still use `DIRECT`.

The maintained download list follows Valve's public
[`GetSteamPipeDomains`](https://api.steampowered.com/ISteamDirectory/GetSteamPipeDomains/v1/)
and content-server directory responses. `steamserver.net` is also direct because
the CM session location can affect the selected download cell. Third-party CDN
rules use host-specific suffixes to keep unrelated services on their existing
routes. Keep `st.dl.eccdnx.com` exact so `broadcast.st.dl.eccdnx.com` stays
on the proxy. The `steamcontent.com` suffix covers the full cache fleet.

## Editing

- Put one Surge rule in each line.
- Do not include a policy name; the caller supplies the policy.
- Do not add `FINAL` or `pre-matching` to a rule set.
- Keep credentials, subscription URLs, private hostnames, and private network
  ranges out of this public repository.
- Run `python3 tests/validate_rules.py` before committing.
- Run `python3 -m unittest discover -s tests -p 'test_*.py'` for validator tests.
- Local Mihomo integration validation additionally requires PyYAML and uses
  `--mihomo-config /path/to/config.yaml`.

The validator logs each file's rule count, rejects unsupported syntax, unknown
files, and exact duplicates, and enforces conservative minimum counts to catch
truncation. With `--surge-config` or `--mihomo-config`, it also verifies every
published set's provider, policy, ordering, and completed inline-rule migration.
