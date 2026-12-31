# OmniRules

[![Build and Publish Rulesets](https://github.com/0nevps/OmniRules/actions/workflows/build.yml/badge.svg)](https://github.com/0nevps/OmniRules/actions/workflows/build.yml)
[![Live Explorer](https://img.shields.io/badge/Explorer-0nevps.github.io%2FOmniRules-5b8cff)](https://0nevps.github.io/OmniRules/)
[![Clients](https://img.shields.io/badge/Clients-7-38c98a)](#supported-clients--artifacts)
[![Rulesets](https://img.shields.io/badge/Rulesets-35-a78bfa)](#ruleset-groups--recommended-matching-order)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776ab)](#local-development--cli)

**OmniRules** is a declarative, automated multi-client proxy ruleset builder with a single source of truth on `main`. It syncs daily from actively maintained community upstream feeds, normalizes and merges them into a unified Intermediate Representation (IR), collapses redundant domains and overlapping IPv4/IPv6 CIDRs, validates safety thresholds, and publishes deterministic compiled artifacts to the isolated [`ruleset`](https://github.com/0nevps/OmniRules/tree/ruleset) branch for **7 proxy clients**.

- **Interactive Web Explorer**: **[https://0nevps.github.io/OmniRules/](https://0nevps.github.io/OmniRules/)** — search rulesets, run domain/IP rule lookup, preview files, copy raw/CDN URLs, and batch-export ordered client configurations.
- **Artifact Branch**: [`ruleset`](https://github.com/0nevps/OmniRules/tree/ruleset) — direct subscription files, `manifest.json` (with SHA-256 checksums), and an auto-generated link index.

---

## Supported Clients & Artifacts

Base URL (GitHub Raw): `https://raw.githubusercontent.com/0nevps/OmniRules/ruleset`
Mirror URL (jsDelivr CDN): `https://cdn.jsdelivr.net/gh/0nevps/OmniRules@ruleset`

| Client | Output Path(s) | Format Details |
| :--- | :--- | :--- |
| **Mihomo** (Clash Meta) | `mihomo/<name>_domain.mrs`<br>`mihomo/<name>_ip.mrs`<br>`mihomo/<name>_extra.list`<br>`mihomo/<name>.list` | Binary `.mrs` compiled via `mihomo convert-ruleset` for domains & IP CIDRs; remaining rules (e.g. `DOMAIN-KEYWORD`, `IP-ASN`, `PROCESS-NAME`) split into `*_extra.list`; full classical `.list` also emitted |
| **sing-box** | `singbox/<name>.srs`<br>`singbox/<name>.json` | v2 Headless Rule-Set source `.json` (domains, `ip_cidr`, `process_name`, `port`/`port_range` separated for clean OR semantics) + binary `.srs` compiled via `sing-box rule-set compile` |
| **Surge** | `surge/<name>.list` | Classical `.list` with `,no-resolve` on IP/ASN rules |
| **Loon** | `loon/<name>.list` | Classical `.list` with `,no-resolve` on IP/ASN rules (automatically skips unsupported types like `DOMAIN-REGEX` / `PROCESS-NAME`) |
| **Egern** | `egern/<name>.yaml` | Native Egern YAML rule-set (`no_resolve: true`, non-empty `*_set` keys only) |
| **Quantumult X** | `qx/<name>.list` | Native `HOST`, `HOST-SUFFIX`, `HOST-KEYWORD`, `IP-CIDR`, `IP6-CIDR`, `IP-ASN` syntax |
| **Shadowrocket** | `shadowrocket/<name>.list` | Classical `.list` with both IPv4 & IPv6 mapped to `IP-CIDR,...,no-resolve` and `DEST-PORT` |

---

## Client Configuration Examples

<details>
<summary><strong>Mihomo (High-Performance <code>.mrs</code> Mode)</strong></summary>

```yaml
rule-providers:
  ads_domain:
    type: http
    behavior: domain
    format: mrs
    interval: 86400
    url: "https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/mihomo/ads_domain.mrs"
  ai_domain:
    type: http
    behavior: domain
    format: mrs
    interval: 86400
    url: "https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/mihomo/ai_domain.mrs"
  crypto_domain:
    type: http
    behavior: domain
    format: mrs
    interval: 86400
    url: "https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/mihomo/crypto_domain.mrs"
  direct_domain:
    type: http
    behavior: domain
    format: mrs
    interval: 86400
    url: "https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/mihomo/direct_domain.mrs"
  cn_ip:
    type: http
    behavior: ipcidr
    format: mrs
    interval: 86400
    url: "https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/mihomo/cn_ip_ip.mrs"

rules:
  - RULE-SET,ads_domain,REJECT
  - RULE-SET,ai_domain,AI
  - RULE-SET,crypto_domain,Crypto
  - RULE-SET,direct_domain,DIRECT
  - RULE-SET,cn_ip,DIRECT
  - MATCH,PROXY
```

*(For smaller mixed rulesets, you can also subscribe to `mihomo/<name>.list` with `behavior: classical, format: text`.)*

</details>

<details>
<summary><strong>sing-box (Binary <code>.srs</code> Mode)</strong></summary>

```json
{
  "route": {
    "rule_set": [
      {
        "tag": "ads",
        "type": "remote",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/singbox/ads.srs",
        "download_detour": "Proxy",
        "update_interval": "1d"
      },
      {
        "tag": "ai",
        "type": "remote",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/singbox/ai.srs",
        "download_detour": "Proxy",
        "update_interval": "1d"
      },
      {
        "tag": "direct",
        "type": "remote",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/singbox/direct.srs",
        "download_detour": "Proxy",
        "update_interval": "1d"
      },
      {
        "tag": "cn_ip",
        "type": "remote",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/singbox/cn_ip.srs",
        "download_detour": "Proxy",
        "update_interval": "1d"
      }
    ],
    "rules": [
      { "rule_set": "ads", "action": "reject" },
      { "rule_set": "ai", "outbound": "AI" },
      { "rule_set": ["direct", "cn_ip"], "outbound": "direct" }
    ]
  }
}
```

</details>

<details>
<summary><strong>Surge</strong></summary>

```ini
[Rule]
RULE-SET,https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/surge/ads_lite.list,REJECT
RULE-SET,https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/surge/ai.list,AI
RULE-SET,https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/surge/crypto.list,Crypto
RULE-SET,https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/surge/lan.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/surge/direct.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/surge/cn_ip.list,DIRECT
FINAL,PROXY
```

</details>

<details>
<summary><strong>Loon</strong></summary>

```ini
[Remote Rule]
https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/loon/ads_lite.list, policy=REJECT, tag=Ads, enabled=true
https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/loon/ai.list, policy=AI, tag=AI, enabled=true
https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/loon/crypto.list, policy=Crypto, tag=Crypto, enabled=true
https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/loon/lan.list, policy=DIRECT, tag=LAN, enabled=true
https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/loon/direct.list, policy=DIRECT, tag=Direct, enabled=true
https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/loon/cn_ip.list, policy=DIRECT, tag=CN_IP, enabled=true
```

</details>

<details>
<summary><strong>Egern</strong></summary>

```yaml
rules:
  - rule_set:
      match: "https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/egern/ads_lite.yaml"
      policy: REJECT
  - rule_set:
      match: "https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/egern/ai.yaml"
      policy: AI
  - rule_set:
      match: "https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/egern/lan.yaml"
      policy: DIRECT
  - rule_set:
      match: "https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/egern/direct.yaml"
      policy: DIRECT
  - rule_set:
      match: "https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/egern/cn_ip.yaml"
      policy: DIRECT
```

</details>

<details>
<summary><strong>Quantumult X</strong></summary>

```ini
[filter_remote]
https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/qx/ads_lite.list, tag=Ads, force-policy=REJECT, update-interval=86400, opt-parser=false, enabled=true
https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/qx/ai.list, tag=AI, force-policy=AI, update-interval=86400, opt-parser=false, enabled=true
https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/qx/lan.list, tag=LAN, force-policy=DIRECT, update-interval=86400, opt-parser=false, enabled=true
https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/qx/direct.list, tag=Direct, force-policy=DIRECT, update-interval=86400, opt-parser=false, enabled=true
https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/qx/cn_ip.list, tag=CN_IP, force-policy=DIRECT, update-interval=86400, opt-parser=false, enabled=true
```

</details>

<details>
<summary><strong>Shadowrocket</strong></summary>

```ini
[Rule]
RULE-SET,https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/shadowrocket/ads_lite.list,REJECT
RULE-SET,https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/shadowrocket/ai.list,AI
RULE-SET,https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/shadowrocket/crypto.list,Crypto
RULE-SET,https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/shadowrocket/lan.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/shadowrocket/direct.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/0nevps/OmniRules/ruleset/shadowrocket/cn_ip.list,DIRECT
FINAL,PROXY
```

</details>

---

## Ruleset Groups & Recommended Matching Order

Place rules from **top to bottom** in the following priority order. Both fine-grained per-service rulesets (for per-region routing) and aggregated category rulesets are provided:

| Priority | Group | Rulesets | Recommended Policy |
| :---: | :--- | :--- | :--- |
| 1 | **Reject** | `ads` (comprehensive, ~107k) **or** `ads_lite` (lightweight, ~1.2k), `httpdns` | `REJECT` |
| 2 | **AI** | `openai`, `claude`, `gemini`, `copilot` (or aggregated `ai`) | Dedicated AI node (e.g., US / SG) |
| 3 | **Crypto** | `binance`, `okx`, `bybit` (or aggregated `crypto`) | Compliant non-restricted node (e.g., JP / TW) |
| 4 | **Streaming** | `youtube`, `netflix`, `disney`, `tiktok`, `spotify`, `bilibili` (or aggregated `streaming`) | Media unlock nodes (`bilibili` direct or HK/TW) |
| 5 | **Social** | `telegram`, `twitter`, `discord` (or aggregated `social`) | Proxy node (stable low-latency node for Telegram) |
| 6 | **Dev** | `github` (or aggregated `dev`) | Proxy node |
| 7 | **Tech** | `apple_cn` → `apple`, `google`, `microsoft` | `DIRECT` for `apple_cn`; route others as needed |
| 8 | **Proxy** | `gfw` (lightweight) **or** `proxy` (comprehensive non-CN) | `PROXY` |
| 9 | **Direct & LAN** | `lan` → `direct` **or** `cn_domain` → `cn_ip` | `DIRECT` |
| 10 | **Fallback** | `MATCH` / `FINAL` | `PROXY` (whitelist mode) or `DIRECT` (blacklist mode) |

> **Selection tips**
> - **`ads` vs `ads_lite`**: Use `ads` for desktop/router clients (especially Mihomo `.mrs` / sing-box `.srs`); use `ads_lite` on memory-constrained mobile clients.
> - **`direct` vs `cn_domain`**: `direct` is a superset of `cn_domain` (adds upstream CDN/domestic direct fixes). Subscribe to **one** of them alongside `lan` and `cn_ip` — no need to include both.

---

## Upstream Sources

All 35 rulesets are synced 100% from actively maintained, daily-updated community repositories (zero archived sources):

- **[MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)** (synced from `v2fly/domain-list-community` & GeoIP)
- **[SukkaW/Surge](https://github.com/SukkaW/Surge)** (`ruleset.skk.moe`)
- **[DustinWin/ruleset_geodata](https://github.com/DustinWin/ruleset_geodata)** (`mihomo-ruleset`)
- **[Loyalsoldier/clash-rules](https://github.com/Loyalsoldier/clash-rules)**
- **[privacy-protection-tools/anti-AD](https://github.com/privacy-protection-tools/anti-AD)**

---

## Processing Pipeline & Safety Guarantees

Each ruleset is compiled deterministically through a 6-stage pipeline:

1. **Fetch & Parse** — Retries, timeouts, optional local caching, and automatic **HTML/XML pollution rejection** so broken upstream pages can never be parsed as rules. Supports `classical`/`surge`, `qx`, `shadowrocket`, `clash-yaml`, `domain-list`, `ipcidr-list`, `egern-yaml`, `singbox-json`, and `auto` detection.
2. **Exclude** — Optional pruning by exact rule, `VALUE,<domain>` (domain + all subdomains), or `regex:<pattern>`.
3. **Include** — Optional whitelist additions applied strictly *after* exclusions.
4. **Domain Collapse** — Removes redundant domains and child suffixes already covered by a broader `DOMAIN-SUFFIX` in O(N × labels) time.
5. **CIDR Collapse** — Aggregates overlapping and adjacent IPv4/IPv6 CIDR blocks via Python's `ipaddress.collapse_addresses`.
6. **Deterministic Sort & Circuit Breaker** — Sorts deterministically for byte-identical outputs across runs and aborts the build if any ruleset drops below its `min_rules` threshold.

---

## Web Explorer

Hosted directly via GitHub Pages at **[https://0nevps.github.io/OmniRules/](https://0nevps.github.io/OmniRules/)**:

- Zero-dependency static single-page app (`web/index.html`) that loads live `manifest.json` and rule files directly from `raw.githubusercontent.com/0nevps/OmniRules/ruleset/`
- Instant client switcher across all **7 clients** (including Mihomo `.mrs`/`.list` and sing-box `.srs`/`.json` toggles)
- Subscription URL mirror switcher (**GitHub Raw**, **jsDelivr CDN**, or **Custom URL Prefix**)
- **Filter Rulesets** and **Rule Lookup** (scan rulesets for any domain, keyword, or IP with reverse `DOMAIN-SUFFIX` matching)
- Paginated in-browser file preview (handles 100k+ line files smoothly), SHA-256 inspection, and multi-select **Batch Config Exporter** with editable policy names

---

## Automation & Branch Isolation

- **`main` branch**: Declarative configuration (`rulesets.yaml`), builder engine (`src/`), web explorer (`web/index.html`), and unit tests (`tests/`).
- **`ruleset` branch**: Auto-generated 7-client artifacts, `manifest.json`, `README.md`, and `index.html` (served by GitHub Pages).
- **GitHub Actions** ([`.github/workflows/build.yml`](.github/workflows/build.yml)):
  - Triggers on pushes to `main`, daily at **`20:00 UTC` (`04:00 CST`)**, and manual `workflow_dispatch`.
  - Runs `pytest` and config validation on pull requests without modifying `ruleset`.
  - **Zero-noise commits**: No timestamps are embedded in artifacts or `manifest.json`; commits to `ruleset` are skipped automatically when compiled contents have not changed.

---

## Local Development & CLI

Python **3.11+** with `PyYAML` as the only runtime dependency:

```bash
# Set up virtual environment
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt pytest

# 1. Validate rulesets.yaml syntax and configuration
python -m src.cli validate --config rulesets.yaml

# 2. Build all rulesets (pass --no-mrs / --no-srs if mihomo or sing-box is not installed locally)
python -m src.cli build --config rulesets.yaml --out dist --cache-dir .cache

# 3. Build specific rulesets only
python -m src.cli build --only openai,claude,ai --out dist --cache-dir .cache

# 4. Diff two build directories
python -m src.cli diff --old /tmp/prev --new dist

# 5. Preview the Web Explorer locally
python3 -m http.server -d dist 8080

# 6. Run unit tests
pytest -v
```

## Repository Layout

```text
OmniRules/
├── rulesets.yaml              # Declarative manifest of upstream sources, groups & thresholds
├── src/
│   ├── cli.py                 # CLI entry point (build / validate / diff)
│   ├── models.py              # IR models, normalization & config loader
│   ├── fetcher.py             # HTTP fetcher with retries, cache & HTML pollution guard
│   ├── parsers.py             # Multi-format parsers into unified IR
│   ├── processor.py           # Merge, prune, domain/CIDR collapse & min_rules breaker
│   ├── manifest.py            # Deterministic manifest.json, README.md & web UI emitter
│   └── emitters/              # Mihomo, sing-box, Surge, Loon, Egern, QX, Shadowrocket
├── web/
│   └── index.html             # Zero-dependency single-page Ruleset Explorer
├── tests/                     # Unit tests for parsers, processor, fetcher, emitters & CLI
└── .github/workflows/
    └── build.yml              # Automated test, build & publish workflow
```
