# Ruleset Hub (`MyRuleset`)

A declarative multi-client proxy ruleset builder with a single source of truth on `main`. It fetches and merges upstream community lists, applies local overrides (include / exclude / regex / domain & CIDR collapsing / circuit-breaker protection), and automatically publishes compiled artifacts via GitHub Actions to an isolated `ruleset` branch for **7 proxy clients**:

- **Mihomo** (`.list`, `*_domain.mrs`, `*_ip.mrs`, `*_extra.list`)
- **sing-box** (`.json` v2 headless source + compiled `.srs` binary)
- **Surge** (`.list`)
- **Loon** (`.list`)
- **Egern** (`.yaml`)
- **Quantumult X** (`.list`)
- **Shadowrocket** (`.list`)

## Ruleset Groups & Recommended Matching Order

When configuring your proxy client, place rules from **top to bottom** in the following priority order (use fine-grained service rulesets for per-region routing, or subscribe to the aggregated rulesets for simplicity):

| Priority | Group | Rulesets | Recommended Policy |
| :---: | :--- | :--- | :--- |
| 1 | **Custom** | `direct` | `DIRECT` (highest-priority personal direct rules) |
| 2 | **Reject** | `ads`, `httpdns` | `REJECT` (ad blocking, trackers & HTTPDNS blocking) |
| 3 | **Custom** | `proxy` | `PROXY` (highest-priority personal proxy rules) |
| 4 | **AI** | `openai`, `claude`, `gemini`, `copilot` (or aggregated `ai`) | Dedicated AI node (e.g., US / SG) |
| 5 | **Crypto** | `binance`, `okx`, `bybit` (or aggregated `crypto`) | Compliant non-restricted region node (e.g., JP / TW) |
| 6 | **Streaming** | `youtube`, `netflix`, `disney`, `tiktok`, `spotify`, `bilibili` (or aggregated `streaming`) | Media unlock nodes (`bilibili` direct or HK/TW) |
| 7 | **Social** | `telegram`, `twitter`, `discord` (or aggregated `social`) | Proxy node (stable low-latency node for Telegram) |
| 8 | **Dev** | `github` (or aggregated `dev`) | Proxy node |
| 9 | **Tech** | `apple_cn` → `apple`, `google`, `microsoft` | `DIRECT` for `apple_cn`; route others as needed |
| 10 | **Direct & LAN** | `lan` → `cn_domain` → `cn_ip` | `DIRECT` (private networks & Mainland China) |
| 11 | **Fallback** | `MATCH` / `FINAL` | `PROXY` |

## Processing Pipeline

Each ruleset is compiled deterministically in 6 stages:

1. **Fetch & Parse** — Downloads upstream text/YAML/JSON feeds with retries, timeouts, optional local caching, and HTML/XML error-page pollution detection.
2. **Exclude** — Removes rules matching exact entries, `VALUE,<domain>` (domain + all subdomains), or `regex:<pattern>`.
3. **Include** — Adds local whitelist rules after exclusions so local overrides always take precedence.
4. **Domain Collapse** — Removes redundant subdomains already covered by a broader `DOMAIN-SUFFIX`.
5. **CIDR Collapse** — Aggregates overlapping and adjacent IPv4/IPv6 CIDR blocks.
6. **Sort & Circuit Breaker** — Sorts deterministically and aborts the build if the final count drops below `min_rules`.

## Local Usage

```bash
# Set up a virtual environment (PyYAML is the only runtime dependency)
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt pytest

# 1. Validate rulesets.yaml and custom/*.list syntax
python -m src.cli validate --config rulesets.yaml

# 2. Build all rulesets (add --no-mrs / --no-srs if mihomo or sing-box is not installed locally)
python -m src.cli build --config rulesets.yaml --out dist --cache-dir .cache

# 3. Build specific rulesets only
python -m src.cli build --only openai,claude,ai --out dist --cache-dir .cache

# 4. Diff two build directories
python -m src.cli diff --old /tmp/prev --new dist

# 5. Preview the interactive Web Explorer locally
python3 -m http.server -d dist 8080

# 6. Run unit tests
pytest -v
```

## Web Explorer (`index.html`)

Each build emits a zero-dependency static Web UI (`index.html`) at the root of the `ruleset` branch alongside `manifest.json`:

- Switch between all **7 clients** (including Mihomo `.mrs`/`.list` and sing-box `.srs`/`.json` modes)
- Switch subscription URL bases (**GitHub Raw**, **jsDelivr CDN**, **Same Origin**, or a **Custom URL Prefix**)
- Filter rulesets by name/group or run **Rule Lookup** to scan rulesets for a domain, keyword, or IP
- Preview rule files with in-file search, copy individual URLs/snippets, or multi-select rulesets to export a complete ordered client configuration

To host it online, point **GitHub Pages** (`ruleset` branch, `/ (root)`) or **Cloudflare Pages** (`ruleset` branch, no build command) directly at the `ruleset` branch.

## Automation & Branch Isolation

- **`main` branch**: Source configuration (`rulesets.yaml`), local overrides (`custom/*.list`), builder (`src/`), and tests (`tests/`).
- **`ruleset` branch**: Auto-generated client artifacts, `manifest.json` (with SHA-256 checksums), and a categorized `README.md` containing direct subscription URLs.
- **GitHub Actions** (`.github/workflows/build.yml`):
  - Runs automatically on pushes to `main`, daily at `20:00 UTC` (`04:00 CST`), and on manual `workflow_dispatch`.
  - Runs `pytest` and config validation on pull requests without modifying `ruleset`.
  - Skips committing to `ruleset` when rule contents have not changed (zero-noise commits).

## Repository Layout

- `rulesets.yaml` — Declarative manifest of upstream sources, groups, overrides, targets, and `min_rules` thresholds
- `custom/` — Local include/exclude override lists (no policy column)
- `src/` — IR models, fetcher, multi-format parsers, processor, 7-client emitters (including `.mrs` & `.srs` compilation), manifest generator, and CLI
- `web/` — Static single-page Ruleset Explorer (`index.html`) copied into the `ruleset` branch root
- `tests/` — Unit tests covering parsing, pruning precedence, domain/CIDR collapsing, emitters, and CLI
- `.github/workflows/build.yml` — Automated test, build, and publish workflow
