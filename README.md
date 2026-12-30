# Ruleset Hub (`myRuleset`)

多端代理规则集自动构建系统：以 `main` 分支作为单一事实来源，自动拉取上游社区规则、执行本地二次裁剪（增 / 删 / 正则剔除 / 域名与 CIDR 折叠 / 熔断检查），并通过 GitHub Actions 编译发布适用于 **Mihomo、sing-box、Surge、Loon、Egern、Quantumult X、Shadowrocket** 的规则产物到独立的 `ruleset` 分支。

详细架构与设计规范见 [docs/design.md](docs/design.md)。

## 规则集分组与推荐匹配顺序

客户端配置规则时，建议按以下**自上而下**顺序引用（细粒度独立规则集可按需单独指定地区节点，或直接订阅对应聚合规则集）：

| 优先级 | 分组 | 规则集 | 推荐策略 |
| :---: | :--- | :--- | :--- |
| 1 | **Custom** | `direct` | `DIRECT`（最高优先级强制直连） |
| 2 | **Reject** | `ads`、`httpdns` | `REJECT`（广告拦截与 HTTPDNS 拦截） |
| 3 | **Custom** | `proxy` | `PROXY`（最高优先级强制代理） |
| 4 | **AI** | `openai` / `claude` / `gemini` / `copilot`（或聚合 `ai`） | 专用 AI 节点（如 US / SG） |
| 5 | **Crypto** | `binance` / `okx` / `bybit`（或聚合 `crypto`） | 专用合规节点（如 JP / TW，避开受限地区 IP） |
| 6 | **Streaming** | `youtube` / `netflix` / `disney` / `tiktok` / `spotify` / `bilibili`（或聚合 `streaming`） | 对应解锁流媒体节点（`bilibili` 可直连或港澳台） |
| 7 | **Social** | `telegram` / `twitter` / `discord`（或聚合 `social`） | 代理节点（`telegram` 建议固定低延迟节点） |
| 8 | **Dev** | `github`（或聚合 `dev`） | 代理节点 |
| 9 | **Tech** | `apple_cn` → `apple`、`google`、`microsoft` | `apple_cn` 走 `DIRECT`，其余按需直连或代理 |
| 10 | **Direct & LAN** | `lan` → `cn_domain` → `cn_ip` | `DIRECT`（局域网与国内直连） |
| 11 | **兜底** | `MATCH` / `FINAL` | `PROXY`（海外白名单模式） |

## 快速开始

```bash
# 创建虚拟环境并安装依赖（仅依赖 PyYAML）
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt pytest

# 1. 校验配置与本地 custom/*.list 语法
python -m src.cli validate --config rulesets.yaml

# 2. 构建所有规则集（使用本地缓存方便调试；若本机未安装 mihomo/sing-box 可追加 --no-mrs / --no-srs）
python -m src.cli build --config rulesets.yaml --out dist --cache-dir .cache

# 3. 仅构建单个或多个规则集
python -m src.cli build --only openai,claude,ai --out dist --cache-dir .cache

# 4. 对比两次构建的产物变化
python -m src.cli diff --old /tmp/prev --new dist

# 5. 运行单元测试
pytest -v
```

## 目录结构

- `rulesets.yaml`：全局规则集清单（上游源、分组、裁剪规则、输出目标与熔断阈值）
- `custom/`：本地二次裁剪文件（`*_include.list` / `*_exclude.list`，不写策略名）
- `src/`：解析器、裁剪折叠引擎、七端 Emitter（含 Mihomo `.mrs` 与 sing-box `.srs` 编译）、Manifest 生成器与 CLI
- `tests/`：单元测试
- `.github/workflows/build.yml`：push / PR 校验 / 每日定时同步并零噪音推送至 `ruleset` 分支
