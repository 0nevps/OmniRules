# 多端代理规则集自动构建系统（Ruleset Hub）开发文档

> **目标**：维护一套单一事实来源（Single Source of Truth），自动拉取并合并上游社区规则集，支持本地二次裁剪（增 / 删 / 正则剔除 / 去重折叠），并通过 GitHub Actions 自动编译发布适用于 **Mihomo、Surge、Loon、Egern、Quantumult X** 五大客户端的最优规则产物。

---

## 1. 核心架构与数据流

```mermaid
flowchart LR
    U["上游社区规则<br/>(list / yaml / qx / domain / ipcidr)"] --> P["Parser 解析器"]
    L["本地裁剪配置<br/>(rulesets.yaml + custom/*.list)"] --> M["Merge & Prune 引擎"]
    P --> IR["统一中间表示 (IR)"]
    IR --> M
    M --> V["校验 · 去重 · 折叠 · 熔断检查"]
    V --> E1["Mihomo (.mrs + .list)"]
    V --> E2["Surge (.list)"]
    V --> E3["Loon (.list)"]
    V --> E4["Egern (.yaml)"]
    V --> E5["Quantumult X (.list)"]
    E1 & E2 & E3 & E4 & E5 --> B["独立产物分支 (ruleset)"]
```

### 设计原则
1. **源码与产物分支隔离**：`main` 分支只保留声明配置、本地自定义规则和构建脚本；编译结果由 CI 推送到独立的 `ruleset` 分支，保持 `main` 提交记录干净。
2. **统一中间表示（IR）**：所有上游格式先归一化为内部 IR，再统一做裁剪、去重、CIDR 合并与多端输出，新增客户端只需增加一个 Emitter。
3. **安全熔断**：上游返回 404/HTML 错误页或规则数量异常暴跌时中止发布，绝不将空规则推上线导致断网。
4. **零噪音提交**：规则文件不写入会频繁变动的时间戳，仅当规则内容真正变化时才向 `ruleset` 分支产生新 commit。

---

## 2. 仓库目录规划

### 2.1 `main` 分支（开发与配置源码）

```text
my-rules/
├── rulesets.yaml                 # 全局规则集清单（声明上游源、裁剪规则与输出目标）
├── custom/                       # 本地二次裁剪文件（支持 # 注释）
│   ├── ai_include.list           # 本地追加规则
│   ├── ai_exclude.list           # 本地剔除规则（支持精确条目与 regex:）
│   ├── direct_include.list
│   └── proxy_include.list
├── src/
│   ├── __init__.py
│   ├── cli.py                    # CLI 入口（build / validate / diff）
│   ├── models.py                 # IR 数据模型与规则类型枚举
│   ├── fetcher.py                # HTTP 拉取（重试、超时、本地缓存、防 HTML 污染）
│   ├── parsers.py                # 多格式解析器（surge/classical/yaml/qx/egern/domain/ip）
│   ├── processor.py              # 合并、裁剪、校验、域名/CIDR 去重折叠与熔断检查
│   ├── emitters/
│   │   ├── __init__.py
│   │   ├── surge.py              # Surge / Loon .list 输出
│   │   ├── egern.py              # Egern 原生 .yaml 输出
│   │   ├── qx.py                 # Quantumult X .list 输出
│   │   └── mihomo.py             # Mihomo .list + 调用 mihomo convert-ruleset 编译 .mrs
│   └── manifest.py               # 生成 manifest.json 与产物分支 README.md
├── tests/                        # 单元测试（解析、裁剪顺序、折叠、多端输出）
├── requirements.txt              # 仅依赖 PyYAML
└── .github/
    └── workflows/
        └── build.yml             # push / 每日定时 / 手动触发自动构建并推送到 ruleset 分支
```

### 2.2 `ruleset` 分支（自动发布产物，客户端直接订阅）

```text
ruleset 分支/
├── README.md                     # 自动生成：各规则集条目统计 + 5 端直链列表
├── manifest.json                 # 构建元信息、条目计数、各文件 sha256
├── surge/
│   ├── ai.list
│   └── direct.list
├── loon/
│   ├── ai.list
│   └── direct.list
├── egern/
│   ├── ai.yaml
│   └── direct.yaml
├── qx/
│   ├── ai.list
│   └── direct.list
└── mihomo/
    ├── ai.list                   # 完整 classical（一条引用最省事）
    ├── ai_domain.mrs             # 纯域名二进制规则集（仅在有域名条目时生成）
    ├── ai_ip.mrs                 # 纯 IP 二进制规则集（仅在有 IP 条目时生成）
    └── ai_extra.list             # 无法编入 .mrs 的剩余规则（keyword/process 等，有则生成）
```

---

## 3. 技术栈选型

推荐 **Python 3.11+**（唯一第三方依赖：`PyYAML`）：
- 标准库内置 `ipaddress`（原生支持 IPv4/IPv6 CIDR 校验与 `collapse_addresses` 自动聚合网段）、`urllib`/`http`、`re`、`subprocess`；
- 在 GitHub Actions `ubuntu-latest` 上开箱即用，构建几十万条规则仅需数秒；
- 如需编译 Mihomo `.mrs`，CI 步骤直接下载官方 `mihomo` 二进制，由 `emitters/mihomo.py` 调用 `mihomo convert-ruleset`。

---

## 4. 声明式配置规范（`rulesets.yaml`）

```yaml
defaults:
  targets: [mihomo, surge, loon, egern, qx]
  collapse_cidr: true             # 合并相邻/包含的 IPv4/IPv6 网段
  collapse_domain: true           # 若已有 DOMAIN-SUFFIX,a.com，自动去除冗余的 DOMAIN,x.a.com
  on_source_error: fail           # fail（严格中止）| warn（跳过失败源，仍受 min_rules 保护）

rulesets:
  ai:
    description: "AI services (ChatGPT, Claude, Gemini, etc.)"
    min_rules: 50                 # 安全熔断阈值：最终规则数低于此值则构建失败
    sources:
      # 注意：上游请引用文本/YAML 源（.mrs 为单向二进制格式，无法反编译）
      - url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ai-!cn.list
        format: domain-list
      - url: https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/OpenAI/OpenAI.list
        format: classical
    exclude:
      files:
        - custom/ai_exclude.list
      inline:
        - DOMAIN-SUFFIX,example-unwanted.com
        - regex:^DOMAIN-KEYWORD,.*tracking.*
    include:
      files:
        - custom/ai_include.list
      inline:
        - DOMAIN-SUFFIX,anthropic.com
        - DOMAIN-SUFFIX,cursor.sh

  direct:
    description: "Personal direct rules"
    min_rules: 1
    targets: [mihomo, surge, loon, egern, qx]
    sources: []                   # 支持纯本地自维护（无上游源）
    include:
      files:
        - custom/direct_include.list
```

### 本地自定义文件语法（`custom/*.list`）
- `#` 或 `;` 开头为注释，空行忽略；
- 使用标准 Classical 语法（**不写策略名**）：
  - `DOMAIN,api.example.com`
  - `DOMAIN-SUFFIX,example.com`
  - `DOMAIN-KEYWORD,openai`
  - `DOMAIN-REGEX,^foo\..*\.com$`
  - `IP-CIDR,10.0.0.0/8`
  - `IP-CIDR6,fd7a:115c:a1e0::/48`
  - `IP-ASN,13335`
  - `PROCESS-NAME,Tailscale`
- 剔除文件（`*_exclude.list`）额外支持：
  - 精确剔除：`DOMAIN-SUFFIX,foo.com`
  - 按值通配剔除：`VALUE,foo.com`（同时剔除 `DOMAIN,foo.com`、`DOMAIN-SUFFIX,foo.com` 及子域）
  - 正则剔除：`regex:^DOMAIN-SUFFIX,.*\.ads\.com$`

---

## 5. 内部中间表示（IR）与规范化

### 5.1 统一规则模型（`src/models.py`）

```python
class RuleType(str, Enum):
    DOMAIN = "DOMAIN"
    DOMAIN_SUFFIX = "DOMAIN-SUFFIX"
    DOMAIN_KEYWORD = "DOMAIN-KEYWORD"
    DOMAIN_REGEX = "DOMAIN-REGEX"
    IP_CIDR = "IP-CIDR"
    IP_CIDR6 = "IP-CIDR6"
    IP_ASN = "IP-ASN"
    PROCESS_NAME = "PROCESS-NAME"
    DST_PORT = "DST-PORT"

@dataclass(frozen=True)
class Rule:
    type: RuleType
    value: str        # 已规范化（域名小写无首尾点、CIDR 经 ip_network 标准化）
```

### 5.2 规范化规则
- **域名类**（`DOMAIN` / `DOMAIN-SUFFIX`）：`strip().lower().rstrip(".")`；去除前导 `.` 或 `+.` 并映射为 `DOMAIN-SUFFIX`；过滤空值或非法空白字符。
- **IP 类**（`IP-CIDR` / `IP-CIDR6`）：通过 `ipaddress.ip_network(val, strict=False)` 校验合法性并输出标准压缩形式（如 `192.168.1.5/24` → `192.168.1.0/24`）；自动按 IPv4/IPv6 归类到 `IP_CIDR` 或 `IP_CIDR6`。
- **ASN 类**（`IP-ASN`）：校验为纯正整数字符串（如 `13335`）。
- **忽略第 3 列策略名与选项**：上游规则中自带的 `,PROXY` / `,DIRECT` / `,no-resolve` 在进入 IR 时统一剥离，由各端 Emitter 按客户端规范重新生成。

---

## 6. 上游多格式解析器（`src/parsers.py`）

| `format` 值 | 适用上游来源 | 解析逻辑 |
| :--- | :--- | :--- |
| `classical` / `surge` | Surge、Loon、blackmatrix7、Clash text | 按 `,` 分割取前两列（类型 + 值）；忽略策略名与 `no-resolve` |
| `qx` | Quantumult X 社区分流 | 映射 `HOST`→`DOMAIN`、`HOST-SUFFIX`→`DOMAIN-SUFFIX`、`HOST-KEYWORD`→`DOMAIN-KEYWORD`、`IP6-CIDR`→`IP-CIDR6` |
| `clash-yaml` | Clash / Mihomo `payload:` YAML | 解析 `payload:` 列表；若条目含 `,` 按 `classical` 解析；若为 `+.foo.com` 或 `.foo.com` → `DOMAIN-SUFFIX`；若为 CIDR → `IP-CIDR`/`IP-CIDR6`；否则 → `DOMAIN` |
| `domain-list` | MetaCubeX `geosite/*.list` / Surge DOMAIN-SET | `+.foo.com` 或 `.foo.com` → `DOMAIN-SUFFIX`；`full:foo.com` 或普通 `foo.com` → `DOMAIN`；`regexp:` → `DOMAIN-REGEX` |
| `ipcidr-list` | MetaCubeX `geoip/*.list` / 纯 CIDR 文本 | 每行直接按 `ip_network` 解析为 `IP-CIDR` 或 `IP-CIDR6` |
| `egern-yaml` | Egern 原生 YAML 规则集 | 读取 `domain_set` / `domain_suffix_set` / `domain_keyword_set` / `domain_regex_set` / `ip_cidr_set` / `ip_cidr6_set` / `asn_set` |
| `auto`（默认） | 自动识别 | 根据 URL 后缀与前 20 行内容自动分派上述解析器 |

> [!WARNING]
> **防污染检测**：`fetcher.py` 拉取上游后，若 HTTP 状态码非 200、内容为空或以 `<!DOCTYPE html` / `<html` 开头，必须直接判定拉取失败，防止上游页面失效时把 HTML 当规则解析。

---

## 7. 合并与二次裁剪管线（`src/processor.py`）

严格按以下 **6 步顺序**执行，确保本地规则拥有最高决定权：

1. **拉取 & 解析上游**：合并所有 `sources` 得到 `Set[Rule]`（自动初步去重）。
2. **应用 `exclude` 剔除**：
   - 精确剔除同 `(type, value)`；
   - 若为 `VALUE,<domain>`，同时剔除匹配该域名及其子域的 `DOMAIN` / `DOMAIN-SUFFIX`；
   - 若为 `regex:<pattern>`，对 `f"{r.type.value},{r.value}"` 执行正则匹配剔除。
3. **应用 `include` 追加（在 `exclude` 之后！）**：
   - 确保即便先用正则剔除了一大类，仍可通过 `include` 精准白名单加回特定条目。
4. **域名折叠（当 `collapse_domain: true`）**：
   - 存在 `DOMAIN-SUFFIX,example.com` 时，自动移除冗余的 `DOMAIN,example.com`、`DOMAIN,a.example.com` 及 `DOMAIN-SUFFIX,sub.example.com`。
5. **CIDR 折叠（当 `collapse_cidr: true`）**：
   - 分别对 IPv4 / IPv6 使用 `ipaddress.collapse_addresses(...)` 合并重叠和相邻网段，大幅缩减规则数。
6. **确定性排序 & 熔断校验**：
   - 按 `(RuleType 固定顺序, value 字典序)` 排序，保证两次构建输出字节级一致；
   - 若最终规则总数 `< min_rules`，抛出异常中止构建。

---

## 8. 多端产物输出规范（`src/emitters/`）

### 8.1 客户端语法兼容矩阵

| IR 类型 | Mihomo `.list` | Mihomo `.mrs` | Surge `.list` | Loon `.list` | Egern `.yaml` | Quantumult X `.list` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `DOMAIN` | `DOMAIN,v` | `*_domain.mrs` (`v`) | `DOMAIN,v` | `DOMAIN,v` | `domain_set` | `HOST,v` |
| `DOMAIN-SUFFIX` | `DOMAIN-SUFFIX,v` | `*_domain.mrs` (`+.v`) | `DOMAIN-SUFFIX,v` | `DOMAIN-SUFFIX,v` | `domain_suffix_set` | `HOST-SUFFIX,v` |
| `DOMAIN-KEYWORD` | `DOMAIN-KEYWORD,v` | 进 `*_extra.list` | `DOMAIN-KEYWORD,v` | `DOMAIN-KEYWORD,v` | `domain_keyword_set` | `HOST-KEYWORD,v` |
| `DOMAIN-REGEX` | `DOMAIN-REGEX,v` | 进 `*_extra.list` | `DOMAIN-REGEX,v` | 跳过并告警 | `domain_regex_set` | 跳过并告警 |
| `IP-CIDR` | `IP-CIDR,v,no-resolve` | `*_ip.mrs` (`v`) | `IP-CIDR,v,no-resolve` | `IP-CIDR,v,no-resolve` | `ip_cidr_set` | `IP-CIDR,v` |
| `IP-CIDR6` | `IP-CIDR6,v,no-resolve` | `*_ip.mrs` (`v`) | `IP-CIDR6,v,no-resolve` | `IP-CIDR6,v,no-resolve` | `ip_cidr6_set` | `IP6-CIDR,v` |
| `IP-ASN` | `IP-ASN,v,no-resolve` | 进 `*_extra.list` | `IP-ASN,v,no-resolve` | `IP-ASN,v,no-resolve` | `asn_set` | `IP-ASN,v` |
| `PROCESS-NAME` | `PROCESS-NAME,v` | 进 `*_extra.list` | `PROCESS-NAME,v` | 跳过 | 跳过 | 跳过 |

### 8.2 各端输出样例

#### Mihomo（`emitters/mihomo.py`）
1. 输出 `mihomo/<name>.list`（完整 classical，适合中小规则集一键引用）。
2. 当存在 `DOMAIN` / `DOMAIN-SUFFIX` 时，生成临时文本（`DOMAIN` 写 `example.com`，`DOMAIN-SUFFIX` 写 `+.example.com`），调用：
   ```bash
   mihomo convert-ruleset domain text tmp_domain.txt dist/mihomo/<name>_domain.mrs
   ```
3. 当存在 `IP-CIDR` / `IP-CIDR6` 时，生成临时 CIDR 文本，调用：
   ```bash
   mihomo convert-ruleset ipcidr text tmp_ip.txt dist/mihomo/<name>_ip.mrs
   ```
4. 若存在未进入 `.mrs` 的规则（如 `DOMAIN-KEYWORD` / `PROCESS-NAME` / `IP-ASN`），额外输出 `mihomo/<name>_extra.list`。

#### Egern（`emitters/egern.py`）
仅输出非空集合字段：
```yaml
no_resolve: true
domain_set:
  - api.example.com
domain_suffix_set:
  - anthropic.com
  - claude.ai
domain_keyword_set:
  - openai
ip_cidr_set:
  - 104.18.0.0/16
ip_cidr6_set:
  - 2606:4700::/32
```

#### Quantumult X（`emitters/qx.py`）
```text
HOST,api.example.com
HOST-SUFFIX,anthropic.com
HOST-SUFFIX,claude.ai
HOST-KEYWORD,openai
IP-CIDR,104.18.0.0/16
IP6-CIDR,2606:4700::/32
```

#### Surge & Loon（`emitters/surge.py`）
```text
DOMAIN,api.example.com
DOMAIN-SUFFIX,anthropic.com
DOMAIN-SUFFIX,claude.ai
DOMAIN-KEYWORD,openai
IP-CIDR,104.18.0.0/16,no-resolve
IP-CIDR6,2606:4700::/32,no-resolve
```

---

## 9. CLI 命令设计（`src/cli.py`）

```bash
# 完整构建所有规则集到 dist/
python -m src.cli build --config rulesets.yaml --out dist

# 仅构建指定规则集（调试用）
python -m src.cli build --only ai --no-mrs --out dist

# 仅校验本地配置与自定义文件语法（用于 PR Check，不写产物）
python -m src.cli validate --config rulesets.yaml

# 对比新构建产物与旧目录的变化（增删条目统计）
python -m src.cli diff --old /tmp/prev --new dist
```

---

## 10. GitHub Actions 自动构建与发布（`.github/workflows/build.yml`）

### 触发策略
- `push` 到 `main`（路径匹配 `rulesets.yaml`、`custom/**`、`src/**`）
- `schedule`：`cron: '0 20 * * *'`（每天北京时间 04:00 自动同步上游最新规则）
- `workflow_dispatch`（支持在 GitHub 页面随时手动点按钮触发）

### 关键步骤
1. Checkout `main` 分支；
2. Setup Python 3.12 并安装 `PyYAML`；
3. 运行 `pytest` 单元测试；
4. 下载最新版 `mihomo-linux-amd64` 二进制到 `/usr/local/bin/mihomo`（用于编译 `.mrs`）；
5. 执行 `python -m src.cli build --config rulesets.yaml --out dist`；
6. 将 `dist/` 同步至 `ruleset` 分支：
   - 仅比较 `surge/`、`loon/`、`egern/`、`qx/`、`mihomo/` 的真实内容差异；
   - **若无任何规则变动则跳过 commit**；有变化则自动提交并推送到 `origin ruleset`。

---

## 11. 五端订阅配置参考

假设你的仓库为 `<USER>/<REPO>`，产物分支为 `ruleset`（基础路径 `BASE=https://raw.githubusercontent.com/<USER>/<REPO>/ruleset`）：

- **Mihomo（高性能 `.mrs` 模式）**：
  ```yaml
  rule-providers:
    AI_Domain:
      type: http
      behavior: domain
      format: mrs
      interval: 86400
      url: https://raw.githubusercontent.com/<USER>/<REPO>/ruleset/mihomo/ai_domain.mrs
    AI_IP:
      type: http
      behavior: ipcidr
      format: mrs
      interval: 86400
      url: https://raw.githubusercontent.com/<USER>/<REPO>/ruleset/mihomo/ai_ip.mrs
  ```
  *(或对小型混合规则集直接一条引用 `mihomo/ai.list`，设 `behavior: classical, format: text`)*

- **Surge**：
  ```ini
  [Rule]
  RULE-SET,https://raw.githubusercontent.com/<USER>/<REPO>/ruleset/surge/ai.list,AI
  ```

- **Loon**：
  ```ini
  [Remote Rule]
  https://raw.githubusercontent.com/<USER>/<REPO>/ruleset/loon/ai.list, policy=AI, tag=AI, enabled=true
  ```

- **Egern**：
  ```yaml
  rules:
    - rule_set:
        match: https://raw.githubusercontent.com/<USER>/<REPO>/ruleset/egern/ai.yaml
        policy: AI
  ```

- **Quantumult X**：
  ```ini
  [filter_remote]
  https://raw.githubusercontent.com/<USER>/<REPO>/ruleset/qx/ai.list, tag=AI, force-policy=AI, update-interval=86400, opt-parser=false, enabled=true
  ```

---

## 12. 分阶段开发与验收清单

### Phase 1 — 核心引擎与多端输出（MVP）
- [ ] 完成 `models.py`（IR 类型与规范化校验）
- [ ] 完成 `parsers.py`（支持 `classical` / `qx` / `clash-yaml` / `domain-list` / `ipcidr-list` / `egern-yaml`）
- [ ] 完成 `processor.py`（合并 → `exclude` → `include` → 域名折叠 → CIDR 折叠 → 确定性排序 → `min_rules` 熔断）
- [ ] 完成 5 端 Emitter（`surge` / `loon` / `egern` / `qx` / `mihomo` 文本）
- [ ] 单元测试覆盖：裁剪优先级（`include` 覆盖 `exclude`）、CIDR 折叠、域名折叠、QX 关键字映射、Egern YAML 输出

### Phase 2 — Mihomo `.mrs` 编译与 CLI 体验
- [ ] `emitters/mihomo.py` 集成 `mihomo convert-ruleset` 生成 `*_domain.mrs` 与 `*_ip.mrs`，并分离 `*_extra.list`
- [ ] `fetcher.py` 加入超时重试、HTML 污染拦截与本地缓存（`--cache-dir` 方便本地反复调试）
- [ ] `manifest.py` 自动生成 `manifest.json` 与带直链表格的产物 `README.md`

### Phase 3 — CI/CD 与线上验证
- [ ] 编写 `.github/workflows/build.yml`，实现每日定时 + `push` 触发 + 零噪音推送 `ruleset` 分支
- [ ] 使用真实上游规则验证五端输出语法（Mihomo 用 `mihomo -t` 校验、Egern 用 YAML schema 校验、Surge/Loon/QX 用正则行格式校验）
