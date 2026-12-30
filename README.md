# Ruleset Hub (`myRuleset`)

多端代理规则集自动构建系统：以 `main` 分支作为单一事实来源，自动拉取上游社区规则、执行本地二次裁剪（增 / 删 / 正则剔除 / 域名与 CIDR 折叠 / 熔断检查），并通过 GitHub Actions 编译发布适用于 **Mihomo、Surge、Loon、Egern、Quantumult X** 的规则产物到独立的 `ruleset` 分支。

详细架构与设计规范见 [docs/design.md](docs/design.md)。

## 快速开始

```bash
# 创建虚拟环境并安装依赖（仅依赖 PyYAML）
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt pytest

# 1. 校验配置与本地 custom/*.list 语法
python -m src.cli validate --config rulesets.yaml

# 2. 构建所有规则集（使用本地缓存方便调试；若本机未安装 mihomo 可追加 --no-mrs）
python -m src.cli build --config rulesets.yaml --out dist --cache-dir .cache

# 3. 仅构建单个规则集
python -m src.cli build --only ai --no-mrs --out dist

# 4. 对比两次构建的产物变化
python -m src.cli diff --old /tmp/prev --new dist

# 5. 运行单元测试
pytest -v
```

## 目录结构

- `rulesets.yaml`：全局规则集清单（上游源、裁剪规则、输出目标与熔断阈值）
- `custom/`：本地二次裁剪文件（`*_include.list` / `*_exclude.list`，不写策略名）
- `src/`：解析器、裁剪折叠引擎、五端 Emitter、Manifest 生成器与 CLI
- `tests/`：单元测试
- `.github/workflows/build.yml`：push / PR 校验 / 每日定时同步并零噪音推送至 `ruleset` 分支
