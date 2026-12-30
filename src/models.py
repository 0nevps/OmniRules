"""Core IR data models, rule normalization, and YAML config loading."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Literal

import yaml


class ConfigError(ValueError):
    """Raised when rulesets.yaml configuration is invalid."""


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


RULE_TYPE_ORDER: dict[RuleType, int] = {
    RuleType.DOMAIN: 0,
    RuleType.DOMAIN_SUFFIX: 1,
    RuleType.DOMAIN_KEYWORD: 2,
    RuleType.DOMAIN_REGEX: 3,
    RuleType.IP_CIDR: 4,
    RuleType.IP_CIDR6: 5,
    RuleType.IP_ASN: 6,
    RuleType.PROCESS_NAME: 7,
    RuleType.DST_PORT: 8,
}

VALID_TARGETS: tuple[str, ...] = (
    "mihomo",
    "singbox",
    "surge",
    "loon",
    "egern",
    "qx",
    "shadowrocket",
)
_TARGET_ALIASES: dict[str, str] = {"sing-box": "singbox", "sr": "shadowrocket"}
VALID_FORMATS: tuple[str, ...] = (
    "auto",
    "classical",
    "surge",
    "shadowrocket",
    "qx",
    "clash-yaml",
    "domain-list",
    "ipcidr-list",
    "egern-yaml",
    "singbox-json",
)
VALID_ON_SOURCE_ERROR: tuple[str, ...] = ("fail", "warn")

_DOMAIN_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)*$")
_PORT_RANGE_RE = re.compile(r"^(\d+)(?:-(\d+))?$")


@dataclass(frozen=True)
class Rule:
    """Normalized internal representation of a single proxy rule."""

    type: RuleType
    value: str

    def sort_key(self) -> tuple[int, str]:
        return (RULE_TYPE_ORDER[self.type], self.value)

    def as_classical(self) -> str:
        return f"{self.type.value},{self.value}"


@dataclass(frozen=True)
class ExcludeEntry:
    """Represents a single exclusion rule (exact, domain value, or regex)."""

    kind: Literal["exact", "value", "regex"]
    rule: Rule | None = None
    value: str | None = None
    pattern: re.Pattern[str] | None = None
    raw: str = ""


def normalize_domain(raw: str) -> tuple[str | None, bool]:
    """Normalize a domain value.

    Returns (normalized_domain, forced_suffix) where forced_suffix is True
    when the input had a leading '.' or '+.'.
    Returns (None, False) if invalid.
    """
    val = raw.strip().lower()
    if not val:
        return None, False

    forced_suffix = False
    if val.startswith("+."):
        forced_suffix = True
        val = val[2:]
    elif val.startswith("."):
        forced_suffix = True
        val = val[1:]

    val = val.rstrip(".")
    if not val or ".." in val or len(val) > 253:
        return None, False

    if not _DOMAIN_RE.match(val):
        return None, False

    return val, forced_suffix


def normalize_rule(rule_type: RuleType, raw_value: str) -> Rule | None:
    """Validate and normalize a (RuleType, raw_value) pair into a Rule IR object.

    Returns None if the value is invalid for the given rule type.
    """
    val = raw_value.strip()
    if not val:
        return None

    if rule_type in (RuleType.DOMAIN, RuleType.DOMAIN_SUFFIX):
        domain, forced_suffix = normalize_domain(val)
        if domain is None:
            return None
        final_type = RuleType.DOMAIN_SUFFIX if forced_suffix else rule_type
        return Rule(type=final_type, value=domain)

    if rule_type == RuleType.DOMAIN_KEYWORD:
        kw = val.lower()
        if not kw or "," in kw or any(ch.isspace() for ch in kw):
            return None
        return Rule(type=RuleType.DOMAIN_KEYWORD, value=kw)

    if rule_type == RuleType.DOMAIN_REGEX:
        try:
            re.compile(val)
        except re.error:
            return None
        return Rule(type=RuleType.DOMAIN_REGEX, value=val)

    if rule_type in (RuleType.IP_CIDR, RuleType.IP_CIDR6):
        try:
            net = ipaddress.ip_network(val, strict=False)
        except ValueError:
            return None
        final_type = RuleType.IP_CIDR if net.version == 4 else RuleType.IP_CIDR6
        return Rule(type=final_type, value=str(net))

    if rule_type == RuleType.IP_ASN:
        if not val.isdigit():
            return None
        asn = int(val)
        if asn <= 0 or asn > 4294967295:
            return None
        return Rule(type=RuleType.IP_ASN, value=str(asn))

    if rule_type == RuleType.PROCESS_NAME:
        if "," in val or "\n" in val or "\r" in val:
            return None
        return Rule(type=RuleType.PROCESS_NAME, value=val)

    if rule_type == RuleType.DST_PORT:
        m = _PORT_RANGE_RE.match(val)
        if not m:
            return None
        start = int(m.group(1))
        end = int(m.group(2)) if m.group(2) is not None else start
        if not (1 <= start <= end <= 65535):
            return None
        normalized = str(start) if start == end else f"{start}-{end}"
        return Rule(type=RuleType.DST_PORT, value=normalized)

    return None


@dataclass
class SourceConfig:
    url: str
    format: str = "auto"


@dataclass
class FilterConfig:
    files: list[str] = field(default_factory=list)
    inline: list[str] = field(default_factory=list)


@dataclass
class DefaultsConfig:
    targets: list[str] = field(default_factory=lambda: list(VALID_TARGETS))
    collapse_cidr: bool = True
    collapse_domain: bool = True
    on_source_error: str = "fail"


@dataclass
class RulesetConfig:
    name: str
    description: str = ""
    group: str = "General"
    min_rules: int = 1
    targets: list[str] = field(default_factory=lambda: list(VALID_TARGETS))
    collapse_cidr: bool = True
    collapse_domain: bool = True
    on_source_error: str = "fail"
    sources: list[SourceConfig] = field(default_factory=list)
    exclude: FilterConfig = field(default_factory=FilterConfig)
    include: FilterConfig = field(default_factory=FilterConfig)


@dataclass
class HubConfig:
    defaults: DefaultsConfig
    rulesets: dict[str, RulesetConfig]
    base_dir: Path


_RULESET_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")


def _validate_targets(targets: Any, context: str) -> list[str]:
    if not isinstance(targets, list) or not targets:
        raise ConfigError(f"{context}: 'targets' must be a non-empty list")
    result: list[str] = []
    for t in targets:
        if not isinstance(t, str):
            raise ConfigError(
                f"{context}: invalid target {t!r} (valid: {', '.join(VALID_TARGETS)})"
            )
        canonical = _TARGET_ALIASES.get(t.strip().lower(), t.strip().lower())
        if canonical not in VALID_TARGETS:
            raise ConfigError(
                f"{context}: invalid target {t!r} (valid: {', '.join(VALID_TARGETS)})"
            )
        if canonical not in result:
            result.append(canonical)
    return result


def _parse_filter_config(raw: Any, context: str) -> FilterConfig:
    if raw is None:
        return FilterConfig()
    if not isinstance(raw, dict):
        raise ConfigError(f"{context}: must be a mapping with optional 'files' and 'inline'")
    files_raw = raw.get("files") or []
    inline_raw = raw.get("inline") or []
    if not isinstance(files_raw, list) or not all(isinstance(x, str) for x in files_raw):
        raise ConfigError(f"{context}.files: must be a list of file paths")
    if not isinstance(inline_raw, list) or not all(isinstance(x, str) for x in inline_raw):
        raise ConfigError(f"{context}.inline: must be a list of strings")
    return FilterConfig(files=list(files_raw), inline=list(inline_raw))


def load_config(config_path: Path) -> HubConfig:
    """Load and validate rulesets.yaml."""
    path = config_path.resolve()
    if not path.is_file():
        raise ConfigError(f"Config file not found: {path}")

    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError(f"{path}: root document must be a YAML mapping")

    raw_defaults = data.get("defaults") or {}
    if not isinstance(raw_defaults, dict):
        raise ConfigError("defaults: must be a mapping")

    default_targets = (
        _validate_targets(raw_defaults["targets"], "defaults")
        if "targets" in raw_defaults
        else list(VALID_TARGETS)
    )
    default_collapse_cidr = bool(raw_defaults.get("collapse_cidr", True))
    default_collapse_domain = bool(raw_defaults.get("collapse_domain", True))
    default_on_error = str(raw_defaults.get("on_source_error", "fail"))
    if default_on_error not in VALID_ON_SOURCE_ERROR:
        raise ConfigError(
            f"defaults.on_source_error: invalid value {default_on_error!r} "
            f"(valid: {', '.join(VALID_ON_SOURCE_ERROR)})"
        )

    defaults = DefaultsConfig(
        targets=default_targets,
        collapse_cidr=default_collapse_cidr,
        collapse_domain=default_collapse_domain,
        on_source_error=default_on_error,
    )

    raw_rulesets = data.get("rulesets")
    if not isinstance(raw_rulesets, dict) or not raw_rulesets:
        raise ConfigError("rulesets: must be a non-empty mapping")

    rulesets: dict[str, RulesetConfig] = {}
    for name, raw_rs in raw_rulesets.items():
        if not isinstance(name, str) or not _RULESET_NAME_RE.match(name):
            raise ConfigError(f"Invalid ruleset name: {name!r}")
        if not isinstance(raw_rs, dict):
            raise ConfigError(f"rulesets.{name}: must be a mapping")

        ctx = f"rulesets.{name}"
        description = str(raw_rs.get("description", ""))
        group = str(raw_rs.get("group", "General")).strip() or "General"
        min_rules = raw_rs.get("min_rules", 1)
        if not isinstance(min_rules, int) or isinstance(min_rules, bool) or min_rules < 0:
            raise ConfigError(f"{ctx}.min_rules: must be a non-negative integer")

        targets = (
            _validate_targets(raw_rs["targets"], ctx)
            if "targets" in raw_rs
            else list(defaults.targets)
        )
        collapse_cidr = bool(raw_rs.get("collapse_cidr", defaults.collapse_cidr))
        collapse_domain = bool(raw_rs.get("collapse_domain", defaults.collapse_domain))
        on_source_error = str(raw_rs.get("on_source_error", defaults.on_source_error))
        if on_source_error not in VALID_ON_SOURCE_ERROR:
            raise ConfigError(
                f"{ctx}.on_source_error: invalid value {on_source_error!r} "
                f"(valid: {', '.join(VALID_ON_SOURCE_ERROR)})"
            )

        raw_sources = raw_rs.get("sources") or []
        if not isinstance(raw_sources, list):
            raise ConfigError(f"{ctx}.sources: must be a list")

        sources: list[SourceConfig] = []
        for idx, raw_src in enumerate(raw_sources):
            src_ctx = f"{ctx}.sources[{idx}]"
            if isinstance(raw_src, str):
                url = raw_src.strip()
                fmt = "auto"
            elif isinstance(raw_src, dict):
                url = str(raw_src.get("url", "")).strip()
                fmt = str(raw_src.get("format", "auto")).strip()
            else:
                raise ConfigError(f"{src_ctx}: must be a mapping with 'url' or a URL string")

            if not url or not (
                url.startswith("http://")
                or url.startswith("https://")
                or url.startswith("file://")
            ):
                raise ConfigError(
                    f"{src_ctx}.url: must start with http://, https://, or file:// (got {url!r})"
                )
            if fmt not in VALID_FORMATS:
                raise ConfigError(
                    f"{src_ctx}.format: invalid format {fmt!r} (valid: {', '.join(VALID_FORMATS)})"
                )
            sources.append(SourceConfig(url=url, format=fmt))

        exclude = _parse_filter_config(raw_rs.get("exclude"), f"{ctx}.exclude")
        include = _parse_filter_config(raw_rs.get("include"), f"{ctx}.include")

        rulesets[name] = RulesetConfig(
            name=name,
            description=description,
            group=group,
            min_rules=min_rules,
            targets=targets,
            collapse_cidr=collapse_cidr,
            collapse_domain=collapse_domain,
            on_source_error=on_source_error,
            sources=sources,
            exclude=exclude,
            include=include,
        )

    return HubConfig(defaults=defaults, rulesets=rulesets, base_dir=path.parent)
