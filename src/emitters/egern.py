"""Egern native YAML rule-set emitter."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from src.emitters import EmitResult
from src.models import Rule, RuleType

_EGERN_SECTIONS: tuple[tuple[RuleType, str], ...] = (
    (RuleType.DOMAIN, "domain_set"),
    (RuleType.DOMAIN_SUFFIX, "domain_suffix_set"),
    (RuleType.DOMAIN_KEYWORD, "domain_keyword_set"),
    (RuleType.DOMAIN_REGEX, "domain_regex_set"),
    (RuleType.IP_CIDR, "ip_cidr_set"),
    (RuleType.IP_CIDR6, "ip_cidr6_set"),
    (RuleType.IP_ASN, "asn_set"),
)

_EGERN_TYPE_TO_KEY: dict[RuleType, str] = dict(_EGERN_SECTIONS)


def render_egern_yaml(rules: list[Rule], ruleset_name: str) -> tuple[str, list[str]]:
    """Render rules into Egern YAML text and return (yaml_str, warnings)."""
    buckets: dict[str, list[str]] = {key: [] for _, key in _EGERN_SECTIONS}
    skipped: Counter[str] = Counter()

    for rule in rules:
        key = _EGERN_TYPE_TO_KEY.get(rule.type)
        if key is None:
            skipped[rule.type.value] += 1
            continue
        buckets[key].append(rule.value)

    doc: dict[str, Any] = {"no_resolve": True}
    for _, key in _EGERN_SECTIONS:
        if buckets[key]:
            doc[key] = buckets[key]

    warnings = [
        f"[egern:{ruleset_name}] skipped {count} unsupported {rtype} rule(s)"
        for rtype, count in sorted(skipped.items())
    ]

    content = yaml.safe_dump(
        doc,
        sort_keys=False,
        allow_unicode=True,
        default_flow_style=False,
    )
    return content, warnings


def emit_egern(ruleset_name: str, rules: list[Rule], out_dir: Path) -> EmitResult:
    """Emit Egern native .yaml ruleset."""
    content, warnings = render_egern_yaml(rules, ruleset_name)
    dest = out_dir / "egern" / f"{ruleset_name}.yaml"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(content, encoding="utf-8")
    return EmitResult(target="egern", files=[dest], warnings=warnings)
