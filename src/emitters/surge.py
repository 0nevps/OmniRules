"""Surge and Loon .list rule emitters."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from src.emitters import EmitResult
from src.models import Rule, RuleType

_NO_RESOLVE_TYPES: frozenset[RuleType] = frozenset(
    {RuleType.IP_CIDR, RuleType.IP_CIDR6, RuleType.IP_ASN}
)

_SURGE_SUPPORTED: frozenset[RuleType] = frozenset(
    {
        RuleType.DOMAIN,
        RuleType.DOMAIN_SUFFIX,
        RuleType.DOMAIN_KEYWORD,
        RuleType.DOMAIN_REGEX,
        RuleType.IP_CIDR,
        RuleType.IP_CIDR6,
        RuleType.IP_ASN,
        RuleType.PROCESS_NAME,
        RuleType.DST_PORT,
    }
)

_LOON_SUPPORTED: frozenset[RuleType] = frozenset(
    {
        RuleType.DOMAIN,
        RuleType.DOMAIN_SUFFIX,
        RuleType.DOMAIN_KEYWORD,
        RuleType.IP_CIDR,
        RuleType.IP_CIDR6,
        RuleType.IP_ASN,
    }
)


def _format_classical_lines(
    rules: list[Rule],
    supported: frozenset[RuleType],
    target: str,
    ruleset_name: str,
) -> tuple[list[str], list[str]]:
    lines: list[str] = []
    skipped: Counter[str] = Counter()

    for rule in rules:
        if rule.type not in supported:
            skipped[rule.type.value] += 1
            continue
        if rule.type in _NO_RESOLVE_TYPES:
            lines.append(f"{rule.type.value},{rule.value},no-resolve")
        else:
            lines.append(f"{rule.type.value},{rule.value}")

    warnings = [
        f"[{target}:{ruleset_name}] skipped {count} unsupported {rtype} rule(s)"
        for rtype, count in sorted(skipped.items())
    ]
    return lines, warnings


def emit_surge(ruleset_name: str, rules: list[Rule], out_dir: Path) -> EmitResult:
    """Emit Surge .list ruleset."""
    lines, warnings = _format_classical_lines(rules, _SURGE_SUPPORTED, "surge", ruleset_name)
    dest = out_dir / "surge" / f"{ruleset_name}.list"
    dest.parent.mkdir(parents=True, exist_ok=True)
    content = ("\n".join(lines) + "\n") if lines else ""
    dest.write_text(content, encoding="utf-8")
    return EmitResult(target="surge", files=[dest], warnings=warnings)


def emit_loon(ruleset_name: str, rules: list[Rule], out_dir: Path) -> EmitResult:
    """Emit Loon .list ruleset (skipping unsupported types with warnings)."""
    lines, warnings = _format_classical_lines(rules, _LOON_SUPPORTED, "loon", ruleset_name)
    dest = out_dir / "loon" / f"{ruleset_name}.list"
    dest.parent.mkdir(parents=True, exist_ok=True)
    content = ("\n".join(lines) + "\n") if lines else ""
    dest.write_text(content, encoding="utf-8")
    return EmitResult(target="loon", files=[dest], warnings=warnings)
