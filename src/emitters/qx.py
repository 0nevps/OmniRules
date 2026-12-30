"""Quantumult X .list rule emitter."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from src.emitters import EmitResult
from src.models import Rule, RuleType

_QX_MAP: dict[RuleType, str] = {
    RuleType.DOMAIN: "HOST",
    RuleType.DOMAIN_SUFFIX: "HOST-SUFFIX",
    RuleType.DOMAIN_KEYWORD: "HOST-KEYWORD",
    RuleType.IP_CIDR: "IP-CIDR",
    RuleType.IP_CIDR6: "IP6-CIDR",
    RuleType.IP_ASN: "IP-ASN",
}


def emit_qx(ruleset_name: str, rules: list[Rule], out_dir: Path) -> EmitResult:
    """Emit Quantumult X .list ruleset."""
    lines: list[str] = []
    skipped: Counter[str] = Counter()

    for rule in rules:
        qx_type = _QX_MAP.get(rule.type)
        if qx_type is None:
            skipped[rule.type.value] += 1
            continue
        lines.append(f"{qx_type},{rule.value}")

    warnings = [
        f"[qx:{ruleset_name}] skipped {count} unsupported {rtype} rule(s)"
        for rtype, count in sorted(skipped.items())
    ]

    dest = out_dir / "qx" / f"{ruleset_name}.list"
    dest.parent.mkdir(parents=True, exist_ok=True)
    content = ("\n".join(lines) + "\n") if lines else ""
    dest.write_text(content, encoding="utf-8")
    return EmitResult(target="qx", files=[dest], warnings=warnings)
