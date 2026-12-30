"""Shadowrocket .list rule emitter."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from src.emitters import EmitResult
from src.models import Rule, RuleType


def emit_shadowrocket(ruleset_name: str, rules: list[Rule], out_dir: Path) -> EmitResult:
    """Emit Shadowrocket .list ruleset.

    Shadowrocket conventions:
      - IPv4 and IPv6 CIDRs both use `IP-CIDR,<cidr>,no-resolve`
      - Destination ports use `DEST-PORT,<port>`
      - `DOMAIN-REGEX` and `PROCESS-NAME` are skipped with warnings
    """
    lines: list[str] = []
    skipped: Counter[str] = Counter()

    for rule in rules:
        if rule.type in (RuleType.DOMAIN, RuleType.DOMAIN_SUFFIX, RuleType.DOMAIN_KEYWORD):
            lines.append(f"{rule.type.value},{rule.value}")
        elif rule.type in (RuleType.IP_CIDR, RuleType.IP_CIDR6):
            lines.append(f"IP-CIDR,{rule.value},no-resolve")
        elif rule.type == RuleType.IP_ASN:
            lines.append(f"IP-ASN,{rule.value},no-resolve")
        elif rule.type == RuleType.DST_PORT:
            lines.append(f"DEST-PORT,{rule.value}")
        else:
            skipped[rule.type.value] += 1

    warnings = [
        f"[shadowrocket:{ruleset_name}] skipped {count} unsupported {rtype} rule(s)"
        for rtype, count in sorted(skipped.items())
    ]

    dest = out_dir / "shadowrocket" / f"{ruleset_name}.list"
    dest.parent.mkdir(parents=True, exist_ok=True)
    content = ("\n".join(lines) + "\n") if lines else ""
    dest.write_text(content, encoding="utf-8")
    return EmitResult(target="shadowrocket", files=[dest], warnings=warnings)
