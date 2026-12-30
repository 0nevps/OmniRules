"""Mihomo .list, *_extra.list, and binary .mrs rule emitter."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

from src.emitters import EmitResult
from src.models import Rule, RuleType

_NO_RESOLVE_TYPES: frozenset[RuleType] = frozenset(
    {RuleType.IP_CIDR, RuleType.IP_CIDR6, RuleType.IP_ASN}
)
_DOMAIN_MRS_TYPES: frozenset[RuleType] = frozenset({RuleType.DOMAIN, RuleType.DOMAIN_SUFFIX})
_IP_MRS_TYPES: frozenset[RuleType] = frozenset({RuleType.IP_CIDR, RuleType.IP_CIDR6})


class MihomoCompileError(RuntimeError):
    """Raised when mihomo convert-ruleset fails."""


def _format_classical(rule: Rule) -> str:
    if rule.type in _NO_RESOLVE_TYPES:
        return f"{rule.type.value},{rule.value},no-resolve"
    return f"{rule.type.value},{rule.value}"


def _convert_mrs(
    mihomo_bin: str,
    behavior: str,
    entries: list[str],
    output_path: Path,
) -> None:
    resolved_bin = shutil.which(mihomo_bin)
    if resolved_bin is None:
        raise MihomoCompileError(
            f"Mihomo binary {mihomo_bin!r} not found in PATH. "
            "Install mihomo, pass --mihomo-bin, or use --no-mrs."
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", suffix=".txt", delete=False
    ) as tmp:
        tmp_path = Path(tmp.name)
        tmp.write("\n".join(entries) + "\n")

    try:
        proc = subprocess.run(
            [resolved_bin, "convert-ruleset", behavior, "text", str(tmp_path), str(output_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise MihomoCompileError(
                f"mihomo convert-ruleset failed (exit {proc.returncode}) for {output_path.name}: "
                f"{proc.stderr.strip() or proc.stdout.strip()}"
            )
    finally:
        tmp_path.unlink(missing_ok=True)


def emit_mihomo(
    ruleset_name: str,
    rules: list[Rule],
    out_dir: Path,
    *,
    compile_mrs: bool = True,
    mihomo_bin: str = "mihomo",
) -> EmitResult:
    """Emit Mihomo classical .list, binary .mrs (domain/ip), and *_extra.list."""
    mihomo_dir = out_dir / "mihomo"
    mihomo_dir.mkdir(parents=True, exist_ok=True)

    emitted_files: list[Path] = []
    warnings: list[str] = []

    # 1. Full classical .list
    classical_lines = [_format_classical(r) for r in rules]
    classical_path = mihomo_dir / f"{ruleset_name}.list"
    classical_path.write_text(
        ("\n".join(classical_lines) + "\n") if classical_lines else "",
        encoding="utf-8",
    )
    emitted_files.append(classical_path)

    # Partition rules for .mrs vs *_extra.list
    domain_entries: list[str] = []
    ip_entries: list[str] = []
    extra_lines: list[str] = []

    for rule in rules:
        if rule.type == RuleType.DOMAIN:
            domain_entries.append(rule.value)
        elif rule.type == RuleType.DOMAIN_SUFFIX:
            domain_entries.append(f"+.{rule.value}")
        elif rule.type in _IP_MRS_TYPES:
            ip_entries.append(rule.value)
        else:
            extra_lines.append(_format_classical(rule))

    # 2. Binary .mrs outputs (domain & ip)
    if compile_mrs:
        if domain_entries:
            domain_mrs = mihomo_dir / f"{ruleset_name}_domain.mrs"
            _convert_mrs(mihomo_bin, "domain", domain_entries, domain_mrs)
            emitted_files.append(domain_mrs)

        if ip_entries:
            ip_mrs = mihomo_dir / f"{ruleset_name}_ip.mrs"
            _convert_mrs(mihomo_bin, "ipcidr", ip_entries, ip_mrs)
            emitted_files.append(ip_mrs)

    # 3. Extra rules that cannot be encoded in domain/ipcidr .mrs
    if extra_lines:
        extra_path = mihomo_dir / f"{ruleset_name}_extra.list"
        extra_path.write_text("\n".join(extra_lines) + "\n", encoding="utf-8")
        emitted_files.append(extra_path)

    return EmitResult(target="mihomo", files=emitted_files, warnings=warnings)
