"""Client emitters package and shared EmitResult structure."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from src.models import Rule


@dataclass
class EmitResult:
    """Artifacts and warnings emitted for one ruleset on one client target."""

    target: str
    files: list[Path] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def emit_target(
    target: str,
    ruleset_name: str,
    rules: list[Rule],
    out_dir: Path,
    *,
    compile_mrs: bool = True,
    mihomo_bin: str = "mihomo",
    compile_srs: bool = True,
    singbox_bin: str = "sing-box",
) -> EmitResult:
    """Dispatch emission to the appropriate client emitter."""
    from src.emitters.egern import emit_egern
    from src.emitters.mihomo import emit_mihomo
    from src.emitters.qx import emit_qx
    from src.emitters.shadowrocket import emit_shadowrocket
    from src.emitters.singbox import emit_singbox
    from src.emitters.surge import emit_loon, emit_surge

    if target == "surge":
        return emit_surge(ruleset_name, rules, out_dir)
    if target == "loon":
        return emit_loon(ruleset_name, rules, out_dir)
    if target == "egern":
        return emit_egern(ruleset_name, rules, out_dir)
    if target == "qx":
        return emit_qx(ruleset_name, rules, out_dir)
    if target == "shadowrocket":
        return emit_shadowrocket(ruleset_name, rules, out_dir)
    if target == "mihomo":
        return emit_mihomo(
            ruleset_name,
            rules,
            out_dir,
            compile_mrs=compile_mrs,
            mihomo_bin=mihomo_bin,
        )
    if target == "singbox":
        return emit_singbox(
            ruleset_name,
            rules,
            out_dir,
            compile_srs=compile_srs,
            singbox_bin=singbox_bin,
        )
    raise ValueError(f"Unsupported emit target: {target!r}")
