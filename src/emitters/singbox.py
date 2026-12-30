"""sing-box source .json and binary .srs headless rule-set emitter."""

from __future__ import annotations

import json
import shutil
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

from src.emitters import EmitResult
from src.models import Rule, RuleType


class SingboxCompileError(RuntimeError):
    """Raised when sing-box rule-set compile fails."""


def render_singbox_json(rules: list[Rule], ruleset_name: str) -> tuple[dict[str, Any], list[str]]:
    """Build sing-box v2 headless rule-set JSON structure and warnings.

    Groups rules into separate objects in `rules` by category so they combine
    with logical OR semantics:
      1. Domain matchers (`domain`, `domain_suffix`, `domain_keyword`, `domain_regex`)
      2. IP CIDRs (`ip_cidr`, combining IPv4 and IPv6)
      3. Process names (`process_name`)
      4. Destination ports (`port`, `port_range`)
    """
    domains: list[str] = []
    domain_suffixes: list[str] = []
    domain_keywords: list[str] = []
    domain_regexes: list[str] = []
    ip_cidrs: list[str] = []
    process_names: list[str] = []
    ports: list[int] = []
    port_ranges: list[str] = []
    skipped: Counter[str] = Counter()

    for rule in rules:
        if rule.type == RuleType.DOMAIN:
            domains.append(rule.value)
        elif rule.type == RuleType.DOMAIN_SUFFIX:
            domain_suffixes.append(rule.value)
        elif rule.type == RuleType.DOMAIN_KEYWORD:
            domain_keywords.append(rule.value)
        elif rule.type == RuleType.DOMAIN_REGEX:
            domain_regexes.append(rule.value)
        elif rule.type in (RuleType.IP_CIDR, RuleType.IP_CIDR6):
            ip_cidrs.append(rule.value)
        elif rule.type == RuleType.PROCESS_NAME:
            process_names.append(rule.value)
        elif rule.type == RuleType.DST_PORT:
            if "-" in rule.value:
                start, end = rule.value.split("-", 1)
                port_ranges.append(f"{start}:{end}")
            else:
                ports.append(int(rule.value))
        else:
            skipped[rule.type.value] += 1

    headless_rules: list[dict[str, Any]] = []

    domain_obj: dict[str, Any] = {}
    if domains:
        domain_obj["domain"] = domains
    if domain_suffixes:
        domain_obj["domain_suffix"] = domain_suffixes
    if domain_keywords:
        domain_obj["domain_keyword"] = domain_keywords
    if domain_regexes:
        domain_obj["domain_regex"] = domain_regexes
    if domain_obj:
        headless_rules.append(domain_obj)

    if ip_cidrs:
        headless_rules.append({"ip_cidr": ip_cidrs})

    if process_names:
        headless_rules.append({"process_name": process_names})

    if ports:
        headless_rules.append({"port": ports})

    if port_ranges:
        headless_rules.append({"port_range": port_ranges})

    warnings = [
        f"[singbox:{ruleset_name}] skipped {count} unsupported {rtype} rule(s)"
        for rtype, count in sorted(skipped.items())
    ]

    doc: dict[str, Any] = {
        "version": 2,
        "rules": headless_rules,
    }
    return doc, warnings


def _compile_srs(singbox_bin: str, source_json: Path, output_srs: Path) -> None:
    resolved_bin = shutil.which(singbox_bin)
    if resolved_bin is None:
        raise SingboxCompileError(
            f"sing-box binary {singbox_bin!r} not found in PATH. "
            "Install sing-box, pass --singbox-bin, or use --no-srs."
        )

    output_srs.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [resolved_bin, "rule-set", "compile", "--output", str(output_srs), str(source_json)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise SingboxCompileError(
            f"sing-box rule-set compile failed (exit {proc.returncode}) for {output_srs.name}: "
            f"{proc.stderr.strip() or proc.stdout.strip()}"
        )


def emit_singbox(
    ruleset_name: str,
    rules: list[Rule],
    out_dir: Path,
    *,
    compile_srs: bool = True,
    singbox_bin: str = "sing-box",
) -> EmitResult:
    """Emit sing-box headless source .json and optional binary .srs."""
    singbox_dir = out_dir / "singbox"
    singbox_dir.mkdir(parents=True, exist_ok=True)

    doc, warnings = render_singbox_json(rules, ruleset_name)
    json_path = singbox_dir / f"{ruleset_name}.json"
    json_path.write_text(
        json.dumps(doc, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    emitted_files: list[Path] = [json_path]

    if compile_srs:
        if doc["rules"]:
            srs_path = singbox_dir / f"{ruleset_name}.srs"
            _compile_srs(singbox_bin, json_path, srs_path)
            emitted_files.append(srs_path)
        else:
            warnings.append(
                f"[singbox:{ruleset_name}] no supported rules to compile into .srs; skipping binary output"
            )

    return EmitResult(target="singbox", files=emitted_files, warnings=warnings)
