"""Merge, prune, collapse, sort, and circuit-breaker pipeline."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Iterable

from src.models import ExcludeEntry, Rule, RuleType


class CircuitBreakerError(RuntimeError):
    """Raised when final rule count drops below the configured min_rules threshold."""


@dataclass
class ProcessStats:
    upstream_count: int = 0
    excluded_count: int = 0
    included_count: int = 0
    collapsed_domains: int = 0
    collapsed_cidrs: int = 0
    final_count: int = 0


@dataclass
class ProcessResult:
    rules: list[Rule]
    stats: ProcessStats = field(default_factory=ProcessStats)


def _matches_exclude(rule: Rule, excludes: list[ExcludeEntry]) -> bool:
    if not excludes:
        return False
    classical_repr: str | None = None
    for entry in excludes:
        if entry.kind == "exact" and entry.rule == rule:
            return True
        if entry.kind == "value" and entry.value is not None:
            if rule.type in (RuleType.DOMAIN, RuleType.DOMAIN_SUFFIX):
                if rule.value == entry.value or rule.value.endswith("." + entry.value):
                    return True
        if entry.kind == "regex" and entry.pattern is not None:
            if classical_repr is None:
                classical_repr = rule.as_classical()
            if entry.pattern.search(classical_repr):
                return True
    return False


def apply_excludes(rules: set[Rule], excludes: list[ExcludeEntry]) -> tuple[set[Rule], int]:
    """Remove any rule matching exact, VALUE, or regex exclusions."""
    if not excludes:
        return set(rules), 0

    exact_set: set[Rule] = {e.rule for e in excludes if e.kind == "exact" and e.rule is not None}
    value_list: list[str] = [e.value for e in excludes if e.kind == "value" and e.value is not None]
    regex_entries: list[ExcludeEntry] = [e for e in excludes if e.kind == "regex" and e.pattern is not None]
    value_set: set[str] = set(value_list)

    kept: set[Rule] = set()
    removed = 0
    for rule in rules:
        if rule in exact_set:
            removed += 1
            continue

        if value_set and rule.type in (RuleType.DOMAIN, RuleType.DOMAIN_SUFFIX):
            if _domain_in_suffix_set(rule.value, value_set, include_self=True):
                removed += 1
                continue

        if regex_entries:
            classical_repr = rule.as_classical()
            if any(e.pattern.search(classical_repr) for e in regex_entries if e.pattern is not None):
                removed += 1
                continue

        kept.add(rule)

    return kept, removed


def _domain_in_suffix_set(domain: str, suffixes: set[str], include_self: bool) -> bool:
    """Return True if domain (or any proper parent label suffix) is present in suffixes."""
    if include_self and domain in suffixes:
        return True
    idx = domain.find(".")
    while idx != -1:
        parent = domain[idx + 1 :]
        if parent in suffixes:
            return True
        idx = domain.find(".", idx + 1)
    return False


def collapse_domains(rules: set[Rule]) -> tuple[set[Rule], int]:
    """Remove domains and child suffixes already covered by a broader DOMAIN-SUFFIX."""
    suffixes = {r.value for r in rules if r.type == RuleType.DOMAIN_SUFFIX}
    if not suffixes:
        return set(rules), 0

    kept: set[Rule] = set()
    removed = 0
    for rule in rules:
        if rule.type == RuleType.DOMAIN:
            if _domain_in_suffix_set(rule.value, suffixes, include_self=True):
                removed += 1
                continue
        elif rule.type == RuleType.DOMAIN_SUFFIX:
            if _domain_in_suffix_set(rule.value, suffixes, include_self=False):
                removed += 1
                continue
        kept.add(rule)

    return kept, removed


def collapse_cidrs(rules: set[Rule]) -> tuple[set[Rule], int]:
    """Aggregate overlapping and adjacent IPv4/IPv6 CIDRs via ipaddress.collapse_addresses."""
    v4_nets: list[ipaddress.IPv4Network] = []
    v6_nets: list[ipaddress.IPv6Network] = []
    others: set[Rule] = set()

    for rule in rules:
        if rule.type == RuleType.IP_CIDR:
            v4_nets.append(ipaddress.IPv4Network(rule.value, strict=False))
        elif rule.type == RuleType.IP_CIDR6:
            v6_nets.append(ipaddress.IPv6Network(rule.value, strict=False))
        else:
            others.add(rule)

    before_ip = len(v4_nets) + len(v6_nets)
    collapsed_v4 = list(ipaddress.collapse_addresses(v4_nets)) if v4_nets else []
    collapsed_v6 = list(ipaddress.collapse_addresses(v6_nets)) if v6_nets else []
    after_ip = len(collapsed_v4) + len(collapsed_v6)

    for net in collapsed_v4:
        others.add(Rule(RuleType.IP_CIDR, str(net)))
    for net in collapsed_v6:
        others.add(Rule(RuleType.IP_CIDR6, str(net)))

    return others, before_ip - after_ip


def process_rules(
    upstream_rules: Iterable[Rule],
    *,
    excludes: list[ExcludeEntry] | None = None,
    includes: Iterable[Rule] | None = None,
    do_collapse_domain: bool = True,
    do_collapse_cidr: bool = True,
    min_rules: int = 1,
    ruleset_name: str = "<unnamed>",
) -> ProcessResult:
    """Execute the 6-step ruleset processing pipeline:
    1. Merge upstream rules (deduplicated set)
    2. Apply excludes (exact / VALUE / regex)
    3. Apply includes (whitelist override AFTER excludes)
    4. Collapse redundant domains (optional)
    5. Collapse overlapping/adjacent CIDRs (optional)
    6. Deterministic sort & min_rules circuit breaker
    """
    # Step 1: Merge upstream
    merged: set[Rule] = set(upstream_rules)
    stats = ProcessStats(upstream_count=len(merged))

    # Step 2: Apply excludes
    pruned, excluded_count = apply_excludes(merged, excludes or [])
    stats.excluded_count = excluded_count

    # Step 3: Apply includes (after excludes!)
    inc_set = set(includes or ())
    pruned.update(inc_set)
    stats.included_count = len(inc_set)

    # Step 4: Collapse domains
    if do_collapse_domain:
        pruned, collapsed_d = collapse_domains(pruned)
        stats.collapsed_domains = collapsed_d

    # Step 5: Collapse CIDRs
    if do_collapse_cidr:
        pruned, collapsed_c = collapse_cidrs(pruned)
        stats.collapsed_cidrs = collapsed_c

    # Step 6: Deterministic sort & circuit-breaker
    sorted_rules = sorted(pruned, key=lambda r: r.sort_key())
    stats.final_count = len(sorted_rules)

    if stats.final_count < min_rules:
        raise CircuitBreakerError(
            f"Ruleset {ruleset_name!r} produced {stats.final_count} rules, "
            f"which is below min_rules={min_rules}"
        )

    return ProcessResult(rules=sorted_rules, stats=stats)
