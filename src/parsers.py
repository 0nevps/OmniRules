"""Multi-format upstream and local ruleset parsers into unified IR."""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Iterable

import yaml

from src.models import ExcludeEntry, Rule, RuleType, normalize_domain, normalize_rule


class ParseError(ValueError):
    """Raised in strict mode when a local config/custom rule line is malformed."""


_CLASSICAL_TYPE_MAP: dict[str, RuleType] = {
    "DOMAIN": RuleType.DOMAIN,
    "DOMAIN-SUFFIX": RuleType.DOMAIN_SUFFIX,
    "DOMAIN-KEYWORD": RuleType.DOMAIN_KEYWORD,
    "DOMAIN-REGEX": RuleType.DOMAIN_REGEX,
    "IP-CIDR": RuleType.IP_CIDR,
    "IP-CIDR6": RuleType.IP_CIDR6,
    "IP-ASN": RuleType.IP_ASN,
    "ASN": RuleType.IP_ASN,
    "PROCESS-NAME": RuleType.PROCESS_NAME,
    "DST-PORT": RuleType.DST_PORT,
    "DEST-PORT": RuleType.DST_PORT,
}

_QX_TYPE_MAP: dict[str, RuleType] = {
    **_CLASSICAL_TYPE_MAP,
    "HOST": RuleType.DOMAIN,
    "HOST-SUFFIX": RuleType.DOMAIN_SUFFIX,
    "HOST-KEYWORD": RuleType.DOMAIN_KEYWORD,
    "HOST-REGEX": RuleType.DOMAIN_REGEX,
    "IP6-CIDR": RuleType.IP_CIDR6,
}

_KNOWN_UNSUPPORTED_TYPES: frozenset[str] = frozenset(
    {
        "USER-AGENT",
        "URL-REGEX",
        "GEOIP",
        "GEOSITE",
        "RULE-SET",
        "AND",
        "OR",
        "NOT",
        "FINAL",
        "MATCH",
        "SRC-IP-CIDR",
        "SRC-PORT",
        "IN-PORT",
        "IN-TYPE",
        "PROTOCOL",
        "NETWORK",
        "DOMAIN-SET",
        "DOMAIN-WILDCARD",
        "HOST-WILDCARD",
        "PROCESS-PATH",
        "IP-CIDR-SET",
        "SCRIPT",
    }
)

_EGERN_FIELD_MAP: dict[str, RuleType] = {
    "domain_set": RuleType.DOMAIN,
    "domain_suffix_set": RuleType.DOMAIN_SUFFIX,
    "domain_keyword_set": RuleType.DOMAIN_KEYWORD,
    "domain_regex_set": RuleType.DOMAIN_REGEX,
    "ip_cidr_set": RuleType.IP_CIDR,
    "ip_cidr6_set": RuleType.IP_CIDR6,
    "asn_set": RuleType.IP_ASN,
}


def _strip_comment(line: str, is_regex: bool = False) -> str:
    s = line.strip()
    if not s or s.startswith("#") or s.startswith(";") or s.startswith("//"):
        return ""
    if not is_regex:
        # Strip inline comment preceded by whitespace (e.g. "DOMAIN,a.com # comment")
        for marker in (" #", "\t#", " //", "\t//"):
            idx = s.find(marker)
            if idx != -1:
                s = s[:idx].strip()
    return s


def _parse_classical_line(
    raw_line: str,
    type_map: dict[str, RuleType],
    line_no: int,
    source_name: str,
    strict: bool,
    warnings: list[str],
) -> Rule | None:
    stripped = raw_line.strip()
    if not stripped or stripped.startswith("#") or stripped.startswith(";") or stripped.startswith("//"):
        return None

    if "," not in stripped:
        msg = f"{source_name}:{line_no}: expected 'TYPE,VALUE', got {stripped!r}"
        if strict:
            raise ParseError(msg)
        warnings.append(msg)
        return None

    raw_type, rest = stripped.split(",", 1)
    type_key = raw_type.strip().upper()

    if type_key not in type_map:
        if type_key in _KNOWN_UNSUPPORTED_TYPES and not strict:
            return None
        msg = f"{source_name}:{line_no}: unsupported rule type {type_key!r}"
        if strict:
            raise ParseError(msg)
        warnings.append(msg)
        return None

    rule_type = type_map[type_key]
    if rule_type == RuleType.DOMAIN_REGEX:
        # Regex patterns may legitimately contain commas like {1,3}, so do not split rest on ','.
        raw_value = rest.strip()
    else:
        cleaned = _strip_comment(stripped, is_regex=False)
        parts = [p.strip() for p in cleaned.split(",")]
        if len(parts) < 2 or not parts[1]:
            msg = f"{source_name}:{line_no}: missing rule value in {stripped!r}"
            if strict:
                raise ParseError(msg)
            warnings.append(msg)
            return None
        raw_value = parts[1]

    rule = normalize_rule(rule_type, raw_value)
    if rule is None:
        msg = f"{source_name}:{line_no}: invalid value {raw_value!r} for {rule_type.value}"
        if strict:
            raise ParseError(msg)
        warnings.append(msg)
        return None
    return rule


def _parse_classical(
    content: str,
    type_map: dict[str, RuleType],
    source_name: str,
    strict: bool,
) -> tuple[set[Rule], list[str]]:
    rules: set[Rule] = set()
    warnings: list[str] = []
    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        rule = _parse_classical_line(raw_line, type_map, line_no, source_name, strict, warnings)
        if rule is not None:
            rules.add(rule)
    return rules, warnings


def _parse_domain_list(content: str, source_name: str, strict: bool) -> tuple[set[Rule], list[str]]:
    rules: set[Rule] = set()
    warnings: list[str] = []
    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        line = _strip_comment(raw_line, is_regex=False)
        if not line:
            continue

        # Support MetaCubeX / geosite / Surge DOMAIN-SET conventions
        lower = line.lower()
        rule: Rule | None = None
        if lower.startswith("regexp:") or lower.startswith("regex:"):
            raw_val = line.split(":", 1)[1].strip()
            rule = normalize_rule(RuleType.DOMAIN_REGEX, raw_val)
        elif lower.startswith("full:"):
            raw_val = line.split(":", 1)[1].strip()
            rule = normalize_rule(RuleType.DOMAIN, raw_val)
        elif lower.startswith("domain:"):
            raw_val = line.split(":", 1)[1].strip()
            rule = normalize_rule(RuleType.DOMAIN_SUFFIX, raw_val)
        elif lower.startswith("keyword:"):
            raw_val = line.split(":", 1)[1].strip()
            rule = normalize_rule(RuleType.DOMAIN_KEYWORD, raw_val)
        elif line.startswith("+.") or line.startswith("."):
            rule = normalize_rule(RuleType.DOMAIN_SUFFIX, line)
        elif "*" in line:
            # Wildcards like *.example.com cannot be safely represented as exact DOMAIN
            if strict:
                raise ParseError(f"{source_name}:{line_no}: wildcard entry not supported: {line!r}")
            continue
        else:
            rule = normalize_rule(RuleType.DOMAIN, line)

        if rule is None:
            msg = f"{source_name}:{line_no}: invalid domain-list entry {line!r}"
            if strict:
                raise ParseError(msg)
            warnings.append(msg)
            continue
        rules.add(rule)
    return rules, warnings


def _parse_ipcidr_list(content: str, source_name: str, strict: bool) -> tuple[set[Rule], list[str]]:
    rules: set[Rule] = set()
    warnings: list[str] = []
    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        line = _strip_comment(raw_line, is_regex=False)
        if not line:
            continue
        # Strip optional trailing ,no-resolve if present
        candidate = line.split(",", 1)[0].strip()
        rule = normalize_rule(RuleType.IP_CIDR, candidate)
        if rule is None:
            msg = f"{source_name}:{line_no}: invalid CIDR entry {line!r}"
            if strict:
                raise ParseError(msg)
            warnings.append(msg)
            continue
        rules.add(rule)
    return rules, warnings


def _parse_clash_yaml(content: str, source_name: str, strict: bool) -> tuple[set[Rule], list[str]]:
    rules: set[Rule] = set()
    warnings: list[str] = []
    try:
        doc = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        raise ParseError(f"{source_name}: invalid YAML: {exc}") from exc

    if not isinstance(doc, dict) or "payload" not in doc:
        raise ParseError(f"{source_name}: clash-yaml missing top-level 'payload' key")

    payload = doc.get("payload")
    if payload is None:
        return rules, warnings
    if not isinstance(payload, list):
        raise ParseError(f"{source_name}: 'payload' must be a list")

    for idx, item in enumerate(payload, start=1):
        if item is None:
            continue
        entry = str(item).strip()
        if not entry:
            continue
        if "," in entry:
            rule = _parse_classical_line(
                entry, _QX_TYPE_MAP, idx, source_name, strict, warnings
            )
            if rule is not None:
                rules.add(rule)
            continue

        if entry.startswith("+.") or entry.startswith("."):
            rule = normalize_rule(RuleType.DOMAIN_SUFFIX, entry)
        elif entry.lower().startswith("full:"):
            rule = normalize_rule(RuleType.DOMAIN, entry.split(":", 1)[1].strip())
        elif entry.lower().startswith("regexp:") or entry.lower().startswith("regex:"):
            rule = normalize_rule(RuleType.DOMAIN_REGEX, entry.split(":", 1)[1].strip())
        elif "*" in entry:
            if strict:
                raise ParseError(f"{source_name}:payload[{idx}]: unsupported wildcard {entry!r}")
            continue
        else:
            # Check if it's an IP / CIDR first
            try:
                ipaddress.ip_network(entry, strict=False)
                rule = normalize_rule(RuleType.IP_CIDR, entry)
            except ValueError:
                rule = normalize_rule(RuleType.DOMAIN, entry)

        if rule is None:
            msg = f"{source_name}:payload[{idx}]: invalid entry {entry!r}"
            if strict:
                raise ParseError(msg)
            warnings.append(msg)
            continue
        rules.add(rule)

    return rules, warnings


def _parse_egern_yaml(content: str, source_name: str, strict: bool) -> tuple[set[Rule], list[str]]:
    rules: set[Rule] = set()
    warnings: list[str] = []
    try:
        doc = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        raise ParseError(f"{source_name}: invalid YAML: {exc}") from exc

    if not isinstance(doc, dict):
        raise ParseError(f"{source_name}: egern-yaml must be a YAML mapping")

    for field_name, rule_type in _EGERN_FIELD_MAP.items():
        items = doc.get(field_name)
        if items is None:
            continue
        if not isinstance(items, list):
            msg = f"{source_name}: '{field_name}' must be a list"
            if strict:
                raise ParseError(msg)
            warnings.append(msg)
            continue
        for idx, item in enumerate(items, start=1):
            if item is None:
                continue
            raw_val = str(item).strip()
            if rule_type == RuleType.IP_ASN and raw_val.upper().startswith("AS") and raw_val[2:].isdigit():
                raw_val = raw_val[2:]
            rule = normalize_rule(rule_type, raw_val)
            if rule is None:
                msg = f"{source_name}:{field_name}[{idx}]: invalid value {item!r}"
                if strict:
                    raise ParseError(msg)
                warnings.append(msg)
                continue
            rules.add(rule)

    return rules, warnings


def _as_str_list(val: object) -> list[str]:
    if val is None:
        return []
    if isinstance(val, list):
        return [str(x) for x in val if x is not None]
    return [str(val)]


def _parse_singbox_json(content: str, source_name: str, strict: bool) -> tuple[set[Rule], list[str]]:
    rules: set[Rule] = set()
    warnings: list[str] = []
    try:
        doc = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ParseError(f"{source_name}: invalid JSON: {exc}") from exc

    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
        raise ParseError(f"{source_name}: singbox-json missing top-level 'rules' list")

    field_map: tuple[tuple[str, RuleType], ...] = (
        ("domain", RuleType.DOMAIN),
        ("domain_suffix", RuleType.DOMAIN_SUFFIX),
        ("domain_keyword", RuleType.DOMAIN_KEYWORD),
        ("domain_regex", RuleType.DOMAIN_REGEX),
        ("ip_cidr", RuleType.IP_CIDR),
        ("process_name", RuleType.PROCESS_NAME),
    )

    for r_idx, rule_obj in enumerate(doc["rules"], start=1):
        if not isinstance(rule_obj, dict):
            continue
        for key, rtype in field_map:
            for item in _as_str_list(rule_obj.get(key)):
                parsed = normalize_rule(rtype, item)
                if parsed is None:
                    msg = f"{source_name}:rules[{r_idx}].{key}: invalid value {item!r}"
                    if strict:
                        raise ParseError(msg)
                    warnings.append(msg)
                    continue
                rules.add(parsed)

        for item in _as_str_list(rule_obj.get("port")):
            parsed = normalize_rule(RuleType.DST_PORT, item)
            if parsed is not None:
                rules.add(parsed)

        for item in _as_str_list(rule_obj.get("port_range")):
            # Convert sing-box "1000:2000" to IR "1000-2000"
            normalized_range = item.strip().replace(":", "-")
            parsed = normalize_rule(RuleType.DST_PORT, normalized_range)
            if parsed is not None:
                rules.add(parsed)

    return rules, warnings


def detect_format(content: str, source_hint: str = "") -> str:
    """Heuristically detect upstream ruleset format from URL hint and first 20 content lines."""
    stripped_start = content.lstrip()
    if stripped_start.startswith("{") and '"rules"' in stripped_start[:512]:
        return "singbox-json"
    sample_lines: list[str] = []
    for raw in content.splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(";") or s.startswith("//"):
            continue
        sample_lines.append(s)
        if len(sample_lines) >= 20:
            break

    if not sample_lines:
        return "classical"

    # Check YAML formats first
    first_lines_joined = "\n".join(sample_lines)
    if any(line.startswith("payload:") for line in sample_lines):
        return "clash-yaml"
    if any(
        line.startswith(f"{k}:") for line in sample_lines for k in _EGERN_FIELD_MAP
    ):
        return "egern-yaml"
    if source_hint.lower().endswith((".yaml", ".yml")):
        if "payload:" in first_lines_joined:
            return "clash-yaml"
        return "egern-yaml"

    qx_hits = 0
    classical_hits = 0
    ip_hits = 0

    for line in sample_lines:
        if "," in line:
            prefix = line.split(",", 1)[0].strip().upper()
            if prefix in ("HOST", "HOST-SUFFIX", "HOST-KEYWORD", "HOST-REGEX", "IP6-CIDR"):
                qx_hits += 1
            elif prefix in _CLASSICAL_TYPE_MAP or prefix in _KNOWN_UNSUPPORTED_TYPES:
                classical_hits += 1
        else:
            try:
                ipaddress.ip_network(line, strict=False)
                ip_hits += 1
            except ValueError:
                pass

    if qx_hits > 0 and qx_hits >= classical_hits:
        return "qx"
    if classical_hits > 0:
        return "classical"
    if ip_hits > 0 and ip_hits >= len(sample_lines) / 2:
        return "ipcidr-list"
    return "domain-list"


def parse_rules(
    content: str,
    fmt: str = "auto",
    source_hint: str = "",
    strict: bool = False,
) -> tuple[set[Rule], list[str]]:
    """Parse raw text content into a set of normalized Rules and warning messages."""
    actual_fmt = detect_format(content, source_hint) if fmt == "auto" else fmt
    source_name = source_hint or f"<{actual_fmt}>"

    if actual_fmt in ("classical", "surge", "shadowrocket"):
        return _parse_classical(content, _CLASSICAL_TYPE_MAP, source_name, strict)
    if actual_fmt == "qx":
        return _parse_classical(content, _QX_TYPE_MAP, source_name, strict)
    if actual_fmt == "clash-yaml":
        return _parse_clash_yaml(content, source_name, strict)
    if actual_fmt == "domain-list":
        return _parse_domain_list(content, source_name, strict)
    if actual_fmt == "ipcidr-list":
        return _parse_ipcidr_list(content, source_name, strict)
    if actual_fmt == "egern-yaml":
        return _parse_egern_yaml(content, source_name, strict)
    if actual_fmt == "singbox-json":
        return _parse_singbox_json(content, source_name, strict)

    raise ParseError(f"Unknown parser format: {actual_fmt!r}")


def parse_include_lines(
    lines: Iterable[str],
    source_name: str = "<include>",
    strict: bool = True,
) -> tuple[set[Rule], list[str]]:
    """Parse local include lines using classical syntax."""
    content = "\n".join(lines)
    return _parse_classical(content, _CLASSICAL_TYPE_MAP, source_name, strict=strict)


def parse_exclude_lines(
    lines: Iterable[str],
    source_name: str = "<exclude>",
    strict: bool = True,
) -> tuple[list[ExcludeEntry], list[str]]:
    """Parse local exclude lines supporting exact classical rules, VALUE,<domain>, and regex:<pat>."""
    entries: list[ExcludeEntry] = []
    warnings: list[str] = []

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";") or stripped.startswith("//"):
            continue

        lower = stripped.lower()
        if lower.startswith("regex:"):
            pat_str = stripped[6:].strip()
            if not pat_str:
                msg = f"{source_name}:{line_no}: empty regex pattern"
                if strict:
                    raise ParseError(msg)
                warnings.append(msg)
                continue
            try:
                compiled = re.compile(pat_str)
            except re.error as exc:
                msg = f"{source_name}:{line_no}: invalid regex {pat_str!r}: {exc}"
                if strict:
                    raise ParseError(msg) from exc
                warnings.append(msg)
                continue
            entries.append(ExcludeEntry(kind="regex", pattern=compiled, raw=stripped))
            continue

        if lower.startswith("value,"):
            cleaned = _strip_comment(stripped, is_regex=False)
            parts = [p.strip() for p in cleaned.split(",")]
            if len(parts) < 2 or not parts[1]:
                msg = f"{source_name}:{line_no}: missing value in {stripped!r}"
                if strict:
                    raise ParseError(msg)
                warnings.append(msg)
                continue
            domain, _ = normalize_domain(parts[1])
            if domain is None:
                msg = f"{source_name}:{line_no}: invalid domain for VALUE exclude: {parts[1]!r}"
                if strict:
                    raise ParseError(msg)
                warnings.append(msg)
                continue
            entries.append(ExcludeEntry(kind="value", value=domain, raw=stripped))
            continue

        rule = _parse_classical_line(
            stripped, _CLASSICAL_TYPE_MAP, line_no, source_name, strict, warnings
        )
        if rule is not None:
            entries.append(ExcludeEntry(kind="exact", rule=rule, raw=stripped))

    return entries, warnings
