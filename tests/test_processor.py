"""Tests for merge, exclude/include priority, domain/CIDR collapse, and circuit breaker."""

from __future__ import annotations

import pytest

from src.models import Rule, RuleType
from src.parsers import parse_exclude_lines
from src.processor import CircuitBreakerError, process_rules


class TestProcessorPipeline:
    def test_include_overrides_exclude(self) -> None:
        upstream = {
            Rule(RuleType.DOMAIN, "api.openai.com"),
            Rule(RuleType.DOMAIN, "telemetry.openai.com"),
            Rule(RuleType.DOMAIN_SUFFIX, "openai.com"),
            Rule(RuleType.DOMAIN_KEYWORD, "tracking-pixel"),
            Rule(RuleType.DOMAIN_SUFFIX, "keep.com"),
        }
        excludes, _ = parse_exclude_lines(
            [
                "VALUE,openai.com",
                r"regex:^DOMAIN-KEYWORD,.*tracking.*",
            ],
            strict=True,
        )
        # Whitelist api.openai.com back after VALUE,openai.com removed all openai.com entries
        includes = {Rule(RuleType.DOMAIN, "api.openai.com")}

        res = process_rules(
            upstream,
            excludes=excludes,
            includes=includes,
            do_collapse_domain=True,
            do_collapse_cidr=True,
            min_rules=1,
            ruleset_name="ai",
        )
        assert res.rules == [
            Rule(RuleType.DOMAIN, "api.openai.com"),
            Rule(RuleType.DOMAIN_SUFFIX, "keep.com"),
        ]
        assert res.stats.excluded_count == 4
        assert res.stats.included_count == 1

    def test_value_exclude_does_not_false_match_suffix_substring(self) -> None:
        upstream = {
            Rule(RuleType.DOMAIN, "foo.com"),
            Rule(RuleType.DOMAIN, "sub.foo.com"),
            Rule(RuleType.DOMAIN_SUFFIX, "deep.sub.foo.com"),
            Rule(RuleType.DOMAIN, "notfoo.com"),
            Rule(RuleType.DOMAIN_SUFFIX, "barfoo.com"),
        }
        excludes, _ = parse_exclude_lines(["VALUE,foo.com"], strict=True)
        res = process_rules(upstream, excludes=excludes, min_rules=1)
        assert res.rules == [
            Rule(RuleType.DOMAIN, "notfoo.com"),
            Rule(RuleType.DOMAIN_SUFFIX, "barfoo.com"),
        ]

    def test_domain_collapse(self) -> None:
        upstream = {
            Rule(RuleType.DOMAIN_SUFFIX, "example.com"),
            Rule(RuleType.DOMAIN, "example.com"),
            Rule(RuleType.DOMAIN, "a.example.com"),
            Rule(RuleType.DOMAIN, "x.y.example.com"),
            Rule(RuleType.DOMAIN_SUFFIX, "sub.example.com"),
            Rule(RuleType.DOMAIN_SUFFIX, "myexample.com"),
            Rule(RuleType.DOMAIN, "api.other.com"),
        }
        res = process_rules(upstream, do_collapse_domain=True, min_rules=1)
        assert res.rules == [
            Rule(RuleType.DOMAIN, "api.other.com"),
            Rule(RuleType.DOMAIN_SUFFIX, "example.com"),
            Rule(RuleType.DOMAIN_SUFFIX, "myexample.com"),
        ]
        assert res.stats.collapsed_domains == 4

    def test_cidr_collapse_v4_and_v6(self) -> None:
        upstream = {
            # Adjacent IPv4 /24s -> /23
            Rule(RuleType.IP_CIDR, "10.0.0.0/24"),
            Rule(RuleType.IP_CIDR, "10.0.1.0/24"),
            # Overlapping IPv4
            Rule(RuleType.IP_CIDR, "192.168.0.0/16"),
            Rule(RuleType.IP_CIDR, "192.168.10.0/24"),
            # Adjacent IPv6 /33s -> /32
            Rule(RuleType.IP_CIDR6, "2001:db8::/33"),
            Rule(RuleType.IP_CIDR6, "2001:db8:8000::/33"),
        }
        res = process_rules(upstream, do_collapse_cidr=True, min_rules=1)
        assert res.rules == [
            Rule(RuleType.IP_CIDR, "10.0.0.0/23"),
            Rule(RuleType.IP_CIDR, "192.168.0.0/16"),
            Rule(RuleType.IP_CIDR6, "2001:db8::/32"),
        ]
        assert res.stats.collapsed_cidrs == 3

    def test_circuit_breaker_triggers_below_min_rules(self) -> None:
        upstream = {Rule(RuleType.DOMAIN, "a.com")}
        with pytest.raises(CircuitBreakerError):
            process_rules(upstream, min_rules=5, ruleset_name="strict_set")

    def test_deterministic_ordering(self) -> None:
        rules_a = [
            Rule(RuleType.IP_ASN, "13335"),
            Rule(RuleType.DOMAIN_SUFFIX, "b.com"),
            Rule(RuleType.DOMAIN, "z.com"),
            Rule(RuleType.DOMAIN, "a.com"),
            Rule(RuleType.IP_CIDR, "10.0.0.0/8"),
        ]
        rules_b = list(reversed(rules_a))
        res_a = process_rules(rules_a, min_rules=1)
        res_b = process_rules(rules_b, min_rules=1)
        assert res_a.rules == res_b.rules
        assert res_a.rules == [
            Rule(RuleType.DOMAIN, "a.com"),
            Rule(RuleType.DOMAIN, "z.com"),
            Rule(RuleType.DOMAIN_SUFFIX, "b.com"),
            Rule(RuleType.IP_CIDR, "10.0.0.0/8"),
            Rule(RuleType.IP_ASN, "13335"),
        ]
