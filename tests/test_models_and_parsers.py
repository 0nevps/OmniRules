"""Tests for IR models, normalization, config loading, and multi-format parsers."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.models import ConfigError, Rule, RuleType, load_config, normalize_rule
from src.parsers import ParseError, detect_format, parse_exclude_lines, parse_rules


class TestNormalization:
    def test_domain_normalization(self) -> None:
        assert normalize_rule(RuleType.DOMAIN, "  API.Example.COM. ") == Rule(
            RuleType.DOMAIN, "api.example.com"
        )
        # Leading +. or . promotes DOMAIN to DOMAIN-SUFFIX
        assert normalize_rule(RuleType.DOMAIN, "+.Example.com.") == Rule(
            RuleType.DOMAIN_SUFFIX, "example.com"
        )
        assert normalize_rule(RuleType.DOMAIN, ".sub.example.com") == Rule(
            RuleType.DOMAIN_SUFFIX, "sub.example.com"
        )
        assert normalize_rule(RuleType.DOMAIN, "bad domain.com") is None
        assert normalize_rule(RuleType.DOMAIN, "*.example.com") is None
        assert normalize_rule(RuleType.DOMAIN, "a..b.com") is None

    def test_ip_normalization(self) -> None:
        assert normalize_rule(RuleType.IP_CIDR, "192.168.1.5/24") == Rule(
            RuleType.IP_CIDR, "192.168.1.0/24"
        )
        assert normalize_rule(RuleType.IP_CIDR, "1.1.1.1") == Rule(
            RuleType.IP_CIDR, "1.1.1.1/32"
        )
        # IPv6 passed as IP_CIDR is auto-classified to IP_CIDR6
        assert normalize_rule(RuleType.IP_CIDR, "2001:0db8:0000::1/64") == Rule(
            RuleType.IP_CIDR6, "2001:db8::/64"
        )
        assert normalize_rule(RuleType.IP_CIDR, "not-an-ip") is None

    def test_asn_regex_port_normalization(self) -> None:
        assert normalize_rule(RuleType.IP_ASN, "13335") == Rule(RuleType.IP_ASN, "13335")
        assert normalize_rule(RuleType.IP_ASN, "0") is None
        assert normalize_rule(RuleType.IP_ASN, "AS13335") is None
        assert normalize_rule(RuleType.DOMAIN_REGEX, r"^api-\d{1,3}\.example\.com$") == Rule(
            RuleType.DOMAIN_REGEX, r"^api-\d{1,3}\.example\.com$"
        )
        assert normalize_rule(RuleType.DOMAIN_REGEX, "[unclosed") is None
        assert normalize_rule(RuleType.DST_PORT, "443") == Rule(RuleType.DST_PORT, "443")
        assert normalize_rule(RuleType.DST_PORT, "8000-8080") == Rule(RuleType.DST_PORT, "8000-8080")
        assert normalize_rule(RuleType.DST_PORT, "9000-8000") is None


class TestParsers:
    def test_classical_parser_strips_policy_and_preserves_regex_commas(self) -> None:
        content = """
        # Comment line
        ; Another comment
        DOMAIN,API.OpenAI.com,PROXY
        DOMAIN-SUFFIX,anthropic.com,DIRECT
        DOMAIN-KEYWORD,ChatGPT,AI # inline comment
        DOMAIN-REGEX,^node[0-9]{1,3}\\.openai\\.com$
        IP-CIDR,104.18.0.5/16,PROXY,no-resolve
        IP-CIDR6,2606:4700::1/32,no-resolve
        IP-ASN,13335,PROXY,no-resolve
        PROCESS-NAME,Tailscale,DIRECT
        USER-AGENT,*ChatGPT*,PROXY
        """
        rules, warns = parse_rules(content, fmt="classical")
        assert warns == []
        assert rules == {
            Rule(RuleType.DOMAIN, "api.openai.com"),
            Rule(RuleType.DOMAIN_SUFFIX, "anthropic.com"),
            Rule(RuleType.DOMAIN_KEYWORD, "chatgpt"),
            Rule(RuleType.DOMAIN_REGEX, r"^node[0-9]{1,3}\.openai\.com$"),
            Rule(RuleType.IP_CIDR, "104.18.0.0/16"),
            Rule(RuleType.IP_CIDR6, "2606:4700::/32"),
            Rule(RuleType.IP_ASN, "13335"),
            Rule(RuleType.PROCESS_NAME, "Tailscale"),
        }

    def test_qx_parser(self) -> None:
        content = """
        HOST,api.claude.ai,AI
        HOST-SUFFIX,claude.ai,AI
        HOST-KEYWORD,anthropic,AI
        IP-CIDR,1.1.1.0/24,AI
        IP6-CIDR,2606:4700:4700::/48,AI
        IP-ASN,13335,AI
        """
        assert detect_format(content) == "qx"
        rules, warns = parse_rules(content, fmt="auto")
        assert warns == []
        assert rules == {
            Rule(RuleType.DOMAIN, "api.claude.ai"),
            Rule(RuleType.DOMAIN_SUFFIX, "claude.ai"),
            Rule(RuleType.DOMAIN_KEYWORD, "anthropic"),
            Rule(RuleType.IP_CIDR, "1.1.1.0/24"),
            Rule(RuleType.IP_CIDR6, "2606:4700:4700::/48"),
            Rule(RuleType.IP_ASN, "13335"),
        }

    def test_clash_yaml_parser(self) -> None:
        content = """
        payload:
          - '+.openai.com'
          - '.claude.ai'
          - 'api.example.com'
          - '10.0.0.0/8'
          - 'DOMAIN-KEYWORD,gemini'
        """
        assert detect_format(content, "ai.yaml") == "clash-yaml"
        rules, warns = parse_rules(content, fmt="auto", source_hint="ai.yaml")
        assert warns == []
        assert rules == {
            Rule(RuleType.DOMAIN_SUFFIX, "openai.com"),
            Rule(RuleType.DOMAIN_SUFFIX, "claude.ai"),
            Rule(RuleType.DOMAIN, "api.example.com"),
            Rule(RuleType.IP_CIDR, "10.0.0.0/8"),
            Rule(RuleType.DOMAIN_KEYWORD, "gemini"),
        }

    def test_domain_list_parser(self) -> None:
        content = """
        # MetaCubeX geosite style
        +.openai.com
        .anthropic.com
        full:api.cursor.sh
        chat.deepseek.com
        regexp:^foo\\..*\\.ai$
        """
        assert detect_format(content) == "domain-list"
        rules, warns = parse_rules(content, fmt="domain-list")
        assert warns == []
        assert rules == {
            Rule(RuleType.DOMAIN_SUFFIX, "openai.com"),
            Rule(RuleType.DOMAIN_SUFFIX, "anthropic.com"),
            Rule(RuleType.DOMAIN, "api.cursor.sh"),
            Rule(RuleType.DOMAIN, "chat.deepseek.com"),
            Rule(RuleType.DOMAIN_REGEX, r"^foo\..*\.ai$"),
        }

    def test_ipcidr_list_parser(self) -> None:
        content = """
        192.168.0.1/24
        2001:db8::/32
        """
        assert detect_format(content) == "ipcidr-list"
        rules, warns = parse_rules(content, fmt="auto")
        assert warns == []
        assert rules == {
            Rule(RuleType.IP_CIDR, "192.168.0.0/24"),
            Rule(RuleType.IP_CIDR6, "2001:db8::/32"),
        }

    def test_egern_yaml_parser(self) -> None:
        content = """
        no_resolve: true
        domain_set:
          - api.example.com
        domain_suffix_set:
          - anthropic.com
        domain_keyword_set:
          - openai
        ip_cidr_set:
          - 104.18.0.0/16
        ip_cidr6_set:
          - 2606:4700::/32
        asn_set:
          - "AS13335"
        """
        assert detect_format(content, "ai.yaml") == "egern-yaml"
        rules, warns = parse_rules(content, fmt="auto", source_hint="ai.yaml")
        assert warns == []
        assert rules == {
            Rule(RuleType.DOMAIN, "api.example.com"),
            Rule(RuleType.DOMAIN_SUFFIX, "anthropic.com"),
            Rule(RuleType.DOMAIN_KEYWORD, "openai"),
            Rule(RuleType.IP_CIDR, "104.18.0.0/16"),
            Rule(RuleType.IP_CIDR6, "2606:4700::/32"),
            Rule(RuleType.IP_ASN, "13335"),
        }

    def test_exclude_parser_and_strict_errors(self) -> None:
        entries, warns = parse_exclude_lines(
            [
                "# comment",
                "DOMAIN-SUFFIX,ads.example.com",
                "VALUE,tracker.com",
                r"regex:^DOMAIN-KEYWORD,.*tracking.*",
            ],
            strict=True,
        )
        assert warns == []
        assert [e.kind for e in entries] == ["exact", "value", "regex"]
        assert entries[0].rule == Rule(RuleType.DOMAIN_SUFFIX, "ads.example.com")
        assert entries[1].value == "tracker.com"

        with pytest.raises(ParseError):
            parse_exclude_lines(["INVALID_LINE_WITHOUT_COMMA"], strict=True)

        with pytest.raises(ParseError):
            parse_exclude_lines(["regex:[bad-regex"], strict=True)


class TestConfigLoader:
    def test_load_valid_config_and_invalid_cases(self, tmp_path: Path) -> None:
        cfg_file = tmp_path / "rulesets.yaml"
        cfg_file.write_text(
            """
            defaults:
              targets: [mihomo, surge]
              collapse_cidr: true
              collapse_domain: false
              on_source_error: warn
            rulesets:
              demo:
                group: "AI"
                description: "Demo"
                min_rules: 2
                sources: []
                include:
                  inline:
                    - DOMAIN-SUFFIX,example.com
            """,
            encoding="utf-8",
        )
        cfg = load_config(cfg_file)
        assert cfg.rulesets["demo"].group == "AI"
        assert cfg.rulesets["demo"].targets == ["mihomo", "surge"]
        assert cfg.rulesets["demo"].collapse_domain is False
        assert cfg.rulesets["demo"].on_source_error == "warn"

        bad_file = tmp_path / "bad.yaml"
        bad_file.write_text(
            """
            rulesets:
              demo:
                targets: [unknown_client]
            """,
            encoding="utf-8",
        )
        with pytest.raises(ConfigError):
            load_config(bad_file)
