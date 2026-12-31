"""Tests for all 5 client emitters, manifest/README determinism, and CLI commands."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml

from src.cli import main as cli_main
from src.emitters.egern import emit_egern
from src.emitters.mihomo import emit_mihomo
from src.emitters.qx import emit_qx
from src.emitters.shadowrocket import emit_shadowrocket
from src.emitters.singbox import emit_singbox
from src.emitters.surge import emit_loon, emit_surge
from src.models import Rule, RuleType
from src.parsers import parse_rules


def _sample_rules() -> list[Rule]:
    return [
        Rule(RuleType.DOMAIN, "api.example.com"),
        Rule(RuleType.DOMAIN_SUFFIX, "anthropic.com"),
        Rule(RuleType.DOMAIN_KEYWORD, "openai"),
        Rule(RuleType.DOMAIN_REGEX, r"^chat\..*\.ai$"),
        Rule(RuleType.IP_CIDR, "104.18.0.0/16"),
        Rule(RuleType.IP_CIDR6, "2606:4700::/32"),
        Rule(RuleType.IP_ASN, "13335"),
        Rule(RuleType.PROCESS_NAME, "Tailscale"),
    ]


class TestEmitters:
    def test_surge_and_loon_emitters(self, tmp_path: Path) -> None:
        rules = _sample_rules()
        surge_res = emit_surge("ai", rules, tmp_path)
        assert surge_res.warnings == []
        surge_text = (tmp_path / "surge" / "ai.list").read_text(encoding="utf-8")
        assert surge_text.splitlines() == [
            "DOMAIN,api.example.com",
            "DOMAIN-SUFFIX,anthropic.com",
            "DOMAIN-KEYWORD,openai",
            r"DOMAIN-REGEX,^chat\..*\.ai$",
            "IP-CIDR,104.18.0.0/16,no-resolve",
            "IP-CIDR6,2606:4700::/32,no-resolve",
            "IP-ASN,13335,no-resolve",
            "PROCESS-NAME,Tailscale",
        ]

        loon_res = emit_loon("ai", rules, tmp_path)
        assert len(loon_res.warnings) == 2  # DOMAIN-REGEX and PROCESS-NAME skipped
        loon_text = (tmp_path / "loon" / "ai.list").read_text(encoding="utf-8")
        assert loon_text.splitlines() == [
            "DOMAIN,api.example.com",
            "DOMAIN-SUFFIX,anthropic.com",
            "DOMAIN-KEYWORD,openai",
            "IP-CIDR,104.18.0.0/16,no-resolve",
            "IP-CIDR6,2606:4700::/32,no-resolve",
            "IP-ASN,13335,no-resolve",
        ]

    def test_egern_emitter_and_roundtrip(self, tmp_path: Path) -> None:
        rules = _sample_rules()
        res = emit_egern("ai", rules, tmp_path)
        assert len(res.warnings) == 1  # PROCESS-NAME skipped
        yaml_text = (tmp_path / "egern" / "ai.yaml").read_text(encoding="utf-8")
        doc = yaml.safe_load(yaml_text)
        assert doc == {
            "no_resolve": True,
            "domain_set": ["api.example.com"],
            "domain_suffix_set": ["anthropic.com"],
            "domain_keyword_set": ["openai"],
            "domain_regex_set": [r"^chat\..*\.ai$"],
            "ip_cidr_set": ["104.18.0.0/16"],
            "ip_cidr6_set": ["2606:4700::/32"],
            "asn_set": ["13335"],
        }
        # Round-trip parse via egern-yaml parser
        parsed, warns = parse_rules(yaml_text, fmt="egern-yaml")
        assert warns == []
        assert parsed == {r for r in rules if r.type != RuleType.PROCESS_NAME}

    def test_egern_omits_empty_sections(self, tmp_path: Path) -> None:
        rules = [Rule(RuleType.DOMAIN_SUFFIX, "anthropic.com")]
        emit_egern("minimal", rules, tmp_path)
        doc = yaml.safe_load((tmp_path / "egern" / "minimal.yaml").read_text(encoding="utf-8"))
        assert list(doc.keys()) == ["no_resolve", "domain_suffix_set"]

    def test_qx_emitter(self, tmp_path: Path) -> None:
        rules = _sample_rules()
        res = emit_qx("ai", rules, tmp_path)
        assert len(res.warnings) == 2  # DOMAIN-REGEX and PROCESS-NAME skipped
        qx_text = (tmp_path / "qx" / "ai.list").read_text(encoding="utf-8")
        assert qx_text.splitlines() == [
            "HOST,api.example.com",
            "HOST-SUFFIX,anthropic.com",
            "HOST-KEYWORD,openai",
            "IP-CIDR,104.18.0.0/16",
            "IP6-CIDR,2606:4700::/32",
            "IP-ASN,13335",
        ]

    def test_shadowrocket_emitter_and_roundtrip(self, tmp_path: Path) -> None:
        rules = [
            *_sample_rules(),
            Rule(RuleType.DST_PORT, "443"),
        ]
        res = emit_shadowrocket("ai", rules, tmp_path)
        assert [p.name for p in res.files] == ["ai.list"]
        # DOMAIN-REGEX and PROCESS-NAME skipped
        assert len(res.warnings) == 2
        sr_text = (tmp_path / "shadowrocket" / "ai.list").read_text(encoding="utf-8")
        assert sr_text.splitlines() == [
            "DOMAIN,api.example.com",
            "DOMAIN-SUFFIX,anthropic.com",
            "DOMAIN-KEYWORD,openai",
            "IP-CIDR,104.18.0.0/16,no-resolve",
            "IP-CIDR,2606:4700::/32,no-resolve",
            "IP-ASN,13335,no-resolve",
            "DEST-PORT,443",
        ]
        parsed, warns = parse_rules(sr_text, fmt="shadowrocket")
        assert warns == []
        assert parsed == {
            r for r in rules if r.type not in (RuleType.DOMAIN_REGEX, RuleType.PROCESS_NAME)
        }

    def test_mihomo_emitter_text_and_extra(self, tmp_path: Path) -> None:
        rules = _sample_rules()
        res = emit_mihomo("ai", rules, tmp_path, compile_mrs=False)
        names = sorted(p.name for p in res.files)
        assert names == ["ai.list", "ai_extra.list"]
        extra_lines = (tmp_path / "mihomo" / "ai_extra.list").read_text(encoding="utf-8").splitlines()
        assert extra_lines == [
            "DOMAIN-KEYWORD,openai",
            r"DOMAIN-REGEX,^chat\..*\.ai$",
            "IP-ASN,13335,no-resolve",
            "PROCESS-NAME,Tailscale",
        ]

    def test_singbox_emitter_json_and_roundtrip(self, tmp_path: Path) -> None:
        rules = [
            *_sample_rules(),
            Rule(RuleType.DST_PORT, "443"),
            Rule(RuleType.DST_PORT, "8000-8080"),
        ]
        res = emit_singbox("ai", rules, tmp_path, compile_srs=False)
        assert [p.name for p in res.files] == ["ai.json"]
        # IP-ASN is unsupported in sing-box headless rule-sets
        assert len(res.warnings) == 1
        assert "IP-ASN" in res.warnings[0]

        json_text = (tmp_path / "singbox" / "ai.json").read_text(encoding="utf-8")
        doc = json.loads(json_text)
        assert doc == {
            "version": 2,
            "rules": [
                {
                    "domain": ["api.example.com"],
                    "domain_suffix": ["anthropic.com"],
                    "domain_keyword": ["openai"],
                    "domain_regex": [r"^chat\..*\.ai$"],
                },
                {
                    "ip_cidr": ["104.18.0.0/16", "2606:4700::/32"],
                },
                {
                    "process_name": ["Tailscale"],
                },
                {
                    "port": [443],
                },
                {
                    "port_range": ["8000:8080"],
                },
            ],
        }
        # Round-trip parse via singbox-json auto-detection
        parsed, warns = parse_rules(json_text, fmt="auto")
        assert warns == []
        assert parsed == {r for r in rules if r.type != RuleType.IP_ASN}

    @pytest.mark.skipif(shutil.which("sing-box") is None, reason="sing-box binary not installed")
    def test_singbox_emitter_srs_and_determinism(self, tmp_path: Path) -> None:
        rules = _sample_rules()
        out1 = tmp_path / "sb1"
        out2 = tmp_path / "sb2"
        res1 = emit_singbox("ai", rules, out1, compile_srs=True)
        res2 = emit_singbox("ai", rules, out2, compile_srs=True)
        assert sorted(p.name for p in res1.files) == ["ai.json", "ai.srs"]
        assert (out1 / "singbox" / "ai.srs").stat().st_size > 0
        assert (out1 / "singbox" / "ai.srs").read_bytes() == (
            out2 / "singbox" / "ai.srs"
        ).read_bytes()

    @pytest.mark.skipif(shutil.which("mihomo") is None, reason="mihomo binary not installed")
    def test_mihomo_emitter_mrs_and_determinism(self, tmp_path: Path) -> None:
        rules = _sample_rules()
        out1 = tmp_path / "run1"
        out2 = tmp_path / "run2"
        res1 = emit_mihomo("ai", rules, out1, compile_mrs=True)
        res2 = emit_mihomo("ai", rules, out2, compile_mrs=True)

        names = sorted(p.name for p in res1.files)
        assert names == ["ai.list", "ai_domain.mrs", "ai_extra.list", "ai_ip.mrs"]
        assert (out1 / "mihomo" / "ai_domain.mrs").stat().st_size > 0
        assert (out1 / "mihomo" / "ai_ip.mrs").stat().st_size > 0
        # Verify byte-level determinism across runs
        assert (out1 / "mihomo" / "ai_domain.mrs").read_bytes() == (
            out2 / "mihomo" / "ai_domain.mrs"
        ).read_bytes()
        assert (out1 / "mihomo" / "ai_ip.mrs").read_bytes() == (
            out2 / "mihomo" / "ai_ip.mrs"
        ).read_bytes()


class TestCLIEndToEnd:
    def test_validate_build_and_diff(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        upstream = tmp_path / "upstream.list"
        upstream.write_text(
            "+.openai.com\napi.openai.com\n+.ads.openai.com\n10.0.0.0/24\n10.0.1.0/24\n",
            encoding="utf-8",
        )
        custom_dir = tmp_path / "custom"
        custom_dir.mkdir()
        (custom_dir / "ai_exclude.list").write_text("VALUE,ads.openai.com\n", encoding="utf-8")
        (custom_dir / "ai_include.list").write_text(
            "DOMAIN-SUFFIX,anthropic.com\n", encoding="utf-8"
        )

        cfg = tmp_path / "rulesets.yaml"
        cfg.write_text(
            f"""
defaults:
  targets: [mihomo, sing-box, surge, loon, egern, qx, sr]
  collapse_cidr: true
  collapse_domain: true
  on_source_error: fail

rulesets:
  ai:
    description: "Test AI"
    min_rules: 2
    sources:
      - url: {upstream.as_uri()}
        format: domain-list
    exclude:
      files:
        - custom/ai_exclude.list
    include:
      files:
        - custom/ai_include.list
""",
            encoding="utf-8",
        )

        # 1. validate
        assert cli_main(["validate", "--config", str(cfg)]) == 0

        # 2. build twice -> byte-identical manifest and README
        dist1 = tmp_path / "dist1"
        dist2 = tmp_path / "dist2"
        assert cli_main(["build", "--config", str(cfg), "--out", str(dist1), "--no-mrs", "--no-srs", "--repo", "u/r"]) == 0
        assert cli_main(["build", "--config", str(cfg), "--out", str(dist2), "--no-mrs", "--no-srs", "--repo", "u/r"]) == 0

        assert (dist1 / "manifest.json").read_bytes() == (dist2 / "manifest.json").read_bytes()
        assert (dist1 / "README.md").read_bytes() == (dist2 / "README.md").read_bytes()
        manifest_doc = json.loads((dist1 / "manifest.json").read_text(encoding="utf-8"))
        assert manifest_doc["repo"] == "u/r"
        assert manifest_doc["branch"] == "ruleset"
        assert manifest_doc["order"] == ["ai"]

        # Verify diff reports no changes between identical builds
        capsys.readouterr()
        assert cli_main(["diff", "--old", str(dist1), "--new", str(dist2), "--json"]) == 0
        diff_same = json.loads(capsys.readouterr().out)
        assert diff_same["changed_files"] == 0

        # 3. Modify include and verify diff reports changes
        (custom_dir / "ai_include.list").write_text(
            "DOMAIN-SUFFIX,anthropic.com\nDOMAIN-SUFFIX,claude.ai\n", encoding="utf-8"
        )
        dist3 = tmp_path / "dist3"
        assert cli_main(["build", "--config", str(cfg), "--out", str(dist3), "--no-mrs", "--no-srs", "--repo", "u/r"]) == 0
        capsys.readouterr()
        assert cli_main(["diff", "--old", str(dist1), "--new", str(dist3), "--json"]) == 0
        diff_changed = json.loads(capsys.readouterr().out)
        assert diff_changed["changed_files"] == 7  # surge, loon, egern, qx, shadowrocket, mihomo/ai.list, singbox/ai.json
