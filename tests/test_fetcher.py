"""Tests for HTTP fetcher anti-pollution checks, file:// sources, and caching."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.fetcher import FetchError, Fetcher, check_content_pollution


class TestPollutionDetection:
    @pytest.mark.parametrize(
        "body",
        [
            "",
            "   \n\t  ",
            "<!DOCTYPE html><html><body>404</body></html>",
            "<html><head><title>Error</title></head></html>",
            "<?xml version='1.0'?><Error><Code>AccessDenied</Code></Error>",
        ],
    )
    def test_rejects_empty_and_html_xml(self, body: str) -> None:
        with pytest.raises(FetchError):
            check_content_pollution(body, "https://example.com/rules.list")

    def test_rejects_html_content_type(self) -> None:
        with pytest.raises(FetchError):
            check_content_pollution(
                "DOMAIN,example.com\n",
                "https://example.com/rules.list",
                content_type="text/html; charset=utf-8",
            )

    def test_accepts_valid_rules(self) -> None:
        check_content_pollution("DOMAIN-SUFFIX,openai.com\n", "https://example.com/ai.list")


class TestFetcherLocalAndCache:
    def test_file_url_fetch(self, tmp_path: Path) -> None:
        src = tmp_path / "upstream.list"
        src.write_text("+.openai.com\n", encoding="utf-8")
        fetcher = Fetcher()
        assert fetcher.fetch(src.as_uri()) == "+.openai.com\n"

    def test_disk_cache_hit(self, tmp_path: Path) -> None:
        cache_dir = tmp_path / "cache"
        url = "https://example.invalid/rules.list"
        fetcher = Fetcher(cache_dir=cache_dir, cache_ttl=3600)
        # Seed disk cache directly and confirm fetch returns cached content without network
        fetcher._write_disk_cache(url, "DOMAIN-SUFFIX,cached.example\n")
        fetcher2 = Fetcher(cache_dir=cache_dir, cache_ttl=3600)
        assert fetcher2.fetch(url) == "DOMAIN-SUFFIX,cached.example\n"
