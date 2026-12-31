"""HTTP fetcher with retries, timeouts, local caching, and HTML pollution detection."""

from __future__ import annotations

import hashlib
import logging
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

logger = logging.getLogger(__name__)


class FetchError(RuntimeError):
    """Raised when an upstream ruleset source fails to download or fails validation."""


_HTML_PREFIXES = (
    "<!doctype html",
    "<html",
    "<?xml",
    "<head",
    "<body",
)


def check_content_pollution(text: str, source: str, content_type: str = "") -> None:
    """Reject empty responses or HTML/XML error pages pretending to be rulesets."""
    ct_lower = content_type.lower()
    if "text/html" in ct_lower or "application/xhtml" in ct_lower:
        raise FetchError(f"HTML content-type ({content_type!r}) returned from {source}")

    stripped = text.strip()
    if not stripped:
        raise FetchError(f"Empty response body returned from {source}")

    head = stripped[:512].lower()
    for prefix in _HTML_PREFIXES:
        if head.startswith(prefix):
            raise FetchError(f"HTML/XML pollution detected in response from {source}")

    if "<html" in head and ("<title" in head or "<body" in head):
        raise FetchError(f"HTML page detected in response from {source}")


class Fetcher:
    """Fetches upstream rule files with retry, local cache, and pollution checks."""

    def __init__(
        self,
        timeout: float = 20.0,
        retries: int = 3,
        backoff: float = 1.5,
        cache_dir: Path | None = None,
        cache_ttl: int = 3600,
        user_agent: str = "OmniRules/1.0 (+https://github.com/0nevps/OmniRules)",
    ) -> None:
        self.timeout = timeout
        self.retries = max(1, retries)
        self.backoff = backoff
        self.cache_dir = cache_dir
        self.cache_ttl = cache_ttl
        self.user_agent = user_agent
        self._memory_cache: dict[str, str] = {}

    def _cache_path(self, url: str) -> Path | None:
        if self.cache_dir is None:
            return None
        digest = hashlib.sha256(url.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{digest}.cache"

    def _read_disk_cache(self, url: str) -> str | None:
        path = self._cache_path(url)
        if path is None or not path.is_file():
            return None
        if self.cache_ttl > 0:
            age = time.time() - path.stat().st_mtime
            if age > self.cache_ttl:
                return None
        text = path.read_text(encoding="utf-8-sig")
        check_content_pollution(text, url)
        logger.debug("Cache hit for %s (%s)", url, path)
        return text

    def _write_disk_cache(self, url: str, text: str) -> None:
        path = self._cache_path(url)
        if path is None:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def _fetch_file_url(self, url: str) -> str:
        parsed = urllib.parse.urlparse(url)
        file_path = Path(urllib.request.url2pathname(parsed.path))
        if not file_path.is_file():
            raise FetchError(f"Local source file not found: {file_path}")
        text = file_path.read_text(encoding="utf-8-sig")
        check_content_pollution(text, url)
        return text

    def fetch(self, url: str) -> str:
        """Fetch text content from URL with memory/disk cache and retry logic."""
        if url in self._memory_cache:
            return self._memory_cache[url]

        if url.startswith("file://"):
            text = self._fetch_file_url(url)
            self._memory_cache[url] = text
            return text

        cached = self._read_disk_cache(url)
        if cached is not None:
            self._memory_cache[url] = cached
            return cached

        last_err: Exception | None = None
        for attempt in range(1, self.retries + 1):
            try:
                req = urllib.request.Request(
                    url,
                    headers={
                        "User-Agent": self.user_agent,
                        "Accept": "text/plain, text/yaml, application/x-yaml, */*",
                    },
                )
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    status = getattr(resp, "status", None)
                    if status is None:
                        status = resp.getcode()
                    if status != 200:
                        raise FetchError(f"HTTP {status} returned from {url}")
                    content_type = resp.headers.get("Content-Type", "")
                    raw_bytes = resp.read()

                text = raw_bytes.decode("utf-8-sig", errors="replace")
                check_content_pollution(text, url, content_type=content_type)
                self._write_disk_cache(url, text)
                self._memory_cache[url] = text
                return text
            except FetchError as exc:
                # Non-200 or pollution errors: retry only if transient server error, else fail fast
                last_err = exc
                logger.warning("Attempt %d/%d failed for %s: %s", attempt, self.retries, url, exc)
                if "pollution" in str(exc).lower() or "html" in str(exc).lower():
                    break
            except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError) as exc:
                last_err = exc
                logger.warning("Attempt %d/%d failed for %s: %s", attempt, self.retries, url, exc)
                if isinstance(exc, urllib.error.HTTPError) and exc.code in (400, 401, 403, 404, 410):
                    break

            if attempt < self.retries:
                sleep_sec = self.backoff ** (attempt - 1)
                time.sleep(sleep_sec)

        raise FetchError(f"Failed to fetch {url}: {last_err}") from last_err
