"""GitHub Code Search scanner."""

from __future__ import annotations

import asyncio
import urllib.parse

import aiohttp

from .base import BaseScanner, auto_github_token, extract_keys, github_api_headers


class GitHubCodeScanner(BaseScanner):
    """Searches GitHub code search for Zhipu-format keys and scans raw file content."""

    BASE = "https://api.github.com"

    def __init__(self, token: str = "", pages: int = 2, per_page: int = 30, **kwargs):
        super().__init__(**kwargs)
        # Share token resolution + header construction with the other GitHub
        # scanners so GH_TOKEN / GITHUB_TOKEN env vars are honored consistently.
        self.token = token or auto_github_token()
        self.pages = pages
        self.per_page = per_page
        self._headers = github_api_headers(self.token)

    @property
    def source_name(self) -> str:
        """Stable identifier used to tag findings from this scanner."""
        return "github_code"

    async def search(self, query: str | None = None) -> list[dict]:
        """Run the code search for ``query`` across pages and return findings."""
        self.results = []
        if not query:
            return self.results

        sem = asyncio.Semaphore(self.concurrency)
        async with aiohttp.ClientSession(headers=self._headers) as session:
            for page in range(1, self.pages + 1):
                if self._should_stop():
                    break

                items = await self._search_page(session, query, page)
                if not items:
                    break

                await asyncio.gather(*(self._scan_item(session, sem, item) for item in items))

                if len(items) < self.per_page:
                    break

        return self.results

    async def _search_page(self, session: aiohttp.ClientSession, query: str, page: int) -> list[dict]:
        """Fetch one page of code-search results (rate-limit aware)."""
        params = urllib.parse.urlencode({"q": query, "per_page": self.per_page, "page": page})
        url = f"{self.BASE}/search/code?{params}"
        return await self._rl_get_items(session, url)

    async def _scan_item(self, session: aiohttp.ClientSession, sem: asyncio.Semaphore, item: dict):
        """Fetch and scan the raw content for a single code-search hit."""
        repo_info = item.get("repository") or {}
        repo = repo_info.get("full_name", "")
        branch = repo_info.get("default_branch", "main")
        path = item.get("path", "")
        html_url = item.get("html_url", "")

        raw_url = self._raw_url(repo, branch, path)
        if not raw_url:
            return

        async with sem:
            text = await self._fetch_raw(session, raw_url)
        if text is None:
            return
        for key in extract_keys(text, self.extra_bad):
            self._add_result(key, html_url, repo, path, self.source_name)

    async def _fetch_raw(self, session: aiohttp.ClientSession, raw_url: str) -> str | None:
        """GET raw file content, retrying on rate limits like ``_rl_get_items``.

        Returns the response body on success, or ``None`` if it could not be
        fetched. A 403/429 no longer aborts immediately: it waits (honoring the
        shared RateLimiter when present, otherwise backing off) and retries.
        """
        for attempt in range(3):
            if self._rate_limiter is not None:
                await self._rate_limiter.wait_if_blocked()
            try:
                async with session.get(raw_url, timeout=aiohttp.ClientTimeout(total=self.timeout)) as resp:
                    if self._rate_limiter is not None:
                        self._rate_limiter.note_response(resp.status, resp.headers)
                    if resp.status == 200:
                        return await resp.text(errors="replace")
                    if resp.status in {403, 429}:
                        if self._rate_limiter is not None:
                            await self._rate_limiter.wait_if_blocked()
                        else:
                            await asyncio.sleep(5 * (attempt + 1))
                        continue
                    return None
            except (asyncio.TimeoutError, aiohttp.ClientError):
                await asyncio.sleep(1 + attempt)
        return None

    @staticmethod
    def _raw_url(repo: str, branch: str, path: str) -> str:
        """Build a raw.githubusercontent.com URL, or ``""`` if any part is missing."""
        if not repo or not branch or not path:
            return ""
        encoded_path = "/".join(urllib.parse.quote(part) for part in path.split("/"))
        encoded_branch = urllib.parse.quote(branch, safe="")
        return f"https://raw.githubusercontent.com/{repo}/{encoded_branch}/{encoded_path}"
