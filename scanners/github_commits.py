"""GitHub commit-search scanner.

Scans commit messages and, for each hit, the commit's file patches — the classic
"committed .env then deleted it" leak that code search no longer surfaces. Every
hit is repo-bound, so findings are disclosable via an issue on the same repo.
"""

from __future__ import annotations

import asyncio
import urllib.parse

import aiohttp

from .base import BaseScanner, auto_github_token, github_api_headers


class GitHubCommitsScanner(BaseScanner):
    BASE = "https://api.github.com"

    def __init__(self, token: str = "", pages: int = 2, per_page: int = 30, **kwargs):
        super().__init__(**kwargs)
        self.token = token or auto_github_token()
        self.pages = pages
        self.per_page = per_page
        self._headers = github_api_headers(self.token)

    @property
    def source_name(self) -> str:
        return "github_commits"

    def _keys_from_commit(self, item: dict, detail: dict | None = None) -> list[dict]:
        """Extract keys from a commit, attributing each to the file it came from.

        The commit message is scanned with no file attribution; each changed
        file's patch is scanned separately so a key is stamped with the filename
        that actually contains it (not the first file in a multi-file commit). A
        key found in more than one segment keeps a real filename over the empty
        message attribution.
        """
        repo = (item.get("repository") or {}).get("full_name", "")
        url = item.get("html_url", "")

        segments: list[tuple[str, str]] = [("", (item.get("commit") or {}).get("message") or "")]
        if detail:
            for changed in detail.get("files", []) or []:
                segments.append((changed.get("filename", "") or "", changed.get("patch", "") or ""))

        key_to_file: dict[str, str] = {}
        for filename, text in segments:
            for key in self.extract_local(text):
                # First occurrence wins, but prefer a concrete filename over the
                # message segment's empty attribution.
                if key not in key_to_file or (not key_to_file[key] and filename):
                    key_to_file[key] = filename

        return [
            {"key": key, "source": self.source_name, "repo": repo, "file": filename, "url": url}
            for key, filename in key_to_file.items()
        ]

    async def search(self, query: str | None = None) -> list[dict]:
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
                await asyncio.gather(*(self._scan_commit(session, sem, item) for item in items))
                if len(items) < self.per_page:
                    break
        return self.results

    async def _search_page(self, session: aiohttp.ClientSession, query: str, page: int) -> list[dict]:
        params = urllib.parse.urlencode({"q": query, "per_page": self.per_page, "page": page})
        url = f"{self.BASE}/search/commits?{params}"
        return await self._rl_get_items(session, url)

    async def _scan_commit(self, session: aiohttp.ClientSession, sem: asyncio.Semaphore, item: dict):
        async with sem:
            detail = await self._fetch_detail(session, item)
            self.results.extend(self._keys_from_commit(item, detail))

    async def _fetch_detail(self, session: aiohttp.ClientSession, item: dict) -> dict | None:
        """Fetch a commit's file patches, retrying on rate limits.

        Mirrors the ``_search_page`` / ``_rl_get_items`` retry pattern: a 403/429
        waits (honoring the shared RateLimiter when present, otherwise backing
        off) and retries instead of dropping the commit's patches immediately.
        """
        repo = (item.get("repository") or {}).get("full_name", "")
        sha = item.get("sha", "")
        if not repo or not sha:
            return None
        url = f"{self.BASE}/repos/{repo}/commits/{sha}"
        for attempt in range(3):
            if self._rate_limiter is not None:
                await self._rate_limiter.wait_if_blocked()
            try:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=self.timeout)) as resp:
                    if self._rate_limiter is not None:
                        self._rate_limiter.note_response(resp.status, resp.headers)
                    if resp.status == 200:
                        return await resp.json()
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
