"""Network-free tests for the GitHub commit/issue scanners.

Only the pure item->results parsers are exercised; the HTTP search loops are
not called, so the suite stays offline.
"""

import asyncio

from scanners.base import auto_github_token, github_api_headers
from scanners.github_code import GitHubCodeScanner
from scanners.github_commits import GitHubCommitsScanner
from scanners.github_gist import GitHubGistScanner
from scanners.github_issues import GitHubIssuesScanner

VALID_KEY = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6.AbCdEfGhIjKlMnOp"


# --- shared helpers ----------------------------------------------------------


def test_github_api_headers_sets_auth_and_accept():
    headers = github_api_headers("tok123")
    assert headers["Authorization"] == "Bearer tok123"
    assert headers["Accept"] == "application/vnd.github+json"
    assert "User-Agent" in headers


def test_github_api_headers_without_token_has_no_auth():
    assert "Authorization" not in github_api_headers("")


def test_auto_github_token_is_callable_and_returns_str():
    # Should never raise even when gh is absent; just returns a string.
    assert isinstance(auto_github_token(_runner=lambda *a, **k: None), str)


# --- issues scanner ----------------------------------------------------------


def test_issue_repo_parsed_from_repository_url():
    assert GitHubIssuesScanner._repo_from_api_url("https://api.github.com/repos/octo/widget") == "octo/widget"
    assert GitHubIssuesScanner._repo_from_api_url("garbage") == ""


def test_issue_item_extracts_key_with_repo_and_url():
    scanner = GitHubIssuesScanner(token="t")
    item = {
        "title": "help with config",
        "body": f"my key is {VALID_KEY} please advise",
        "html_url": "https://github.com/octo/widget/issues/3",
        "repository_url": "https://api.github.com/repos/octo/widget",
    }
    results = scanner._keys_from_issue_item(item)
    assert len(results) == 1
    assert results[0]["key"] == VALID_KEY
    assert results[0]["repo"] == "octo/widget"
    assert results[0]["url"] == "https://github.com/octo/widget/issues/3"
    assert results[0]["source"] == "github_issues"


def test_issue_item_drops_placeholder_keys_and_handles_null_body():
    scanner = GitHubIssuesScanner(token="t")
    item = {"title": "example", "body": None, "repository_url": "", "html_url": ""}
    assert scanner._keys_from_issue_item(item) == []


# --- commits scanner ---------------------------------------------------------


def test_commit_extracts_key_from_patch_with_repo_and_file():
    scanner = GitHubCommitsScanner(token="t")
    item = {
        "commit": {"message": "add config"},
        "repository": {"full_name": "octo/widget"},
        "html_url": "https://github.com/octo/widget/commit/abc",
    }
    detail = {"files": [{"filename": ".env", "patch": f"+ZHIPU_API_KEY={VALID_KEY}"}]}
    results = scanner._keys_from_commit(item, detail)
    assert len(results) == 1
    assert results[0]["key"] == VALID_KEY
    assert results[0]["repo"] == "octo/widget"
    assert results[0]["file"] == ".env"
    assert results[0]["url"] == "https://github.com/octo/widget/commit/abc"
    assert results[0]["source"] == "github_commits"


def test_commit_attributes_each_key_to_its_own_file():
    scanner = GitHubCommitsScanner(token="t")
    key_a = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6.AbCdEfGhIjKlMnOp"
    key_b = "0f1e2d3c4b5a6978869504132201aabb.ZzYyXxWwVvUuTtSs"
    item = {
        "commit": {"message": "add configs"},
        "repository": {"full_name": "octo/widget"},
        "html_url": "https://github.com/octo/widget/commit/abc",
    }
    detail = {
        "files": [
            {"filename": "backend/.env", "patch": f"+ZHIPU_API_KEY={key_a}"},
            {"filename": "frontend/.env", "patch": f"+ZHIPU_API_KEY={key_b}"},
        ]
    }
    results = scanner._keys_from_commit(item, detail)
    by_key = {r["key"]: r["file"] for r in results}
    assert by_key == {key_a: "backend/.env", key_b: "frontend/.env"}


def test_commit_extracts_key_from_message_without_detail():
    scanner = GitHubCommitsScanner(token="t")
    item = {
        "commit": {"message": f"oops committed {VALID_KEY}"},
        "repository": {"full_name": "octo/widget"},
        "html_url": "https://github.com/octo/widget/commit/abc",
    }
    results = scanner._keys_from_commit(item, None)
    assert len(results) == 1
    assert results[0]["key"] == VALID_KEY
    assert results[0]["file"] == ""


def test_commit_handles_missing_fields():
    scanner = GitHubCommitsScanner(token="t")
    assert scanner._keys_from_commit({}, None) == []


def test_search_page_delegates_to_rl_get_items_with_endpoint(monkeypatch):
    captured = {}

    async def fake_rl_get_items(self, session, url):
        captured["url"] = url
        return [{"ok": True}]

    monkeypatch.setattr("scanners.base.BaseScanner._rl_get_items", fake_rl_get_items)

    for scanner, fragment in [
        (GitHubCodeScanner(), "/search/code?"),
        (GitHubCommitsScanner(), "/search/commits?"),
        (GitHubIssuesScanner(), "/search/issues?"),
    ]:
        items = asyncio.run(scanner._search_page(session=None, query="zhipu", page=1))
        assert items == [{"ok": True}]
        assert fragment in captured["url"]
        assert "q=zhipu" in captured["url"] and "page=1" in captured["url"]


def test_gist_source_name():
    assert GitHubGistScanner(token="t").source_name == "github_gist"
