"""Minimal, public GET response fields recorded from Warden's own repository."""

import json
from pathlib import Path

import pytest

from warden.proxy import server

FIXTURE = json.loads((Path(__file__).parent / "fixtures/github_rest.json").read_text())
REPO = "virinchisai/warden"


@pytest.mark.parametrize("bad", [False, True])
def test_github_rest_lookup_contract_and_token_scopes(monkeypatch, bad):
    seen = []

    def token(repo, action):
        seen.append((repo, action))
        return action

    def get(url, method, path, headers, body):
        assert method == "GET" and body is None and url.hostname == "api.github.com"
        assert headers["Authorization"] == "Bearer " + seen[-1][1]
        key = path.removeprefix(f"/repos/{REPO}/")
        return 200, [], json.dumps({} if bad else FIXTURE[key]).encode()

    monkeypatch.setattr(server, "_request", get)
    base = server.pr_base_lookup("https://api.github.com", token)
    head = server.source_lookup("https://api.github.com", token, "main")
    assert head(REPO) == (None if bad else FIXTURE["git/ref/heads/main"]["object"]["sha"])
    assert base(REPO, 2) == (None if bad else "main")
    assert seen == [(REPO, "contents:read"), (REPO, "pulls:read")]
