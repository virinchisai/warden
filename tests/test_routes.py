"""Route table: GitHub REST method + path -> abstract action. Unknown -> None (deny)."""

import pytest

from warden.proxy import routes


def m(method, path, body=None):
    return routes.match(method, path, body or {})


@pytest.mark.parametrize(
    "method,path,action",
    [
        ("GET", "/repos/acme/api", "metadata:read"),
        ("GET", "/repos/acme/api/contents/src/app.py?ref=dev", "contents:read"),
        ("GET", "/repos/acme/api/branches/main", "contents:read"),
        ("GET", "/repos/acme/api/pulls", "pulls:read"),
        ("GET", "/repos/acme/api/pulls/7/files", "pulls:read"),
        ("POST", "/repos/acme/api/pulls", "pulls:create"),
        ("PATCH", "/repos/acme/api/pulls/7", "pulls:update"),
        ("PUT", "/repos/acme/api/pulls/7/merge", "pulls:merge"),
        ("POST", "/repos/acme/api/pulls/7/reviews", "pulls:comment"),
        ("POST", "/repos/acme/api/issues/7/comments", "issues:write"),
        ("PUT", "/repos/acme/api/contents/README.md", "contents:write"),
        ("POST", "/repos/acme/api/git/refs", "contents:write"),
        ("PATCH", "/repos/acme/api/git/refs/heads/feature/x", "contents:write"),
        ("POST", "/repos/acme/api/merges", "contents:write"),
        ("POST", "/repos/acme/api/git/blobs", "contents:objects"),
    ],
)
def test_known_routes(method, path, action):
    r = m(method, path)
    assert r is not None and r.action == action and r.repo == "acme/api"


@pytest.mark.parametrize(
    "method,path",
    [
        ("DELETE", "/repos/acme/api"),
        ("DELETE", "/repos/acme/api/git/refs/heads/main"),
        ("POST", "/graphql"),
        ("GET", "/user"),
        ("PUT", "/repos/acme/api/collaborators/eve"),
        ("PATCH", "/repos/acme/api"),
        ("GET", "/repos/acme"),
        ("GET", "http://evil.example/repos/acme/api"),
    ],
)
def test_unknown_routes_are_none(method, path):
    assert m(method, path) is None


@pytest.mark.parametrize(
    "path",
    [
        "/repos/acme/api/../other/pulls",
        "/repos/acme/../evil/api",
        "/repos/acme/api/contents/%2e%2e/x",
        "/repos/acme/api/contents/a%2Fb",
        "/repos/acme/api//pulls",
        "/repos/acme/api/contents/a\\b",
        "/repos/../api",
        "/repos/acme/./pulls",
    ],
)
def test_traversal_and_encoding_tricks_rejected(path):
    assert m("GET", path) is None


def test_pr_create_context_uses_body_base_and_normalises_ref():
    assert m("POST", "/repos/acme/api/pulls", {"base": "refs/heads/main"}).context == {"base": "main"}
    assert m("POST", "/repos/acme/api/pulls", {"base": "dev"}).context == {"base": "dev"}


def test_missing_or_bad_body_values_become_unknown():
    assert m("PUT", "/repos/acme/api/contents/x", {}).context == {"branch": None}
    assert m("PUT", "/repos/acme/api/contents/x", {"branch": 5}).context == {"branch": None}
    assert m("POST", "/repos/acme/api/git/refs", {"ref": "refs/tags/v1"}).context == {"branch": None}


def test_ref_contexts():
    assert m("POST", "/repos/acme/api/git/refs", {"ref": "refs/heads/feat"}).context == {"branch": "feat"}
    assert m("PATCH", "/repos/acme/api/git/refs/heads/main").context == {"branch": "main"}
    assert m("POST", "/repos/acme/api/merges", {"base": "main"}).context == {"branch": "main"}


def test_merge_route_carries_pr_number():
    r = m("PUT", "/repos/acme/api/pulls/42/merge")
    assert r.pr_number == 42 and r.context == {}


def test_actions_list_covers_table():
    assert {"pulls:create", "pulls:merge", "contents:read"} <= set(routes.ACTIONS)
