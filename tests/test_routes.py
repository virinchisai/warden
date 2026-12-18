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
        ("POST", "/repos/acme/api/pulls/7/comments", "pulls:comment"),
        ("POST", "/repos/acme/api/pulls/7/reviews", "pulls:review"),
        ("POST", "/repos/acme/api/issues/7/comments", "issues:write"),
        ("PUT", "/repos/acme/api/contents/README.md", "contents:write"),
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
        "/repos/acme/api/pulls/",
    ],
)
def test_traversal_and_encoding_tricks_rejected(path):
    assert m("GET", path) is None


def test_pr_create_context_uses_body_base_and_normalises_ref():
    assert m("POST", "/repos/acme/api/pulls", {"base": "refs/heads/main"}).context == {"base": "main", "head": None}
    assert m("POST", "/repos/acme/api/pulls", {"base": "dev"}).context == {"base": "dev", "head": None}


def test_missing_or_bad_body_values_become_unknown():
    assert m("PUT", "/repos/acme/api/contents/x", {}).context == {"branch": None, "path": "x"}
    assert m("PUT", "/repos/acme/api/contents/x", {"branch": 5}).context == {"branch": None, "path": "x"}
    assert m("POST", "/repos/acme/api/git/refs", {"ref": "refs/tags/v1"}).action == "contents:tag"


def test_ref_contexts():
    assert m("POST", "/repos/acme/api/git/refs", {"ref": "refs/heads/feat"}).context == {"branch": "feat"}
    assert m("PATCH", "/repos/acme/api/git/refs/heads/main").context == {"branch": "main"}
    assert m("POST", "/repos/acme/api/merges", {"base": "main"}).context == {"branch": "main"}


def test_merge_route_carries_pr_number():
    r = m("PUT", "/repos/acme/api/pulls/42/merge")
    assert r.pr_number == 42 and r.context == {}


def test_actions_list_covers_table():
    assert {"pulls:create", "pulls:merge", "contents:read"} <= set(routes.ACTIONS)


@pytest.mark.parametrize(
    "method,path",
    [
        ("PATCH", "/repos/acme/api/git/refs/heads/%6Dain"),  # 'main' encoded: must not dodge branch=main
        ("PATCH", "/repos/acme/api/git/refs/heads/main/"),
        ("GET", "/repos/acme/api/branches/%6Dain"),
        ("PUT", "/repos/acme/api/pull%73/1/merge"),
    ],
)
def test_percent_encoding_outside_contents_rejected(method, path):
    assert m(method, path) is None


def test_percent_encoding_allowed_in_contents_file_path():
    r = m("PUT", "/repos/acme/api/contents/docs/my%20file.md", {"branch": "main"})
    assert r.action == "contents:write" and r.context == {"branch": "main", "path": "docs/my file.md"}


def test_review_event_is_context_and_unknown_when_missing():
    assert m("POST", "/repos/acme/api/pulls/7/reviews", {"event": "APPROVE"}).context == {"event": "APPROVE"}
    assert m("POST", "/repos/acme/api/pulls/7/reviews", {}).context == {"event": None}
    for odd in ("approve", " Approve "):
        assert m("POST", "/repos/acme/api/pulls/7/reviews", {"event": odd}).context == {"event": "APPROVE"}
    for unknown in ("APPROVED", "", 1, ["APPROVE"]):
        assert m("POST", "/repos/acme/api/pulls/7/reviews", {"event": unknown}).context == {"event": None}


def test_pr_update_and_merge_carry_pr_number_for_locking():
    assert m("PATCH", "/repos/acme/api/pulls/7", {"base": "main"}).pr_number == 7
    assert m("PUT", "/repos/acme/api/pulls/7/merge").pr_number == 7
