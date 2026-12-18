"""The proxy must understand every changed path before it permits publication."""

import json
from itertools import product
from urllib.parse import quote

import pytest

from test_mcp import REPO, approve, stack  # noqa: F401
from warden.proxy import routes
from warden.slips import Rule, build_scope

FIX = build_scope([REPO], "fix")


def route(method, endpoint, **body):
    return routes.match(method, f"/repos/{REPO}/{endpoint}", body)


def check(r):
    return FIX.check(r.repo, r.action, r.context)


def test_all_encodings_of_workflow_directory_blocked():
    for letters in product(*[(c, quote(c).replace(c, f"%{ord(c):02X}"), c.upper()) for c in "github"]):
        name = "." + "".join(letters) + "/workflows/ci.yml"
        assert check(route("PUT", "contents/" + name, branch="warden/test")).tripwire


@pytest.mark.parametrize("path", [".github", ".GitHub/ci", "%252egithub/x", "src/%", "%FF", "a/%00b"])
def test_unknown_or_protected_paths_revoke(path):
    assert check(route("PUT", "contents/" + path, branch="warden/test")).tripwire


def blob(path):
    return {"path": path, "type": "blob", "mode": "100644", "content": "hello"}


@pytest.mark.parametrize("entry", [None, 1, {}, blob("../x"), blob("x//a"), blob(None),
                                   blob(".github/actions/a"), {"type": "tree", "path": "src"},
                                   {**blob("link"), "mode": "120000"}])
def test_whole_tree_is_blocked_for_one_unknown_or_unsafe_entry(entry):
    assert check(route("POST", "git/trees", tree=[blob("src/x"), entry])).tripwire


def test_tree_globs_check_every_path():
    r = route("POST", "git/trees", tree=[blob("src/a"), blob("docs/b")])
    assert check(r).allowed
    assert Rule(r.action, {"path": "!src/**"}).matches(r.action, r.context)
    assert not Rule(r.action, {"path": "private/**"}).matches(r.action, r.context)


def test_tag_denied_without_tripwire_and_opaque_mutations_denied():
    tag = route("POST", "git/refs", ref="refs/tags/v1")
    assert tag.action == "contents:tag" and not check(tag).allowed and not check(tag).tripwire
    assert check(route("POST", "git/refs", ref="refs/heads/main")).tripwire
    assert check(route("PATCH", "git/refs/heads/warden/fix")).tripwire
    assert check(route("POST", "merges", base="warden/fix")).tripwire
    assert check(route("POST", "git/commits")).tripwire
    assert check(route("POST", "git/trees", tree=[])).tripwire
    assert check(route("POST", "pulls", head="other:warden/fix", base="main")).tripwire


def test_protected_write_revokes_and_never_reaches_github(stack):  # noqa: F811
    client, gh, path, *_ = stack
    approve(path, client.request_slip([REPO], "fix", preset="fix")["request_id"])
    r = client.github("PUT", f"/repos/{REPO}/contents/.github/workflows/test.yml", {"branch": "warden/x"})
    assert r["status"] == 403 and client.slip_status()["status"] == "none"
    assert not gh.calls


def test_arbitrary_commit_cannot_seed_a_branch(stack):  # noqa: F811
    client, gh, path, *_ = stack
    approve(path, client.request_slip([REPO], "fix", preset="fix")["request_id"])
    r = client.github("POST", f"/repos/{REPO}/git/refs", {"ref": "refs/heads/warden/x", "sha": "a" * 40})
    assert r["status"] == 403 and r["rule"] == "branch-source"
    assert [c["method"] for c in gh.calls] == ["GET"]


def test_ambiguous_json_and_routes_are_rejected():
    from warden.proxy.enforce import _json_object

    assert _json_object(b'{"branch":"main","branch":"warden/a"}') is None
    assert _json_object(b'{"branch":"main","Branch":"warden/a"}') is None
    assert _json_object(json.dumps({"branch": "warden/a"}).encode()) == {"branch": "warden/a"}
    assert route("PUT", "contents/file?branch=main") is None
    assert route("PUT", "pulls/" + "1" * 5000 + "/merge") is None


def test_generated_route_inputs_never_escape_their_repository_or_branch():
    """Deterministic grammar-based fuzzing of delimiters, paths and malformed bodies."""
    import random

    rng = random.Random(0x57415244)
    fragments = [".", "..", "", "src", ".github", "%2f", "%00", "%25", "%5C", "%2e", "?", "#", "\\",
                 "\x00", "%C3%A9", "main", "warden/fix", " ", "A" * 500]
    for _ in range(3000):
        file = "/".join(rng.choices(fragments, k=rng.randint(1, 6)))
        branch = rng.choice([None, False, [], {}, 0, "main", "warden/set", "refs/heads/warden/set"])
        request = route("PUT", "contents/" + file, branch=branch)
        if request is None:
            continue
        assert request.repo == REPO and request.action == "contents:write"
        if check(request).allowed:
            path = request.context["path"]
            assert branch == "warden/set"
            assert not set(path.split("/")).intersection(("", ".", ".."))
            assert path.split("/")[0].casefold() != ".github"
