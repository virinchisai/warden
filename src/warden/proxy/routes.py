"""GitHub REST route table: (method, path) -> abstract action, repo and decision context.

Anything not listed here is denied by the enforcer. Context values the proxy cannot
determine are None, which deny rules treat as matching (fail closed).
"""

import re
from dataclasses import dataclass, field

_REPO_PATH = re.compile(r"/repos/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)(?P<rest>/.*)?")
# Dot segments, empty segments, backslashes and encoded '.', '/', '\' could make the
# upstream see a different path than the one we matched.
_UNSAFE = re.compile(r"(^|/)\.\.?(/|$)|//|\\|%2e|%2f|%5c", re.IGNORECASE)


@dataclass(frozen=True)
class RouteMatch:
    action: str
    repo: str  # "owner/name"
    context: dict = field(default_factory=dict)
    pr_number: int | None = None  # set for PR update and merge: the proxy serialises those per PR


def _branch(value) -> str | None:
    """Branch name from 'main' or 'refs/heads/main'. Other refs (tags) -> None."""
    if not isinstance(value, str) or not value:
        return None
    if value.startswith("refs/"):
        return value.removeprefix("refs/heads/") if value.startswith("refs/heads/") else None
    return value


def _none(m, body):
    return {}


def _body(ctx_key, body_key):
    return lambda m, body: {ctx_key: _branch(body.get(body_key))}


REVIEW_EVENTS = ("APPROVE", "REQUEST_CHANGES", "COMMENT")


def _review_event(m, body):
    """Upper-cased review event from a closed set; anything else (incl. missing) is unknown -> None."""
    event = body.get("event")
    event = event.strip().upper() if isinstance(event, str) else None
    return {"event": event if event in REVIEW_EVENTS else None}


def _path(ctx_key, group):
    return lambda m, body: {ctx_key: m[group]}


# (method, regex for the path after /repos/{owner}/{repo}, action, context function)
_ROUTES = [
    ("GET", r"", "metadata:read", _none),
    ("GET", r"/(branches|commits|contents|compare)(/.*)?", "contents:read", _none),
    ("GET", r"/git/(refs|ref|matching-refs|trees|blobs|commits)(/.*)?", "contents:read", _none),
    ("GET", r"/pulls(/\d+(/(files|commits|reviews|comments))?)?", "pulls:read", _none),
    ("GET", r"/issues(/\d+(/comments)?)?", "issues:read", _none),
    ("POST", r"/pulls", "pulls:create", _body("base", "base")),
    ("PATCH", r"/pulls/(?P<pr>\d+)", "pulls:update", _body("base", "base")),
    ("PUT", r"/pulls/(?P<pr>\d+)/merge", "pulls:merge", _none),  # base looked up upstream
    ("POST", r"/pulls/\d+/comments", "pulls:comment", _none),
    # A review can APPROVE or REQUEST_CHANGES, so it is not a comment. Deny e.g. 'pulls:review event=APPROVE'.
    ("POST", r"/pulls/\d+/reviews", "pulls:review", _review_event),
    ("POST", r"/issues", "issues:write", _none),
    ("PATCH", r"/issues/\d+", "issues:write", _none),
    ("POST", r"/issues/\d+/comments", "issues:write", _none),
    ("PUT", r"/contents/.+", "contents:write", _body("branch", "branch")),
    ("POST", r"/git/refs", "contents:write", _body("branch", "ref")),
    ("PATCH", r"/git/refs/heads/(?P<branch>.+)", "contents:write", _path("branch", "branch")),
    ("POST", r"/merges", "contents:write", _body("branch", "base")),
    ("POST", r"/git/(blobs|trees|commits)", "contents:objects", _none),  # moves no branch
]
_COMPILED = [(meth, re.compile(pat), action, ctx) for meth, pat, action, ctx in _ROUTES]

ACTIONS = sorted({action for _, _, action, _ in _ROUTES})


def match(method: str, path: str, body: dict) -> RouteMatch | None:
    """Map a request to an action. `body` is the parsed JSON body ({} if none or not an object)."""
    m = _REPO_PATH.fullmatch(path.split("?", 1)[0])
    if not m or m["owner"] in (".", "..") or m["repo"] in (".", ".."):
        return None
    rest = m["rest"] or ""
    if _UNSAFE.search(rest) or rest.endswith("/"):
        return None
    # Percent-encoding would let a captured value (e.g. a branch in the path) differ from what
    # GitHub decodes it to. Only file paths under /contents/ may need it; they never feed scope.
    if "%" in rest and not rest.startswith("/contents/"):
        return None
    for meth, pattern, action, ctx in _COMPILED:
        rm = pattern.fullmatch(rest) if meth == method else None
        if rm:
            pr = rm.groupdict().get("pr")
            return RouteMatch(action, f"{m['owner']}/{m['repo']}", ctx(rm, body), int(pr) if pr else None)
    return None
