"""Proxy identity as a GitHub App: installation tokens, minted and refreshed on demand.

Agents never see these tokens. GitHub attributes the proxy's actions to the app
("<app-name>[bot]"), and the app's installation limits which repos it can touch.
"""

import json
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from warden.signer.github_app import github_app_jwt

from .server import _parse_upstream, _request

REFRESH_MARGIN_SECONDS = 300  # renew 5 minutes before GitHub's 1-hour expiry


# One concrete repository and only the GitHub permission for the current
# operation. Never exchange a JWT for the whole installation, even at startup.
PERMISSIONS = {
    "metadata:read": ("metadata", "read"),
    "contents:read": ("contents", "read"),
    "pulls:read": ("pull_requests", "read"),
    "issues:read": ("issues", "read"),
    "issues:write": ("issues", "write"),
    **{action: ("contents", "write") for action in
       ("contents:branch", "contents:tag", "contents:write", "contents:objects", "pulls:merge")},
    **{action: ("pull_requests", "write") for action in
       ("pulls:comment", "pulls:create", "pulls:review", "pulls:update")},
}
CACHE_LIMIT = 64


class GitHubAppToken:
    """Callable returning a valid installation token. Thread-safe."""

    def __init__(self, upstream: str, app_id: str, installation_id: str, private_key_path: Path,
                 clock: Callable[[], float] = time.time):
        self._u = _parse_upstream(upstream)
        self._app_id, self._installation_id = str(app_id), str(installation_id)
        self._key_path, self._clock = Path(private_key_path), clock
        if not self._key_path.is_file():
            raise ValueError(f"GitHub App private key not found: {self._key_path}")
        self._lock = threading.Lock()
        self._cache = OrderedDict()
        if not self._installation_id.isdecimal():
            raise ValueError("a numeric installation ID is required")
        github_app_jwt(self._key_path.read_bytes(), self._app_id, int(self._clock()))

    def __call__(self, repo: str, action: str) -> str:
        if (action not in PERMISSIONS or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo)
                or set(repo.split("/")) & {".", ".."}):
            raise ValueError("invalid GitHub App token scope")
        permission, level = PERMISSIONS[action]
        key = (repo.lower(), permission, level)
        with self._lock:
            if key in self._cache:
                token, expiry = self._cache.pop(key)
                if self._clock() < expiry - REFRESH_MARGIN_SECONDS:
                    self._cache[key] = token, expiry
                    return token
            token, expiry = self._mint(repo, {permission: level})
            self._cache[key] = token, expiry
            if len(self._cache) > CACHE_LIMIT:
                self._cache.popitem(last=False)
            return token

    def _mint(self, repo: str, permissions: dict) -> tuple[str, float]:
        jwt = github_app_jwt(self._key_path.read_bytes(), self._app_id, int(self._clock()))
        headers = {"Authorization": f"Bearer {jwt}", "Accept": "application/vnd.github+json",
                   "User-Agent": "warden-proxy", "X-GitHub-Api-Version": "2022-11-28"}
        headers["Content-Type"] = "application/json"
        payload = {"repositories": [repo.split("/")[1]], "permissions": permissions}
        status, _, body = _request(self._u, "POST", f"/app/installations/{self._installation_id}/access_tokens",
                                   headers, json.dumps(payload).encode())
        if status != 201:
            raise ValueError(f"GitHub App token exchange failed: HTTP {status}")
        try:
            data = json.loads(body)
            token = data["token"]
            expiry = datetime.fromisoformat(data["expires_at"].replace("Z", "+00:00"))
            names = [r["full_name"].lower() for r in data["repositories"]]
            granted = data["permissions"]
            # GitHub may add the installation's implicit metadata read grant.
            if (names != [repo.lower()] or granted not in (permissions, {"metadata": "read", **permissions})
                    or not isinstance(token, str) or not token or not token.isascii() or not token.isprintable()
                    or expiry.tzinfo is None or expiry.timestamp() <= self._clock()):
                raise ValueError
            return token, expiry.timestamp()
        except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
            raise ValueError("GitHub App returned an invalid or unexpected token scope") from None
