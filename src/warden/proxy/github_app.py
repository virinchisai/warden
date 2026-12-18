"""Proxy identity as a GitHub App: installation tokens, minted and refreshed on demand.

Agents never see these tokens. GitHub attributes the proxy's actions to the app
("<app-name>[bot]"), and the app's installation limits which repos it can touch.
"""

import json
import threading
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from warden.signer.github_app import github_app_jwt

from .server import _parse_upstream, _request

REFRESH_MARGIN_SECONDS = 300  # renew 5 minutes before GitHub's 1-hour expiry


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
        self._token, self._expires_at = "", 0.0

    def __call__(self) -> str:
        with self._lock:
            if not self._token or self._clock() >= self._expires_at - REFRESH_MARGIN_SECONDS:
                self._token, self._expires_at = self._mint()
            return self._token

    def _mint(self) -> tuple[str, float]:
        jwt = github_app_jwt(self._key_path.read_bytes(), self._app_id, int(self._clock()))
        headers = {"Authorization": f"Bearer {jwt}", "Accept": "application/vnd.github+json",
                   "User-Agent": "warden-proxy", "X-GitHub-Api-Version": "2022-11-28"}
        status, _, body = _request(self._u, "POST", f"/app/installations/{self._installation_id}/access_tokens", headers, None)
        if status != 201:
            raise ValueError(f"GitHub App token exchange failed: HTTP {status} {body[:200]!r}")
        data = json.loads(body)
        expires = datetime.fromisoformat(data["expires_at"].replace("Z", "+00:00")).timestamp()
        return data["token"], expires
