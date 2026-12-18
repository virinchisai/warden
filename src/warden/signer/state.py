"""Domain-separated authentication of local state snapshots."""

import hmac


def authenticate(key: bytes, name: str, content: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("invalid state authentication key")
    tag = hmac.new(key, b"warden-state-v1\0" + name.encode() + b"\0", "sha256")
    tag.update(content)
    return tag.digest()
