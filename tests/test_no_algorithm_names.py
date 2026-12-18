"""Design rule: no code outside src/warden/signer/ names a crypto algorithm."""

import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "warden"
PATTERN = re.compile(
    r"\b(ed25519|ed448|sha-?\d+|sha3\w*|hashlib|hmac|rsa|ecdsa|dsa|ml-?dsa|dilithium|falcon|sphincs|blake\w*|md5|cryptography)\b",
    re.IGNORECASE,
)


def test_only_signer_names_algorithms():
    hits = [
        f"{path.relative_to(SRC)}:{n}: {line.strip()}"
        for path in SRC.rglob("*.py")
        if "signer" not in path.relative_to(SRC).parts
        for n, line in enumerate(path.read_text().splitlines(), 1)
        if PATTERN.search(line)
    ]
    assert not hits, "algorithm named outside signer/:\n" + "\n".join(hits)
