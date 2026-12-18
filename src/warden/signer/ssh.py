"""Off-host approval signatures using OpenSSH and optionally a FIDO security key."""

import base64
import subprocess
import tempfile
from functools import lru_cache
from pathlib import Path

ALG = "openssh"
NAMESPACE = "warden-slip-v1"
HARDWARE_TYPES = {"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"}
SOFTWARE_TYPES = {"ssh-ed25519", "ecdsa-sha2-nistp256"}


@lru_cache(maxsize=64)
def public_key(raw: bytes, hardware: bool = False) -> bytes:
    """Reduce a single public key line to type and base64 material, without options."""
    fields = raw.strip().split(maxsplit=2)
    if len(fields) < 2 or b"\n" in raw.strip():
        raise ValueError("expected one OpenSSH public key")
    name, material = fields[:2]
    types = HARDWARE_TYPES if hardware else HARDWARE_TYPES | SOFTWARE_TYPES
    if name.decode("ascii") not in types:
        raise ValueError("unsupported approval key type or security key required")
    blob = base64.b64decode(material, validate=True)
    if blob[:4] != len(name).to_bytes(4) or blob[4:4 + len(name)] != name:
        raise ValueError("invalid approval key")
    key = name + b" " + material
    try:
        subprocess.run(["ssh-keygen", "-l", "-f", "-"], input=key + b"\n", capture_output=True, check=True, timeout=5)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("cannot validate approval key with ssh-keygen") from exc
    return key


def sign(key_path: Path, message: bytes) -> bytes:
    try:
        result = subprocess.run(["ssh-keygen", "-Y", "sign", "-n", NAMESPACE, "-f", str(key_path.resolve())],
                                input=message, stdout=subprocess.PIPE, timeout=120, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("OpenSSH approval signing failed") from exc
    return result.stdout


@lru_cache(maxsize=128)
def verify(pub: bytes, message: bytes, signature: bytes) -> bool:
    """Cache only a cryptographic check. Time, policy and revocation are checked on every use."""
    try:
        clean = public_key(pub)
        opts = b"verify-required " if clean.split()[0].decode() in HARDWARE_TYPES else b""
        with tempfile.TemporaryDirectory() as temp:
            allowed, sig = Path(temp) / "signers", Path(temp) / "signature"
            allowed.write_bytes(b"approver " + opts + clean + b"\n")
            sig.write_bytes(signature)
            result = subprocess.run(
                ["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", "approver", "-n", NAMESPACE, "-s", str(sig)],
                input=message, capture_output=True, timeout=5)
            return result.returncode == 0
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
