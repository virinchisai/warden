"""Agent-to-proxy transport. Only literal loopback and localhost may use HTTP."""

import http.client
import ipaddress
import ssl
from pathlib import Path


def loopback_host(host: str) -> str | None:
    # Never base the HTTP exception on a DNS answer or resolve localhost again.
    if host.lower() == "localhost":
        return "127.0.0.1"
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    return str(address) if address.is_loopback else None


def listener_host(host: str, tls_cert: Path | None, tls_key: Path | None) -> str:
    """Validate the bind address before the CLI contacts GitHub or the server opens a socket."""
    if tls_cert is not None or tls_key is not None:
        if tls_cert is None or tls_key is None:
            raise ValueError("proxy TLS requires both --tls-cert and --tls-key")
        return host
    local = loopback_host(host)
    if local is None:
        raise ValueError("non-loopback proxy requires HTTPS: set --tls-cert and --tls-key")
    return local


class ProxyEndpoint:
    """Use the same trust policy for agent calls and the doctor's connection check."""

    def __init__(self, host: str, port: int, *, tls: bool = False, ca_file: Path | None = None):
        if not host or "/" in host or "@" in host:
            raise ValueError("proxy host must be a hostname or IP address without a URL scheme")
        local = loopback_host(host)
        self.host, self.port = host, port
        self.context = None
        if local is None or tls or ca_file is not None:
            self.context = ssl.create_default_context(cafile=ca_file)
            self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        else:
            self.host = local

    def connection(self, timeout: float = 60) -> http.client.HTTPConnection:
        if self.context is not None:
            return http.client.HTTPSConnection(self.host, self.port, timeout=timeout, context=self.context)
        return http.client.HTTPConnection(self.host, self.port, timeout=timeout)
