"""Exercise real TLS handshakes on loopback, without GitHub or persistent credentials."""

import http.client
import socket
import ssl
import threading
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from warden.mcp_server import WardenAgentClient
from warden.proxy.agent_api import AgentAPI
from warden.proxy.server import make_server
from warden.slips import agents
from warden.transport import ProxyEndpoint


@pytest.fixture(scope="module")
def tls_files(tmp_path_factory):
    root = tmp_path_factory.mktemp("tls")
    cert_file, key_file = root / "cert.pem", root / "key.pem"
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "warden.test")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("warden.test"), x509.DNSName("localhost")]), False)
        .sign(key, hashes.SHA256())
    )
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    return cert_file, key_file


@pytest.fixture
def remote(monkeypatch):
    # Only redirect DNS for the test host. The TLS client must still verify warden.test.
    resolve = socket.getaddrinfo

    def local(host, *args, **kwargs):
        return resolve("127.0.0.1" if host == "warden.test" else host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", local)
    return "warden.test"


@pytest.fixture
def https_proxy(tmp_path, tls_files):
    cert, key = tls_files
    token = agents.add_agent(tmp_path, "agent", 0)
    api = AgentAPI(tmp_path, tmp_path / "keys", tmp_path / "receipts.jsonl", "warden-proxy")
    server = make_server("127.0.0.1", 0, None, "https://api.github.com", None, agent_api=api,
                         tls_cert=cert, tls_key=key)
    with server:
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            yield server.server_port, token, cert
        finally:
            server.shutdown()
            thread.join()


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.0.2.1", "warden.test", "localhost.example"])
def test_proxy_refuses_remote_http_before_binding(host):
    with pytest.raises(ValueError, match="requires HTTPS"):
        make_server(host, 0, None, "https://api.github.com", None)


def test_partial_tls_config_never_starts_http(tls_files):
    cert, key = tls_files
    for option in ({"tls_cert": cert}, {"tls_key": key}):
        with pytest.raises(ValueError, match="both"):
            make_server("127.0.0.1", 0, None, "https://api.github.com", None, **option)


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "::1"])
def test_loopback_can_opt_into_tls(host):
    plain = ProxyEndpoint(host, 8787).connection()
    assert type(plain) is http.client.HTTPConnection
    assert plain.host in ("127.0.0.1", "::1")
    assert isinstance(ProxyEndpoint(host, 8787, tls=True).connection(), http.client.HTTPSConnection)


def test_remote_verifies_before_sending_token(https_proxy, remote):
    port, token, cert = https_proxy
    untrusted = WardenAgentClient(remote, port, token).slip_status()
    wrong_host = WardenAgentClient("127.0.0.1", port, token, ca_file=cert).slip_status()
    for result in (untrusted, wrong_host):
        assert "certificate verification failed" in result["error"]
        assert token not in result["error"]
    client = WardenAgentClient(remote, port, token, ca_file=cert)
    assert client.slip_status()["status"] == "none"
    assert client.request_slip(["acme/api"], "review")["status"] == "pending"


def test_plaintext_client_cannot_use_tls_listener(https_proxy):
    port, token, _ = https_proxy
    assert "error" in WardenAgentClient("127.0.0.1", port, token).slip_status()


def test_remote_never_retries_with_http(remote, monkeypatch):
    attempts = []

    def connect(conn):
        attempts.append(type(conn))
        raise ssl.SSLError("handshake failed")

    monkeypatch.setattr(http.client.HTTPConnection, "connect", connect)
    monkeypatch.setattr(http.client.HTTPSConnection, "connect", connect)
    result = WardenAgentClient(remote, 8787, "secret").github("GET", "/repos/acme/api")
    assert result["decision"] == "error"
    assert attempts == [http.client.HTTPSConnection]
