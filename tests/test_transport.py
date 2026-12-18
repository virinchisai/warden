"""Exercise real TLS handshakes on loopback, without GitHub or persistent credentials."""

import asyncio
import http.client
import json
import os
import socket
import ssl
import sys
import threading
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from mcp import Client, StdioServerParameters

from warden import config
from warden.cli import build_proxy, main
from warden.doctor import TOKEN_VARS
from warden.mcp_server import WardenAgentClient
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
    cfg_path = tmp_path / "proxy.toml"
    cfg_path.write_text(
        f'[paths]\nkeys_dir = "{tmp_path / "keys"}"\ndata_dir = "{tmp_path / "data"}"\n'
        f'[proxy]\nport = 0\ntls_cert = "{cert}"\ntls_key = "{key}"\n'
    )
    assert main(["--config", str(cfg_path), "key", "new", "--owner", "warden-proxy"]) == 0
    cfg = config.load(str(cfg_path))
    token = agents.add_agent(cfg.data_dir, "agent", 0)
    server, log = build_proxy(cfg, token=None, quiet=True)
    with server:
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            yield server.server_port, token, cert
        finally:
            server.shutdown()
            thread.join()
            log.close()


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
    assert client.github("GET", "/repos/acme/api")["rule"] == "no-slip"
    assert client.receipts_verify()["count"] == 1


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


def test_cli_rejects_insecure_bind_and_invalid_paths(tmp_path, capsys):
    cfg = tmp_path / "warden.toml"
    cfg.write_text("")
    args = ["--config", str(cfg), "proxy", "--host", "0.0.0.0"]
    assert main(args) == 2
    assert "requires HTTPS" in capsys.readouterr().err
    assert main([*args, "--tls-cert", "missing.pem"]) == 2
    assert "both" in capsys.readouterr().err
    cfg.write_text("[proxy]\nca_file = false\n")
    assert main(["--config", str(cfg), "doctor", "--offline"]) == 2
    assert "proxy.ca_file" in capsys.readouterr().err


def test_doctor_checks_same_certificate_without_token(https_proxy, remote, monkeypatch, tmp_path, capsys):
    port, _, cert = https_proxy
    for var in (*TOKEN_VARS, "WARDEN_AGENT_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PATH", "")
    connect = socket.create_connection

    def local_only(address, *args, **kwargs):
        if address[0] == "api.github.com":
            raise OSError("egress blocked")
        return connect(address, *args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", local_only)
    cfg = tmp_path / "agent.toml"
    cfg.write_text(f'[proxy]\nhost = "{remote}"\nport = {port}\nca_file = "{cert}"\n')
    args = ["--config", str(cfg), "doctor", "--no-default-paths"]
    assert main(args) == 0
    assert "proxy TLS: verified warden.test" in capsys.readouterr().out
    assert main([*args, "--proxy-host", "127.0.0.1"]) == 1
    assert "FAIL  proxy TLS" in capsys.readouterr().out
    assert main([*args, "--ca-file", "missing-ca.pem", "--offline"]) == 0
    assert "proxy TLS" not in capsys.readouterr().out


def test_mcp_stdio_with_private_trust_bundle(https_proxy, tmp_path):
    port, token, cert = https_proxy
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "warden.cli", "mcp", "--proxy-host", "localhost", "--proxy-port", str(port),
              "--ca-file", str(cert)],
        env={"PATH": os.environ["PATH"], "HOME": str(tmp_path), "WARDEN_AGENT_TOKEN": token},
        cwd=str(tmp_path),
    )

    async def status():
        async with Client(params) as client:
            result = await client.call_tool("slip_status", {})
            return json.loads(result.content[0].text)

    assert asyncio.run(status())["status"] == "none"
