import json

import pytest

from test_mcp import approve, stack  # noqa: F401
from warden.cli import main
from warden.receipts import ReceiptLog, read_receipts
from warden.receipts.evidence import build_bundle
from warden.slips import store


@pytest.mark.parametrize("state,status", [("http-error", 422), ("redirect", 302), ("timeout", 0), ("unknown", 0)])
def test_result_sealed_for_each_attempt(stack, monkeypatch, state, status, capsys):  # noqa: F811
    client, _, cfg_path, cfg, _ = stack
    approve(cfg_path, client.request_slip(["acme/api"], "review", preset="read")["request_id"])

    def upstream(*args):
        if not status:
            raise TimeoutError() if state == "timeout" else ConnectionResetError()
        return status, [("X-GitHub-Request-Id", "sample-id"), ("Set-Cookie", "private")], b'{"body":"secret"}'

    monkeypatch.setattr("warden.proxy.server._request", upstream)
    response = client.github("GET", "/repos/acme/api/pulls")
    assert response["status"] == (status or 502)
    if not status:
        assert response["decision"] == "error" and "before retrying" in response["reason"]
    decision, result = read_receipts(cfg.receipts_path)
    assert result.context["decision_hash"] == decision.hash and result.context["state"] == state
    assert result.context.get("http_status", 0) == status
    assert "secret" not in str(result) and "private" not in str(result)
    if status:
        assert result.context["github_request_id"] == "sample-id"
    assert client.receipts_verify()["ok"]
    capsys.readouterr()
    assert main(["--config", cfg_path, "receipts", "list", "--decision", "result", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["context"] == result.context


def test_failed_result_write_is_not_a_denial_or_a_retry(stack, monkeypatch):  # noqa: F811
    client, gh, cfg_path, cfg, _ = stack
    approve(cfg_path, client.request_slip(["acme/api"], "review", preset="read")["request_id"])
    original = ReceiptLog.append

    def fail_result(log, record):
        if record["decision"] == "result":
            raise OSError("disk full")
        return original(log, record)

    monkeypatch.setattr(ReceiptLog, "append", fail_result)
    result = client.github("GET", "/repos/acme/api/contents/README.md")
    assert result["decision"] == "error" and "before retrying" in result["reason"]
    assert client.github("GET", "/repos/acme/api/contents/README.md")["status"] == 503
    assert len(gh.calls) == 1
    bundle = build_bundle(cfg.data_dir, cfg.keys_dir, cfg.receipts_path, cfg.receipt_signer)
    assert bundle["summary"]["without_result"] == 1 and bundle["summary"]["upstream"] == {}


def test_revocation_during_decision_sync_blocks_forwarding(stack, monkeypatch):  # noqa: F811
    client, gh, cfg_path, cfg, _ = stack
    approve(cfg_path, client.request_slip(["acme/api"], "review", preset="read")["request_id"])
    original = ReceiptLog.append

    def revoke_after_decision(log, record):
        receipt = original(log, record)
        if receipt.decision == "allow":
            store.revoke(cfg.revocations, receipt.slip_id, "alice", "cancel", receipt.ts)
        return receipt

    monkeypatch.setattr(ReceiptLog, "append", revoke_after_decision)
    result = client.github("GET", "/repos/acme/api/contents/README.md")
    assert result["status"] == 403 and not gh.calls
    decision, outcome = read_receipts(cfg.receipts_path)
    assert outcome.context == {"state": "not-sent", "decision_hash": decision.hash}


@pytest.mark.parametrize("change", ["token", "approver"])
def test_authority_removed_during_sync_prevents_forward(stack, monkeypatch, change):  # noqa: F811
    from warden.slips import agents

    client, gh, cfg_path, cfg, _ = stack
    approve(cfg_path, client.request_slip(["acme/api"], "review", preset="read")["request_id"])
    original = ReceiptLog.append

    def rotate(log, record):
        receipt = original(log, record)
        if receipt.decision == "allow":
            if change == "token":
                agents.add_agent(cfg.data_dir, receipt.agent_id, receipt.ts, rotate=True)
            else:
                key = store.find_signing_key(cfg.keys_dir, "alice@example.com", cfg.algorithm)
                (cfg.keys_dir / f"{key.kid}.pub.json").unlink()
        return receipt

    monkeypatch.setattr(ReceiptLog, "append", rotate)
    response = client.github("GET", "/repos/acme/api/contents/README.md")
    assert response["status"] == 403 and not gh.calls
    assert read_receipts(cfg.receipts_path)[-1].context["state"] == "not-sent"
