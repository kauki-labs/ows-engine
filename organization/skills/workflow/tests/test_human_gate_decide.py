"""Acceptance and adversarial tests for `ows-engine decide`, `usr/bin/ssh-keygen` verification, and human-gate watchdog."""
import json
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))

import http_ingress  # noqa: E402
import org  # noqa: E402
import org_runtime as ort  # noqa: E402
import watchdog  # noqa: E402


def _gen_ed25519_keypair(tmp_path: Path):
    key = tmp_path / "owner_ed25519"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key), "-C", "owner@example.com"],
        check=True,
        capture_output=True,
    )
    pub = Path(str(key) + ".pub").read_text(encoding="utf-8").strip()
    return key, pub


@pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="ssh-keygen required")
def test_decide_signs_verifiable_event_to_stdout_and_inbox(tmp_path, capsys):
    """AT: `ows-engine decide` signs an org.owner-decided event verified by KeyRing + SshKeygenVerifier."""
    key, pub = _gen_ed25519_keypair(tmp_path)
    ring = ort.load_ring(f"owner {pub}\n", verifier=ort.SshKeygenVerifier(ssh_keygen=shutil.which("ssh-keygen")))

    rc = org.main([
        "decide",
        "--run", "run-abc-123",
        "--task", "approve-release",
        "--decision", "approve",
        "--note", "looks good",
        "--key", str(key),
    ])
    assert rc == 0
    event = json.loads(capsys.readouterr().out)
    assert event["type"] == "org.owner-decided"
    assert event["data"]["run"] == "run-abc-123"
    assert event["data"]["task"] == "approve-release"
    assert event["data"]["decision"] == "approve"
    assert event["data"]["note"] == "looks good"
    assert "BEGIN SSH SIGNATURE" in event["signature"]
    assert ring.verify(event, "owner") is True

    # Also test atomic mode-0600 --inbox delivery
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    rc2 = org.main([
        "decide",
        "--run", "run-abc-123",
        "--task", "approve-release",
        "--decision", "reject",
        "--key", str(key),
        "--inbox", str(inbox),
    ])
    assert rc2 == 0
    files = list(inbox.glob("*.json"))
    assert len(files) == 1
    assert (os.stat(files[0]).st_mode & 0o777) == 0o600
    stored = json.loads(files[0].read_text(encoding="utf-8"))
    assert stored["data"]["decision"] == "reject"
    assert ring.verify(stored, "owner") is True


@pytest.mark.skipif(
    shutil.which("ssh-keygen") is None or shutil.which("openssl") is None,
    reason="ssh-keygen and openssl required",
)
def test_decide_posts_signed_decision_over_https_to_http_ingress(tmp_path, monkeypatch, capsys):
    """AT: `ows-engine decide --url https://...` signs and POSTs to InboxHTTPServer /v1/decisions."""
    key, pub = _gen_ed25519_keypair(tmp_path)
    ring = ort.load_ring(f"owner {pub}\n", verifier=ort.SshKeygenVerifier(ssh_keygen=shutil.which("ssh-keygen")))

    cert = tmp_path / "srv.crt"
    srv_key = tmp_path / "srv.key"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-keyout", str(srv_key), "-out", str(cert), "-days", "1", "-nodes",
            "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    ready = threading.Event()
    ready.set()
    wake = threading.Event()
    srv = http_ingress.InboxHTTPServer(
        "127.0.0.1:0",
        inbox_dir=str(inbox),
        status_provider=lambda: {"pairs": []},
        auth_token="test-bearer-token-123",
        tls_cert=str(cert),
        tls_key=str(srv_key),
        ready_event=ready,
        wake_event=wake,
    )
    srv.start()
    try:
        port = srv.server_address[1]
        monkeypatch.setenv("ORG_INGEST_AUTH_TOKEN", "test-bearer-token-123")
        rc = org.main([
            "decide",
            "--run", "run-live-1",
            "--task", "gate-1",
            "--decision", "approve",
            "--key", str(key),
            "--url", f"https://127.0.0.1:{port}",
            "--ca", str(cert),
        ])
        assert rc == 0
        resp = json.loads(capsys.readouterr().out)
        assert resp["status"] == "queued"
        assert wake.is_set()
        files = list(inbox.glob("*.json"))
        assert len(files) == 1
        delivered = json.loads(files[0].read_text(encoding="utf-8"))
        assert delivered["data"]["run"] == "run-live-1"
        assert ring.verify(delivered, "owner") is True
    finally:
        srv.close()


@pytest.mark.parametrize(
    "extra_args",
    [
        ["--type", "org.work-item-ready"],
        ["--run", ""],
        ["--task", ""],
        ["--extra", "not-json"],
        ["--extra", '["a"]'],
        ["--extra", '{"run":"override"}'],
        ["--url", "http://example.com/v1/decisions"],
        ["--url", "https://example.com/api?token=leak"],
        ["--url", "https://user:pass@example.com"],
    ],
)
def test_decide_fails_closed_on_invalid_arguments(tmp_path, extra_args):
    """Adversarial: non-reserved types, empty fields, extra key collisions, and plaintext non-loopback URLs fail closed."""
    key = tmp_path / "dummy.key"
    key.write_text("dummy\n", encoding="utf-8")
    base = [
        "decide",
        "--run", "run-1",
        "--task", "gate",
        "--decision", "approve",
        "--key", str(key),
    ]
    # Replace matching flag if present in extra_args
    flag = extra_args[0]
    if flag in base:
        idx = base.index(flag)
        base[idx + 1] = extra_args[1]
        argv = base
    else:
        argv = base + extra_args
    rc = org.main(argv)
    assert rc == 2


def test_decide_fails_closed_when_url_has_no_auth_token(tmp_path, monkeypatch):
    """Adversarial: --url without token env var fails closed with exit 2."""
    key = tmp_path / "dummy.key"
    key.write_text("dummy\n", encoding="utf-8")
    monkeypatch.delenv("ORG_INGEST_AUTH_TOKEN", raising=False)
    rc = org.main([
        "decide",
        "--run", "run-1",
        "--task", "gate",
        "--decision", "approve",
        "--key", str(key),
        "--url", "https://engine.example.com",
    ])
    assert rc == 2


def test_watchdog_fires_immediate_human_gate_notification(tmp_path):
    """AT: STATE/waiting/<ledger>.json triggers an immediate human-gate escalation and suppresses stale-run."""
    state = tmp_path / "state"
    (state / "ledgers").mkdir(parents=True)
    (state / "waiting").mkdir(parents=True)
    ledger = state / "ledgers" / "abc.ledger"
    ledger.write_text("header\n", encoding="utf-8")
    (state / "dispatcher.json").write_text(
        json.dumps({"pairs": {"e1|wf": {"state": "starting", "ledger": "abc.ledger"}}, "starts": {}, "refusals": []}),
        encoding="utf-8",
    )
    now_ts = time.time()
    (state / "waiting" / "abc.ledger.json").write_text(
        json.dumps({"run": "run-gate-99", "ledger": "abc.ledger", "since": now_ts - 10}),
        encoding="utf-8",
    )
    captured = tmp_path / "captured.txt"
    notify_script = tmp_path / "notify.py"
    notify_script.write_text(
        f"import sys\nopen({str(captured)!r}, 'a').write(sys.stdin.read() + '\\n---\\n')\n",
        encoding="utf-8",
    )
    (state / "notify.json").write_text(
        json.dumps({"channels": [{"name": "cap", "type": "command", "argv": [sys.executable, str(notify_script)]}]}),
        encoding="utf-8",
    )

    rc = watchdog.main(["--state", str(state), "--stale-minutes", "0.001", "--once"], now=lambda: now_ts)
    assert rc == 0
    lines = [json.loads(ln) for ln in (state / "escalations.jsonl").read_text(encoding="utf-8").splitlines() if ln]
    kinds = [ln["kind"] for ln in lines]
    assert "human-gate" in kinds
    assert "stale-run" not in kinds
    assert lines[0]["reason"] == "human-gate"
    assert "run-gate-99" in captured.read_text(encoding="utf-8")


def test_inbox_waiting_marker_lifecycle(tmp_path):
    """AT: _Inbox(mode='decision') writes STATE/waiting/<ledger>.json on empty poll and clears on clear_waiting."""
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    waiting_dir = tmp_path / "state" / "waiting"
    key = b"k" * 32
    ledger_path = tmp_path / "state" / "ledgers" / "pair1.ledger"
    ledger_path.parent.mkdir(parents=True)
    led = ort.RunLedger(str(ledger_path), key)
    led.append("header", {"run_id": "run-wait-1", "workflow": "wf", "input": {}})

    ring = ort.KeyRing({}, verifier=ort.SshKeygenVerifier())
    feed = org._Inbox(str(inbox), "decision", ring, key, waiting_dir=str(waiting_dir))
    feed.bind(str(ledger_path))
    assert feed.poll() == []
    marker = waiting_dir / "pair1.ledger.json"
    assert marker.is_file()
    doc = json.loads(marker.read_text(encoding="utf-8"))
    assert doc["run"] == "run-wait-1"
    assert doc["ledger"] == "pair1.ledger"

    feed.clear_waiting()
    assert not marker.exists()

    # Regression: a fresh _Inbox instance (after crash/restart) clears a stale waiting marker on bind()
    marker.write_text(json.dumps({"run": "run-wait-1", "ledger": "pair1.ledger", "since": 1.0}), encoding="utf-8")
    restarted = org._Inbox(str(inbox), "decision", ring, key, waiting_dir=str(waiting_dir))
    restarted.bind(str(ledger_path))
    assert not marker.exists()
