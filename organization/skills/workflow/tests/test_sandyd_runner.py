"""Acceptance and adversarial tests for the remote sandyd pinned-mTLS microVM runner."""
import base64
import hashlib
import http.server
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import threading
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))

import agent_run as ar  # noqa: E402
from op_conformance import PortError  # noqa: E402

VALID_PIN = "a" * 64


def _make_keypair_files(tmp_path: Path, key_mode: int = 0o600):
    cert = tmp_path / "client.crt"
    key = tmp_path / "client.key"
    cert.write_text("DUMMY CERT\n", encoding="utf-8")
    key.write_text("DUMMY KEY\n", encoding="utf-8")
    os.chmod(cert, 0o644)
    os.chmod(key, key_mode)
    return str(cert), str(key)


def _valid_env(tmp_path: Path, **overrides):
    cert, key = _make_keypair_files(tmp_path)
    env = {
        "ORG_HARNESS": "claude-code",
        "ORG_SANDBOX": "sandyd",
        "ORG_SANDBOX_TEMPLATE": "profile:claude",
        "ORG_SANDYD_URL": "https://sandyd.example.com:8443",
        "ORG_SANDYD_PIN_SHA256": VALID_PIN,
        "ORG_SANDYD_CLIENT_CERT": cert,
        "ORG_SANDYD_CLIENT_KEY": key,
        "ORG_SANDYD_PROFILE": "forge-rw",
        "ORG_SANDYD_POLL_INTERVAL": "0.05",
    }
    env.update(overrides)
    return env


def _extract_nonce(command):
    assert len(command) >= 4 and command[0] == "sh" and command[1] == "-c"
    m = re.search(r"OWS_OUT_BEGIN_([0-9a-f]{32})", command[2])
    assert m, f"missing nonce marker in wrapper script: {command[2]!r}"
    return m.group(1)


def _frame_output(nonce: str, stdout: str, stderr: str = "") -> bytes:
    out_b64 = base64.b64encode(stdout.encode("utf-8")).decode("ascii")
    err_b64 = base64.b64encode(stderr.encode("utf-8")).decode("ascii")
    # Simulate noisy microVM console with CRLF and kernel/shell chatter
    text = (
        "[    0.42] guest boot ready\r\n"
        f"OWS_OUT_BEGIN_{nonce}\r\n"
        f"{out_b64}\r\n"
        f"OWS_OUT_END_{nonce}\r\n"
        f"OWS_ERR_BEGIN_{nonce}\r\n"
        f"{err_b64}\r\n"
        f"OWS_ERR_END_{nonce}\r\n"
        "guest exiting\r\n"
    )
    return text.encode("utf-8")


@pytest.mark.parametrize(
    "overrides",
    [
        {"ORG_SANDYD_URL": ""},
        {"ORG_SANDYD_URL": "http://sandyd.example.com:8443"},
        {"ORG_SANDYD_URL": "https://user:pass@sandyd.example.com:8443"},
        {"ORG_SANDYD_URL": "https://sandyd.example.com:8443/extra"},
        {"ORG_SANDYD_PIN_SHA256": ""},
        {"ORG_SANDYD_PIN_SHA256": "ABCD" * 16},
        {"ORG_SANDYD_PIN_SHA256": "a" * 63},
        {"ORG_SANDBOX_TEMPLATE": ""},
        {"ORG_SANDBOX_TEMPLATE": "../escape"},
        {"ORG_SANDBOX_TEMPLATE": "github:org/repo#attr"},
        {"ORG_SANDYD_KIND": "topology"},  # forbidden with profile:*
        {"ORG_SANDYD_ATTR": "default"},   # forbidden with profile:*
        {"ORG_SANDYD_ISOLATION": "privileged"},
        {"ORG_SANDYD_PROFILE": "--evil"},
    ],
)
def test_build_sandyd_runner_fails_closed_on_invalid_config(tmp_path, overrides):
    """Adversarial: every missing or unsafe ORG_SANDYD_* config fails closed with sandbox-unavailable."""
    env = _valid_env(tmp_path, **overrides)
    with pytest.raises(PortError) as exc:
        ar.build_sandyd_runner(env)
    assert exc.value.code == "sandbox-unavailable"


def test_build_sandyd_runner_rejects_loose_or_symlink_key_and_cert(tmp_path):
    """Adversarial: client key must be 0600 regular file; symlinks for cert or key are refused."""
    loose_dir = tmp_path / "loose"
    loose_dir.mkdir()
    cert, key = _make_keypair_files(loose_dir, key_mode=0o644)
    env = _valid_env(tmp_path, ORG_SANDYD_CLIENT_CERT=cert, ORG_SANDYD_CLIENT_KEY=key)
    with pytest.raises(PortError) as exc:
        ar.build_sandyd_runner(env)
    assert exc.value.code == "sandbox-unavailable"

    real_dir = tmp_path / "sub"
    real_dir.mkdir()
    real_cert, real_key = _make_keypair_files(real_dir, key_mode=0o600)
    link_key = tmp_path / "link.key"
    link_key.symlink_to(real_key)
    with pytest.raises(PortError) as exc:
        ar.build_sandyd_runner(_valid_env(tmp_path, ORG_SANDYD_CLIENT_CERT=real_cert, ORG_SANDYD_CLIENT_KEY=str(link_key)))
    assert exc.value.code == "sandbox-unavailable"

    link_cert = tmp_path / "link.crt"
    link_cert.symlink_to(real_cert)
    with pytest.raises(PortError) as exc:
        ar.build_sandyd_runner(_valid_env(tmp_path, ORG_SANDYD_CLIENT_CERT=str(link_cert), ORG_SANDYD_CLIENT_KEY=real_key))
    assert exc.value.code == "sandbox-unavailable"


def test_sandyd_runner_end_to_end_with_claude_adapter_and_run_agent(tmp_path):
    """AT: ClaudeCodeAdapter + SandydRunner submits flake/v1 job, polls, drains paged output, strips secrets."""
    seen = []
    poll_states = ["pending", "running", "succeeded"]
    claude_json = json.dumps({
        "result": "Implemented change.\nVERDICT: pass",
        "total_cost_usd": 0.042,
        "duration_ms": 1500,
        "usage": {"input_tokens": 120, "output_tokens": 45},
    })
    raw_output_holder = {}

    def fake_request(method, path, body=None, timeout=30.0):
        seen.append((method, path, body))
        if method == "POST" and path == "/v1/jobs":
            manifest = json.loads(base64.b64decode(body["manifest"]).decode("utf-8"))
            nonce = _extract_nonce(manifest["command"])
            raw_output_holder["bytes"] = _frame_output(nonce, claude_json, "minor warning\n")
            raw_output_holder["manifest"] = manifest
            return 202, {"job_id": "job-abc-123", "state": "pending"}
        if method == "GET" and path == "/v1/jobs/job-abc-123":
            st = poll_states.pop(0) if poll_states else "succeeded"
            res = {"job_id": "job-abc-123", "state": st}
            if st == "succeeded":
                res["exit_code"] = 0
            return 200, res
        if method == "GET" and path.startswith("/v1/jobs/job-abc-123/output"):
            data = raw_output_holder["bytes"]
            # Split into two pages to prove offset pagination works
            mid = len(data) // 2
            if "offset=0" in path:
                chunk = data[:mid]
                return 200, {
                    "data": base64.b64encode(chunk).decode("ascii"),
                    "offset": 0,
                    "next_offset": mid,
                    "dropped": 0,
                    "done": False,
                }
            chunk = data[mid:]
            return 200, {
                "data": base64.b64encode(chunk).decode("ascii"),
                "offset": mid,
                "next_offset": len(data),
                "dropped": 0,
                "done": True,
                "state": "succeeded",
            }
        raise AssertionError(f"unexpected request: {method} {path}")

    tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    env = _valid_env(
        tmp_path,
        ANTHROPIC_API_KEY="sk-host-secret-must-not-leak",
        TRACEPARENT=tp,
    )
    runner = ar.build_sandyd_runner(env, requester=fake_request)
    adapter = ar.ClaudeCodeAdapter(runner=runner, environ=env, platform="linux")

    store = ar.SessionStore()
    outcome = ar.run_agent(
        adapter,
        store,
        role="worker",
        brief="Write the code.",
        task={"run": "run-1", "task": "build", "item": 0},
        isolated=True,
        trust="untrusted",
        tools=("Read", "Edit", "Bash"),
        rubric=True,
        sandbox="sandyd",
        network="egress.code",
        instances=ar.ScriptedInstances(),
        network_policies={"egress.code": {"mode": "allow-list", "allow": ["api.example.com:443", "docs.example.com"]}},
    )

    assert outcome["event"]["type"] == "org.rubric-verdict"
    assert outcome["event"]["data"]["verdict"] == "pass"
    assert outcome["cost"]["usd"] == pytest.approx(0.042)
    assert outcome["cost"]["input_tokens"] == 120
    assert outcome["cost"]["output_tokens"] == 45

    # Call record marks sandyd as enforced
    calls = store.calls("run-1")
    assert len(calls) == 1
    assert calls[0]["sandbox"] == "sandyd"
    assert calls[0]["enforced"] is True

    # Verify POST /v1/jobs body and guest manifest
    submit_body = seen[0][2]
    assert submit_body["manifest_encoding"] == "flake/v1"
    assert submit_body["required_isolation_class"] == "untrusted"
    assert submit_body["acp"] is False
    assert submit_body["profile"] == "forge-rw"
    assert submit_body["egress"] == [
        {"host": "api.example.com", "port": 443},
        {"host": "docs.example.com", "port": 443},
    ]

    manifest = raw_output_holder["manifest"]
    assert manifest["flake"] == "profile:claude"
    assert manifest["kind"] is None
    assert manifest["attr"] is None
    env_map = dict(manifest["env"])
    assert env_map["TRACEPARENT"] == tp
    assert "ANTHROPIC_API_KEY" not in env_map
    assert "OWS_P_0" in env_map
    prompt_decoded = base64.b64decode(env_map["OWS_P_0"]).decode("utf-8")
    assert "Write the code." in prompt_decoded


def test_sandyd_runner_cancels_remote_job_on_timeout(tmp_path):
    """Adversarial: when polling exceeds timeout, POST /v1/jobs/{id}/cancel fires and PortError('timeout') is raised."""
    cancelled = []

    def fake_request(method, path, body=None, timeout=30.0):
        if method == "POST" and path == "/v1/jobs":
            return 202, {"job_id": "job-timeout-1", "state": "pending"}
        if method == "GET" and path == "/v1/jobs/job-timeout-1":
            return 200, {"job_id": "job-timeout-1", "state": "running"}
        if method == "POST" and path == "/v1/jobs/job-timeout-1/cancel":
            cancelled.append(path)
            return 200, {"job_id": "job-timeout-1", "state": "cancelled"}
        raise AssertionError(f"unexpected: {method} {path}")

    env = _valid_env(tmp_path, ORG_SANDYD_POLL_INTERVAL="0.05")
    runner = ar.build_sandyd_runner(env, requester=fake_request)
    adapter = ar.ClaudeCodeAdapter(runner=runner, environ=env, platform="linux")

    with pytest.raises(PortError) as exc:
        adapter.call("run", {
            "role": "worker",
            "brief": "Wait forever.",
            "tools": [],
            "isolated": True,
            "trust": "untrusted",
            "context": [],
            "task": {"run": "r1", "task": "t1"},
            "timeout_seconds": 1,
        })
    assert exc.value.code == "timeout"
    assert cancelled == ["/v1/jobs/job-timeout-1/cancel"]


def test_sandyd_runner_cancels_remote_job_on_terminated(tmp_path):
    """Adversarial: SIGTERM (Terminated) cancels the remote microVM job before propagating."""
    cancelled = []

    def fake_request(method, path, body=None, timeout=30.0):
        if method == "POST" and path == "/v1/jobs":
            return 202, {"job_id": "job-sig-1", "state": "pending"}
        if method == "GET" and path == "/v1/jobs/job-sig-1":
            raise ar.Terminated()
        if method == "POST" and path == "/v1/jobs/job-sig-1/cancel":
            cancelled.append(path)
            return 200, {"job_id": "job-sig-1", "state": "cancelled"}
        raise AssertionError(f"unexpected: {method} {path}")

    env = _valid_env(tmp_path)
    runner = ar.build_sandyd_runner(env, requester=fake_request)
    with pytest.raises(ar.Terminated):
        runner(["claude", "-p"], "hello", 30, {}, "/tmp")
    assert cancelled == ["/v1/jobs/job-sig-1/cancel"]


def test_sandyd_runner_rejects_malformed_job_id_and_auth_refusal(tmp_path):
    """Adversarial: hostile job_id traversal and HTTP 401/403 fail closed."""
    env = _valid_env(tmp_path)

    bad_id_runner = ar.build_sandyd_runner(
        env,
        requester=lambda m, p, body=None, timeout=30.0: (202, {"job_id": "../other/cancel", "state": "pending"}),
    )
    with pytest.raises(PortError) as exc:
        bad_id_runner(["claude", "-p"], "hi", 10, {}, "/tmp")
    assert exc.value.code == "harness-error"

    unauth_runner = ar.build_sandyd_runner(
        env,
        requester=lambda m, p, body=None, timeout=30.0: (403, {"code": "forbidden"}),
    )
    with pytest.raises(PortError) as exc:
        unauth_runner(["claude", "-p"], "hi", 10, {}, "/tmp")
    assert exc.value.code == "sandbox-unavailable"


def test_sandyd_runner_nonzero_exit_returns_framed_stderr(tmp_path):
    """Non-zero remote job exit surfaces decoded stderr via ClaudeCodeAdapter harness-error."""
    raw_out = {}

    def fake_request(method, path, body=None, timeout=30.0):
        if method == "POST" and path == "/v1/jobs":
            manifest = json.loads(base64.b64decode(body["manifest"]).decode("utf-8"))
            nonce = _extract_nonce(manifest["command"])
            raw_out["bytes"] = _frame_output(nonce, "", "fatal: repo not found\n")
            return 202, {"job_id": "job-fail-1", "state": "pending"}
        if method == "GET" and path == "/v1/jobs/job-fail-1":
            return 200, {"job_id": "job-fail-1", "state": "failed", "exit_code": 2}
        if method == "GET" and path.startswith("/v1/jobs/job-fail-1/output"):
            return 200, {
                "data": base64.b64encode(raw_out["bytes"]).decode("ascii"),
                "offset": 0,
                "next_offset": len(raw_out["bytes"]),
                "dropped": 0,
                "done": True,
                "state": "failed",
            }
        raise AssertionError(f"unexpected: {method} {path}")

    env = _valid_env(tmp_path)
    runner = ar.build_sandyd_runner(env, requester=fake_request)
    adapter = ar.ClaudeCodeAdapter(runner=runner, environ=env, platform="linux")
    with pytest.raises(PortError) as exc:
        adapter.call("run", {
            "role": "worker",
            "brief": "Fail cleanly.",
            "tools": [],
            "isolated": True,
            "trust": "untrusted",
            "context": [],
            "task": {"run": "r1", "task": "t1"},
        })
    assert exc.value.code == "harness-error"
    assert "fatal: repo not found" in str(exc.value)


def test_sandyd_runner_preserves_console_text_when_stderr_frame_is_corrupted(tmp_path):
    """Adversarial: if stderr base64 frame is corrupted on non-zero exit, raw console diagnostics are preserved."""
    raw_out = {}

    def fake_request(method, path, body=None, timeout=30.0):
        if method == "POST" and path == "/v1/jobs":
            manifest = json.loads(base64.b64decode(body["manifest"]).decode("utf-8"))
            nonce = _extract_nonce(manifest["command"])
            corrupted = (
                f"OWS_OUT_BEGIN_{nonce}\n{base64.b64encode(b'partial').decode()}\nOWS_OUT_END_{nonce}\n"
                f"OWS_ERR_BEGIN_{nonce}\n!!!KERNEL PANIC NOT BASE64!!!\nOWS_ERR_END_{nonce}\n"
            ).encode("utf-8")
            raw_out["bytes"] = corrupted
            return 202, {"job_id": "job-corrupt-1", "state": "pending"}
        if method == "GET" and path == "/v1/jobs/job-corrupt-1":
            return 200, {"job_id": "job-corrupt-1", "state": "failed", "exit_code": 1}
        if method == "GET" and path.startswith("/v1/jobs/job-corrupt-1/output"):
            return 200, {
                "data": base64.b64encode(raw_out["bytes"]).decode("ascii"),
                "offset": 0,
                "next_offset": len(raw_out["bytes"]),
                "dropped": 0,
                "done": True,
                "state": "failed",
            }
        raise AssertionError(f"unexpected: {method} {path}")

    env = _valid_env(tmp_path)
    runner = ar.build_sandyd_runner(env, requester=fake_request)
    rc, stdout, stderr = runner(["claude", "-p"], "hi", 10, {}, "/tmp")
    assert rc == 1
    assert stdout == "partial"
    assert "KERNEL PANIC" in stderr


def test_sandyd_runner_cancels_on_poll_request_timeout_and_stages_policy(tmp_path):
    """Regression: poll socket TimeoutExpired cancels remote job; AGENTS_POLICY_GLOBAL is staged to guest."""
    cancelled = []
    seen_manifests = []

    policy_file = tmp_path / "policy.json"
    policy_file.write_text('{"vcs.default-branch":"main"}\n', encoding="utf-8")
    os.chmod(policy_file, 0o444)

    def fake_request(method, path, body=None, timeout=30.0):
        if method == "POST" and path == "/v1/jobs":
            seen_manifests.append(json.loads(base64.b64decode(body["manifest"]).decode("utf-8")))
            return 202, {"job_id": "job-poll-to-1", "state": "pending"}
        if method == "GET" and path == "/v1/jobs/job-poll-to-1":
            raise subprocess.TimeoutExpired(["sandyd", path], timeout)
        if method == "POST" and path == "/v1/jobs/job-poll-to-1/cancel":
            cancelled.append(path)
            return 200, {"job_id": "job-poll-to-1", "state": "cancelled"}
        raise AssertionError(f"unexpected: {method} {path}")

    env = _valid_env(tmp_path)
    runner = ar.build_sandyd_runner(env, requester=fake_request)
    with pytest.raises(subprocess.TimeoutExpired):
        runner(["claude", "-p"], "hi", 30, {"AGENTS_POLICY_GLOBAL": str(policy_file)}, "/tmp")
    assert cancelled == ["/v1/jobs/job-poll-to-1/cancel"]
    env_map = dict(seen_manifests[0]["env"])
    assert base64.b64decode(env_map["OWS_POLICY_B64"]).decode("utf-8") == '{"vcs.default-branch":"main"}\n'
    assert "AGENTS_POLICY_GLOBAL=/tmp/.ows_policy" in seen_manifests[0]["command"][2]


def test_sandyd_rejects_explicit_workdir_and_enforced_follows_adapter(tmp_path):
    """Regression: explicit host --workdir fails closed under SandydRunner; openai-compat never claims enforced=True."""
    env = _valid_env(tmp_path)
    runner = ar.build_sandyd_runner(env, requester=lambda *a, **k: (500, {}))
    adapter = ar.ClaudeCodeAdapter(runner=runner, environ=env, platform="linux")
    with pytest.raises(PortError) as exc:
        adapter.call("run", {
            "role": "worker",
            "brief": "Do work.",
            "tools": [],
            "isolated": True,
            "trust": "untrusted",
            "context": [],
            "task": {"run": "r1", "task": "t1"},
            "workdir": str(tmp_path),
        })
    assert exc.value.code == "sandbox-unavailable"
    assert "workdir" in str(exc.value).lower()

    # Non-sandboxing adapter must record enforced=False even if sandbox='sandyd' was set in env
    store = ar.SessionStore()
    scripted = ar.ScriptedAdapter(platform="linux")
    ar.run_agent(
        scripted,
        store,
        role="worker",
        brief="Direct call.",
        task={"run": "r2", "task": "t2"},
        isolated=True,
        trust="trusted",
        sandbox="sandyd",
        network="egress.code",
        instances=ar.ScriptedInstances(),
        network_policies={"egress.code": {"mode": "allow-list", "allow": ["api.example.com:443"]}},
    )
    calls = store.calls("r2")
    assert calls[0]["enforced"] is False


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl binary required for live TLS pin test")
def test_sandyd_pinned_mtls_transport_verifies_pin_before_http(tmp_path):
    """Real loopback TLS + mTLS test: matching SHA-256 pin succeeds; wrong pin aborts before HTTP."""
    srv_cert = tmp_path / "srv.crt"
    srv_key = tmp_path / "srv.key"
    cli_cert = tmp_path / "cli.crt"
    cli_key = tmp_path / "cli.key"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-keyout", str(srv_key), "-out", str(srv_cert), "-days", "1", "-nodes", "-subj", "/CN=127.0.0.1"],
        check=True, capture_output=True,
    )
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-keyout", str(cli_key), "-out", str(cli_cert), "-days", "1", "-nodes", "-subj", "/CN=ows-test"],
        check=True, capture_output=True,
    )
    os.chmod(cli_key, 0o600)
    der = ssl.PEM_cert_to_DER_cert(srv_cert.read_text(encoding="utf-8"))
    srv_pin = hashlib.sha256(der).hexdigest()

    requests_received = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            requests_received.append((self.path, json.loads(raw.decode("utf-8"))))
            body = json.dumps({"job_id": "job-live-1", "state": "pending"}).encode("utf-8")
            self.send_response(202)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(certfile=str(srv_cert), keyfile=str(srv_key))
    srv_ctx.load_verify_locations(cafile=str(cli_cert))
    srv_ctx.verify_mode = ssl.CERT_REQUIRED
    srv.socket = srv_ctx.wrap_socket(srv.socket, server_side=True)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        # Wrong pin must fail BEFORE sending any HTTP request
        bad_env = _valid_env(
            tmp_path,
            ORG_SANDYD_URL=f"https://127.0.0.1:{port}",
            ORG_SANDYD_PIN_SHA256="0" * 64,
            ORG_SANDYD_CLIENT_CERT=str(cli_cert),
            ORG_SANDYD_CLIENT_KEY=str(cli_key),
        )
        bad_runner = ar.build_sandyd_runner(bad_env)
        with pytest.raises(PortError) as exc:
            bad_runner._request("POST", "/v1/jobs", {"hello": "world"}, timeout=5.0)
        assert exc.value.code == "sandbox-unavailable"
        assert "pin" in str(exc.value).lower()
        assert requests_received == []

        # Matching pin succeeds over real mTLS
        good_env = _valid_env(
            tmp_path,
            ORG_SANDYD_URL=f"https://127.0.0.1:{port}",
            ORG_SANDYD_PIN_SHA256=srv_pin,
            ORG_SANDYD_CLIENT_CERT=str(cli_cert),
            ORG_SANDYD_CLIENT_KEY=str(cli_key),
        )
        good_runner = ar.build_sandyd_runner(good_env)
        status, body = good_runner._request("POST", "/v1/jobs", {"hello": "world"}, timeout=5.0)
        assert status == 202
        assert body["job_id"] == "job-live-1"
        assert len(requests_received) == 1
    finally:
        srv.shutdown()
        srv.server_close()
