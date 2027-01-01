"""Acceptance and unit tests for HTTP event/decision ingress and OpenAI-compat CA/traceparent forwarding."""
import io
import json
import os
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))

import agent_run  # noqa: E402
import core_version as cv  # noqa: E402
import org as org_cli  # noqa: E402
from interpreter import ScriptedHost  # noqa: E402
from op_conformance import PortError  # noqa: E402

KEY = b"k" * 32
CATALOG = {
    "m1": {
        "scope": "node",
        "unit": "count",
        "better": "lower",
        "formula": "f",
        "collector": "collectors/m1.py",
        "reads": ["run-ledger"],
    }
}
ORG = {"by": "code", "bucket": "rule", "role": "worker", "metrics": ["m1"], "acceptance": [{"check": "c"}]}


class FakeVerifier:
    def verify(self, principal, keys, payload, sig, namespace):
        return sig == f"by:{principal}" and bool(keys)


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _leaf():
    return {"run": {"shell": {"command": "work", "arguments": []}}, "metadata": {"org": dict(ORG)}}


def _gate():
    org = {"by": "human", "bucket": "irreversible", "role": "worker", "metrics": ["m1"], "acceptance": [{"human": "ok"}]}
    return {
        "listen": {"to": {"one": {"with": {"type": "org.owner-decided"}}}},
        "timeout": {"after": {"seconds": 10}},
        "metadata": {"org": org},
    }


def _doc(name, on, *tasks):
    d = {
        "document": {"dsl": "1.1.0", "namespace": "org", "name": name, "version": "0.1.0"},
        "do": [{n: t} for n, t in tasks],
    }
    if on:
        d["schedule"] = {"on": {"one": {"with": {"type": on}}}}
    return d


def _setup_env(tmp_path, docs):
    root = tmp_path / "org"
    for d in ("workflows", "collectors", "checks", "briefs", "criteria", "bin"):
        (root / d).mkdir(parents=True, exist_ok=True)
    man = {
        "owner": "example-owner",
        "namespace": "org",
        "vetoes": ["v"],
        "checks": {"c": "shape"},
        "roles": {"worker": {"escalates-to": "owner"}, "improver": {"escalates-to": "owner"}},
        "workflows": {n: {"path": f"workflows/{n}.json", "floors": []} for n in docs},
    }
    (root / "manifest.json").write_text(json.dumps(man))
    (root / "metrics.json").write_text(json.dumps(CATALOG))
    (root / "stack.json").write_text(json.dumps({"bin-env": {}, "roles": {}}))
    ident = cv.identity()
    lock_doc = {
        "schema": "org-lock/v1",
        "core": {"version": ident.version, "api": ident.api, "engine_digest": ident.digest},
        "org": {"owner": "example-owner", "namespace": "org"},
        "packs": {
            "test": {
                "version": "1.0.0",
                "requires_core": f">={ident.version},<9.0.0",
                "requires_core_api": ident.api,
                "source": "local",
                "rev": "abc1234",
                "sha256": "0" * 64,
                "workflows": {n: "0.1.0" for n in docs},
            }
        },
    }
    (root / "org.lock.json").write_text(json.dumps(lock_doc, sort_keys=True))
    (root / "checks" / "c.py").write_text("import sys\nsys.exit(0)\n")
    (root / "collectors" / "m1.py").write_text("import sys\nsys.exit(0)\n")
    for name, body in docs.items():
        (root / "workflows" / f"{name}.json").write_text(json.dumps(body))

    state = tmp_path / "state"
    inbox = tmp_path / "inbox"
    state.mkdir()
    inbox.mkdir()
    key_path = state / "ledger.key"
    key_path.write_bytes(KEY)
    os.chmod(key_path, 0o600)
    (state / "keys").mkdir()
    (state / "keys" / "owner.pub").write_text("owner ssh-ed25519 AAAAowner\n")
    return root, state, inbox


def _http_req(url, *, method="GET", body=None, headers=None):
    data = body if isinstance(body, bytes) else (body.encode("utf-8") if isinstance(body, str) else None)
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")


def _wait_ready(base_url, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            code, _ = _http_req(f"{base_url}/readyz")
            if code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.05)
    return False


# ------------------------------------------------------------------ startup refusal (fail-closed)


def test_http_listen_refuses_without_auth_token(tmp_path, monkeypatch):
    root, state, inbox = _setup_env(tmp_path, {"alpha": _doc("alpha", "evt.go", ("step1", _leaf()))})
    monkeypatch.delenv("ORG_INGEST_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("ORG_INGEST_AUTH_TOKEN_FILE", raising=False)
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = org_cli.main([
            "serve", "--root", str(root), "--state", str(state), "--inbox", str(inbox),
            "--unsigned", "--http-listen", f"127.0.0.1:{_free_port()}",
        ], host=ScriptedHost(), verifier=FakeVerifier())
    assert rc == 2
    assert "token" in err.getvalue().lower()


def test_http_listen_refuses_with_once(tmp_path, monkeypatch):
    root, state, inbox = _setup_env(tmp_path, {"alpha": _doc("alpha", "evt.go", ("step1", _leaf()))})
    monkeypatch.setenv("ORG_INGEST_AUTH_TOKEN", "test-secret-token")
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = org_cli.main([
            "serve", "--root", str(root), "--state", str(state), "--inbox", str(inbox),
            "--unsigned", "--once", "--http-listen", f"127.0.0.1:{_free_port()}",
        ], host=ScriptedHost(), verifier=FakeVerifier())
    assert rc == 2
    assert "--once" in err.getvalue()


def test_http_listen_refuses_malformed_address(tmp_path, monkeypatch):
    root, state, inbox = _setup_env(tmp_path, {"alpha": _doc("alpha", "evt.go", ("step1", _leaf()))})
    monkeypatch.setenv("ORG_INGEST_AUTH_TOKEN", "test-secret-token")
    for bad in ("not-a-host-port", "127.0.0.1:99999", "127.0.0.1:abc", ":"):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = org_cli.main([
                "serve", "--root", str(root), "--state", str(state), "--inbox", str(inbox),
                "--unsigned", "--http-listen", bad,
            ], host=ScriptedHost(), verifier=FakeVerifier())
        assert rc == 2, f"expected refusal for {bad!r}"
        assert "unrecognized arguments" not in err.getvalue().lower()
        assert "http-listen" in err.getvalue().lower() or "port" in err.getvalue().lower()


def test_http_tls_refuses_partial_or_invalid_cert_files(tmp_path, monkeypatch):
    root, state, inbox = _setup_env(tmp_path, {"alpha": _doc("alpha", "evt.go", ("step1", _leaf()))})
    monkeypatch.setenv("ORG_INGEST_AUTH_TOKEN", "test-secret-token")
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = org_cli.main([
            "serve", "--root", str(root), "--state", str(state), "--inbox", str(inbox),
            "--unsigned", "--http-listen", f"127.0.0.1:{_free_port()}",
            "--http-tls-cert", str(tmp_path / "missing.crt"),
        ], host=ScriptedHost(), verifier=FakeVerifier())
    assert rc == 2
    assert "unrecognized arguments" not in err.getvalue().lower()
    assert "tls" in err.getvalue().lower()

    out2, err2 = io.StringIO(), io.StringIO()
    with redirect_stdout(out2), redirect_stderr(err2):
        rc2 = org_cli.main([
            "serve", "--root", str(root), "--state", str(state), "--inbox", str(inbox),
            "--unsigned", "--http-listen", f"127.0.0.1:{_free_port()}",
            "--http-tls-cert", str(tmp_path / "missing.crt"),
            "--http-tls-key", str(tmp_path / "missing.key"),
        ], host=ScriptedHost(), verifier=FakeVerifier())
    assert rc2 == 2
    assert "unrecognized arguments" not in err2.getvalue().lower()
    assert "tls" in err2.getvalue().lower()


# ------------------------------------------------------------------ live HTTP ingress end-to-end


def test_http_ingress_events_status_validation_and_immediate_dispatch(tmp_path, monkeypatch):
    root, state, inbox = _setup_env(tmp_path, {"alpha": _doc("alpha", "evt.go", ("step1", _leaf()))})
    token_file = tmp_path / "auth.token"
    token_file.write_text("file-bearer-secret\n")
    monkeypatch.delenv("ORG_INGEST_AUTH_TOKEN", raising=False)
    monkeypatch.setenv("ORG_INGEST_AUTH_TOKEN_FILE", str(token_file))

    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    stop_flag = threading.Event()
    result_box = {}

    def run_serve():
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = org_cli.main([
                "serve", "--root", str(root), "--state", str(state), "--inbox", str(inbox),
                "--unsigned", "--poll", "30.0", "--http-listen", f"127.0.0.1:{port}",
            ], host=ScriptedHost(), verifier=FakeVerifier(), stop_event=stop_flag)
        result_box["rc"] = rc
        result_box["out"] = out.getvalue()
        result_box["err"] = err.getvalue()

    t = threading.Thread(target=run_serve, daemon=True)
    t.start()
    try:
        assert _wait_ready(base), f"server did not become ready: {result_box}"

        # Unauthenticated probes succeed
        code, body = _http_req(f"{base}/healthz")
        assert code == 200 and json.loads(body)["status"] == "ok"
        code, body = _http_req(f"{base}/readyz")
        assert code == 200 and json.loads(body)["status"] == "ready"

        # Protected endpoints fail closed without/with wrong auth
        code, _ = _http_req(f"{base}/v1/status")
        assert code == 401
        code, _ = _http_req(f"{base}/v1/status", headers={"Authorization": "Bearer wrong-token"})
        assert code == 401
        code, _ = _http_req(f"{base}/v1/events", method="POST", body='{"type":"evt.go"}',
                            headers={"Content-Type": "application/json"})
        assert code == 401

        auth_hdrs = {"Authorization": "Bearer file-bearer-secret", "Content-Type": "application/json"}

        # Validation error paths
        code, _ = _http_req(f"{base}/v1/events", method="POST", body='{"type":"evt.go"}',
                            headers={"Authorization": "Bearer file-bearer-secret", "Content-Type": "text/plain"})
        assert code == 415
        code, _ = _http_req(f"{base}/v1/events", method="POST", body='{"type":"org.owner-decided","data":{}}',
                            headers=auth_hdrs)
        assert code == 403
        code, _ = _http_req(f"{base}/v1/events", method="POST", body='{"type":"org.task-update","data":{}}',
                            headers=auth_hdrs)
        assert code == 403
        code, _ = _http_req(f"{base}/v1/events", method="POST", body='{"type":"evt.go","data":{"x":NaN}}',
                            headers=auth_hdrs)
        assert code == 400
        code, _ = _http_req(f"{base}/v1/events", method="POST", body='{"type":"","data":{}}',
                            headers=auth_hdrs)
        assert code == 400
        code, _ = _http_req(f"{base}/v1/events", method="POST", body='{"type":"evt.go","data":["not-object"]}',
                            headers=auth_hdrs)
        assert code == 400
        code, _ = _http_req(f"{base}/v1/events", method="POST", body="x" * (300 * 1024),
                            headers=auth_hdrs)
        assert code == 413
        code, _ = _http_req(f"{base}/v1/unknown", headers=auth_hdrs)
        assert code == 404
        code, _ = _http_req(f"{base}/healthz", method="POST", body="{}", headers=auth_hdrs)
        assert code == 405

        # Valid event enqueues and wakes the serve loop promptly (well under --poll 30.0s!)
        t0 = time.monotonic()
        code, body = _http_req(
            f"{base}/v1/events",
            method="POST",
            body=json.dumps({"type": "evt.go", "id": "http-ev-1", "source": "webhook", "data": {"k": "v"}}),
            headers=auth_hdrs,
        )
        assert code == 202
        resp = json.loads(body)
        assert resp["id"] == "http-ev-1"
        assert resp["status"] == "queued"

        # Poll /v1/status until workflow finishes (must complete in < 5s despite --poll 30.0s)
        done = False
        status_doc = {}
        while time.monotonic() - t0 < 5.0:
            code, sbody = _http_req(f"{base}/v1/status", headers={"Authorization": "Bearer file-bearer-secret"})
            assert code == 200
            status_doc = json.loads(sbody)
            if status_doc["pairs"] and status_doc["pairs"][0]["state"] == "done":
                done = True
                break
            time.sleep(0.05)
        assert done, f"workflow did not finish promptly via wakeup; status={status_doc}"
        assert status_doc["pairs"][0]["event"] == "http-ev-1"
        assert status_doc["pairs"][0]["status"] == "success"
    finally:
        stop_flag.set()
        t.join(timeout=5.0)
    assert not t.is_alive(), "serve thread did not exit cleanly on stop_event"
    assert result_box.get("rc") == 0


def test_http_ingress_decisions_validation_and_gate_wakeup(tmp_path, monkeypatch):
    root, state, inbox = _setup_env(tmp_path, {"gated": _doc("gated", "evt.gate", ("wait", _gate()))})
    monkeypatch.setenv("ORG_INGEST_AUTH_TOKEN", "decision-secret")
    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    stop_flag = threading.Event()
    result_box = {}

    def run_serve():
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = org_cli.main([
                "serve", "--root", str(root), "--state", str(state), "--inbox", str(inbox),
                "--unsigned", "--poll", "0.1", "--http-listen", f"127.0.0.1:{port}",
            ], host=ScriptedHost(), verifier=FakeVerifier(), stop_event=stop_flag)
        result_box["rc"] = rc

    t = threading.Thread(target=run_serve, daemon=True)
    t.start()
    try:
        assert _wait_ready(base)
        hdrs = {"Authorization": "Bearer decision-secret", "Content-Type": "application/json"}

        # /v1/decisions rejects non-reserved types and missing data.run
        code, _ = _http_req(f"{base}/v1/decisions", method="POST",
                            body=json.dumps({"type": "evt.gate", "data": {"run": "r1"}}), headers=hdrs)
        assert code == 400
        code, _ = _http_req(f"{base}/v1/decisions", method="POST",
                            body=json.dumps({"type": "org.owner-decided", "data": {}}), headers=hdrs)
        assert code == 400

        # Start the gated workflow
        code, _ = _http_req(f"{base}/v1/events", method="POST",
                            body=json.dumps({"type": "evt.gate", "id": "gate-ev-1"}), headers=hdrs)
        assert code == 202

        # Wait until the run is starting and has a run_id in its ledger header
        run_id = None
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            code, sbody = _http_req(f"{base}/v1/status", headers={"Authorization": "Bearer decision-secret"})
            assert code == 200
            pairs = json.loads(sbody)["pairs"]
            if pairs:
                ledgers = list((state / "ledgers").glob("*.ledger"))
                if ledgers:
                    first = ledgers[0].read_text().splitlines()
                    if first:
                        hdr = json.loads(first[0]).get("body", {})
                        if hdr.get("run_id"):
                            run_id = hdr["run_id"]
                            break
            time.sleep(0.05)
        assert run_id, "gated run did not start"

        # Deliver signed decision via POST /v1/decisions
        decision = {
            "id": "dec-1",
            "type": "org.owner-decided",
            "data": {"run": run_id, "task": "wait", "decision": "approve"},
            "signature": "by:owner",
        }
        code, body = _http_req(f"{base}/v1/decisions", method="POST", body=json.dumps(decision), headers=hdrs)
        assert code == 202
        assert json.loads(body)["status"] == "queued"

        # Verify gated run completes with status=success
        done = False
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            code, sbody = _http_req(f"{base}/v1/status", headers={"Authorization": "Bearer decision-secret"})
            pairs = json.loads(sbody)["pairs"]
            if pairs and pairs[0]["state"] == "done":
                done = True
                assert pairs[0]["status"] == "success"
                break
            time.sleep(0.05)
        assert done, "gated run did not complete after decision POST"
    finally:
        stop_flag.set()
        t.join(timeout=5.0)
    assert not t.is_alive()
    assert result_box.get("rc") == 0


# ------------------------------------------------------------------ OpenAI-compat CA + traceparent forwarding


def test_openai_compat_forwards_traceparent_and_rejects_bad_ca_file(tmp_path):
    captured = {}

    class FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps({
                "choices": [{"message": {"content": "ok"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            }).encode("utf-8")

    def fake_opener(req, timeout=None, context=None):
        captured["headers"] = {k.lower(): v for k, v in req.header_items()}
        captured["context"] = context
        return FakeResp()

    tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    adapter = agent_run._make_adapter({
        "ORG_HARNESS": "openai-compat",
        "ORG_OPENAI_BASE_URL": "https://api.openai.com/v1",
        "ORG_OPENAI_API_KEY": "sk-test",
        "TRACEPARENT": tp,
    })
    adapter.opener = fake_opener
    out = adapter.call("run", {
        "role": "worker",
        "brief": "hello",
        "context": [],
        "task": {"run": "run-1", "task": "step1"},
        "tools": [],
        "isolated": False,
        "trust": "trusted",
    })
    assert out["result"] == "ok"
    assert captured["headers"].get("traceparent") == tp

    # Malformed/CRLF TRACEPARENT must be silently dropped (never crash or inject headers)
    captured.clear()
    bad_adapter = agent_run._make_adapter({
        "ORG_HARNESS": "openai-compat",
        "ORG_OPENAI_BASE_URL": "https://api.openai.com/v1",
        "ORG_OPENAI_API_KEY": "sk-test",
        "TRACEPARENT": "00-bad\r\nX-Injected: yes",
    })
    bad_adapter.opener = fake_opener
    out2 = bad_adapter.call("run", {
        "role": "worker",
        "brief": "hello",
        "context": [],
        "task": {"run": "run-1", "task": "step1"},
        "tools": [],
        "isolated": False,
        "trust": "trusted",
    })
    assert out2["result"] == "ok"
    assert "traceparent" not in captured["headers"]

    # Missing/unreadable CA file must fail closed with PortError("harness-unavailable", ...)
    with pytest.raises(PortError) as ei:
        agent_run._make_adapter({
            "ORG_HARNESS": "openai-compat",
            "ORG_OPENAI_BASE_URL": "https://api.openai.com/v1",
            "ORG_OPENAI_CA_FILE": str(tmp_path / "nonexistent-ca.crt"),
        })
    assert ei.value.code == "harness-unavailable"


def test_http_ingress_unit_edge_cases(tmp_path):
    import http_ingress

    assert http_ingress.parse_listen_addr("0.0.0.0:8080") == ("0.0.0.0", 8080)
    assert http_ingress.parse_listen_addr("[::1]:8443") == ("::1", 8443)
    for bad in ("", "127.0.0.1", "127.0.0.1 :80", "[::1]", ":8080", "127.0.0.1:-1", "127.0.0.1:70000"):
        with pytest.raises(ValueError):
            http_ingress.parse_listen_addr(bad)

    inbox = tmp_path / "inbox"
    inbox.mkdir()
    ready = threading.Event()
    srv = http_ingress.InboxHTTPServer(
        "127.0.0.1:0",
        inbox_dir=str(inbox),
        status_provider=lambda: {"pairs": [], "refusals": []},
        auth_token="edge-tok",
        ready_event=ready,
    )
    srv.start()
    try:
        host, port = srv.server_address
        base = f"http://{host}:{port}"
        # Before ready_event is set, /readyz returns 503
        code, body = _http_req(f"{base}/readyz")
        assert code == 503 and json.loads(body)["status"] == "starting"
        ready.set()
        code, body = _http_req(f"{base}/readyz")
        assert code == 200 and json.loads(body)["status"] == "ready"

        hdrs = {"Authorization": "Bearer edge-tok", "Content-Type": "application/json"}
        # Wrong HTTP methods return 405
        for method, path in (("GET", "/v1/events"), ("GET", "/v1/decisions"),
                             ("DELETE", "/v1/events"), ("PUT", "/v1/status")):
            code, _ = _http_req(f"{base}{path}", method=method, headers=hdrs)
            assert code == 405
        code, _ = _http_req(f"{base}/nope", method="DELETE", headers=hdrs)
        assert code == 404

        # Non-object JSON & bad id/source
        code, _ = _http_req(f"{base}/v1/events", method="POST", body="[1,2,3]", headers=hdrs)
        assert code == 400
        code, _ = _http_req(f"{base}/v1/events", method="POST",
                            body=json.dumps({"type": "evt.a", "id": ""}), headers=hdrs)
        assert code == 400
        code, _ = _http_req(f"{base}/v1/events", method="POST",
                            body=json.dumps({"type": "evt.a", "source": 123}), headers=hdrs)
        assert code == 400
    finally:
        srv.close()

    # Dynamic auth token file rotation without restarting server
    tok_file = tmp_path / "rot.token"
    tok_file.write_text("token-v1\n")
    rot_srv = http_ingress.InboxHTTPServer(
        "127.0.0.1:0",
        inbox_dir=str(inbox),
        status_provider=lambda: {"pairs": [], "refusals": []},
        auth_token_file=str(tok_file),
    )
    rot_srv.start()
    try:
        host, port = rot_srv.server_address
        base = f"http://{host}:{port}"
        code, _ = _http_req(f"{base}/v1/status", headers={"Authorization": "Bearer token-v1"})
        assert code == 200
        tok_file.write_text("token-v2\n")
        code, _ = _http_req(f"{base}/v1/status", headers={"Authorization": "Bearer token-v1"})
        assert code == 401
        code, _ = _http_req(f"{base}/v1/status", headers={"Authorization": "Bearer token-v2"})
        assert code == 200
    finally:
        rot_srv.close()

    # IPv6 address family selection
    v4 = http_ingress._ThreadedServer(("127.0.0.1", 0), http_ingress.BaseHTTPRequestHandler)
    try:
        assert v4.address_family == socket.AF_INET
    finally:
        v4.server_close()
    try:
        v6 = http_ingress._ThreadedServer(("::1", 0), http_ingress.BaseHTTPRequestHandler)
        try:
            assert v6.address_family == socket.AF_INET6
        finally:
            v6.server_close()
    except OSError:
        pass

