"""Acceptance and adversarial tests for OTLP/HTTP JSON telemetry and push-ingest export."""
import http.server
import io
import json
import os
import re
import socketserver
import sys
import threading
from contextlib import redirect_stderr
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))

import agent_run  # noqa: E402
import interpreter as it  # noqa: E402
import org_runtime as ort  # noqa: E402
import telemetry  # noqa: E402

KEY = b"k" * 32
TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-01$")


class _CaptureServer:
    """Local HTTP collector capturing OTLP /v1/traces and /api/v1/ingest/events requests."""

    def __init__(self, status_code=200):
        self.status_code = status_code
        self.requests = []
        self._lock = threading.Lock()
        capture = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                body = json.loads(raw.decode("utf-8")) if raw else None
                with capture._lock:
                    capture.requests.append({
                        "path": self.path,
                        "auth": self.headers.get("Authorization"),
                        "content_type": self.headers.get("Content-Type"),
                        "body": body,
                    })
                self.send_response(capture.status_code)
                self.send_header("Content-Type", "application/json")
                resp = b"{}" if capture.status_code < 400 else b'{"error":"fail"}'
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def log_message(self, format, *args):  # noqa: A002
                return

        class _TCPServer(socketserver.ThreadingTCPServer):
            allow_reuse_address = True

        self._httpd = _TCPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._httpd.shutdown()
        self._httpd.server_close()


def _attrs_map(attr_list):
    out = {}
    for kv in attr_list or []:
        val = kv.get("value") or {}
        if "stringValue" in val:
            out[kv["key"]] = val["stringValue"]
        elif "doubleValue" in val:
            out[kv["key"]] = val["doubleValue"]
        elif "intValue" in val:
            out[kv["key"]] = val["intValue"]
        elif "boolValue" in val:
            out[kv["key"]] = val["boolValue"]
    return out


def _build_org_root(tmp_path, *, include_escalation=False):
    root = tmp_path / "org-root"
    for d in ("workflows", "collectors", "checks", "briefs", "criteria", "bin"):
        (root / d).mkdir(parents=True, exist_ok=True)

    traceparent_out = tmp_path / "captured_traceparent.txt"
    (root / "bin" / "probe").write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, pathlib\n"
        f"pathlib.Path({str(traceparent_out)!r}).write_text(os.environ.get('TRACEPARENT', ''), encoding='utf-8')\n"
        "print(json.dumps({'ok': True}))\n",
        encoding="utf-8",
    )
    os.chmod(root / "bin" / "probe", 0o755)
    (root / "checks" / "ok.py").write_text("import sys\nsys.exit(0)\n", encoding="utf-8")
    (root / "collectors" / "m1.py").write_text("print(1)\n", encoding="utf-8")
    (root / "briefs" / "work.md").write_text("Do the work.\n", encoding="utf-8")

    tasks = [
        {
            "probe-step": {
                "run": {"shell": {"command": "probe", "arguments": []}},
                "metadata": {
                    "org": {
                        "by": "code",
                        "bucket": "rule",
                        "role": "worker",
                        "metrics": ["m1"],
                        "acceptance": [{"check": "ok"}],
                    }
                },
            }
        }
    ]
    if include_escalation:
        tasks.append({
            "halt": {
                "raise": {
                    "error": {
                        "type": "https://org.example/errors/escalation/blocker",
                        "status": 409,
                        "title": "Blocked on dependency",
                        "detail": "Waiting for upstream artifact",
                    }
                },
                "metadata": {"org": {"to": "owner"}},
            }
        })

    wf = {
        "document": {"dsl": "1.1.0", "namespace": "org", "name": "delivery", "version": "0.1.0"},
        "do": tasks,
    }
    (root / "workflows" / "delivery.json").write_text(json.dumps(wf), encoding="utf-8")
    (root / "manifest.json").write_text(json.dumps({
        "owner": "example-owner",
        "namespace": "org",
        "vetoes": ["v"],
        "checks": {"ok": "shape"},
        "roles": {"worker": {"escalates-to": "owner"}},
        "workflows": {"delivery": {"path": "workflows/delivery.json", "floors": []}},
    }), encoding="utf-8")
    (root / "metrics.json").write_text(json.dumps({
        "m1": {
            "scope": "node",
            "unit": "count",
            "better": "lower",
            "formula": "f",
            "collector": "collectors/m1.py",
            "reads": ["run-ledger"],
        }
    }), encoding="utf-8")
    (root / "stack.json").write_text(json.dumps({"bin-env": {}, "roles": {}}), encoding="utf-8")
    return root, traceparent_out


def test_telemetry_otlp_and_ingest_end_to_end_with_traceparent(tmp_path):
    """AT: OrgRuntime.run emits OTLP camelCase JSON spans + ingest events + propagates W3C TRACEPARENT."""
    root, tp_file = _build_org_root(tmp_path)
    with _CaptureServer() as srv:
        sink = telemetry.TelemetrySink(
            otlp_endpoint=srv.base_url,
            otlp_token="otlp-secret-token",
            ingest_endpoint=srv.base_url,
            ingest_token="ingest-secret-token",
            service_name="ows-engine-test",
            run_id_attr="custom.ows_run_id",
        )
        assert sink.enabled is True
        host = ort.OrgProcessHost(root, tmp_path / "sessions", env={})
        rt = ort.OrgRuntime(
            root,
            ledger_path=tmp_path / "run.ledger",
            ledger_key=KEY,
            ring=ort.KeyRing({}),
            host=host,
            snapshots=ort.UNENFORCED,
            frozen=ort.NO_OUTSIDE,
            allow_legacy_flat=True,
            collector=lambda *a, **k: 1,
            telemetry=sink,
        )
        res = rt.run("delivery", input={"kaneo_task_id": "task-42", "unit_id": "unit-7"})
        assert res.status == "success", f"run failed: {res.errors}"

    otlp_reqs = [r for r in srv.requests if r["path"] == "/v1/traces"]
    ingest_reqs = [r for r in srv.requests if r["path"] == "/api/v1/ingest/events"]
    assert len(otlp_reqs) >= 2, f"expected step + root OTLP spans, got {len(otlp_reqs)}"
    assert len(ingest_reqs) >= 2, f"expected RunStepObserved ingest batches, got {len(ingest_reqs)}"

    for req in otlp_reqs:
        assert req["auth"] == "Bearer otlp-secret-token"
        assert req["content_type"] == "application/json"

    spans = []
    for req in otlp_reqs:
        for rs in req["body"]["resourceSpans"]:
            res_attrs = _attrs_map(rs["resource"]["attributes"])
            assert res_attrs["service.name"] == "ows-engine-test"
            assert res_attrs["ows.run_id"] == res.run_id
            assert res_attrs["custom.ows_run_id"] == res.run_id
            for ss in rs["scopeSpans"]:
                spans.extend(ss["spans"])

    root_spans = [s for s in spans if not s.get("parentSpanId")]
    child_spans = [s for s in spans if s.get("parentSpanId")]
    assert len(root_spans) == 1
    assert len(child_spans) >= 1

    root_span = root_spans[0]
    child_span = child_spans[0]
    assert child_span["traceId"] == root_span["traceId"]
    assert child_span["parentSpanId"] == root_span["spanId"]
    assert isinstance(root_span["startTimeUnixNano"], str)
    assert int(root_span["endTimeUnixNano"]) >= int(root_span["startTimeUnixNano"])
    # No model step ran -> cost.usd must be omitted (never fabricated as 0.0)
    assert "cost.usd" not in _attrs_map(root_span.get("attributes"))

    # W3C TRACEPARENT reached bin/probe subprocess and matches traceId + child spanId
    captured_tp = tp_file.read_text(encoding="utf-8").strip()
    m = TRACEPARENT_RE.fullmatch(captured_tp)
    assert m, f"expected valid W3C traceparent in child subprocess, got {captured_tp!r}"
    assert m.group(1) == root_span["traceId"]
    assert m.group(2) == child_span["spanId"]

    # Ingest events carry RunStepObserved with correlation IDs
    flat_events = [ev for req in ingest_reqs for ev in req["body"]]
    run_steps = [ev["RunStepObserved"] for ev in flat_events if "RunStepObserved" in ev]
    assert any(s["run_id"] == res.run_id and s["step"] == "probe-step" and s["kaneo_task_id"] == "task-42"
               for s in run_steps)


def test_telemetry_replay_sends_zero_network_requests(tmp_path):
    """AT: OrgRuntime.replay() is deterministic and sends zero telemetry requests."""
    root, _ = _build_org_root(tmp_path)
    with _CaptureServer() as srv:
        sink = telemetry.TelemetrySink(otlp_endpoint=srv.base_url, ingest_endpoint=srv.base_url)
        host = ort.OrgProcessHost(root, tmp_path / "sessions", env={})
        rt = ort.OrgRuntime(
            root,
            ledger_path=tmp_path / "run.ledger",
            ledger_key=KEY,
            ring=ort.KeyRing({}),
            host=host,
            snapshots=ort.UNENFORCED,
            frozen=ort.NO_OUTSIDE,
            allow_legacy_flat=True,
            collector=lambda *a, **k: 1,
            telemetry=sink,
        )
        res = rt.run("delivery")
        assert res.status == "success"
        srv.requests.clear()

        replay_res = rt.replay()
        assert replay_res.status == "success"
        assert srv.requests == [], f"replay must emit zero telemetry, got {len(srv.requests)} requests"


def test_telemetry_escalation_and_model_cost_emitted(tmp_path):
    """AT: Escalations emit EscalationObserved; model steps record cost.usd and SessionCallsBatchObserved."""
    with _CaptureServer() as srv:
        sink = telemetry.TelemetrySink(
            otlp_endpoint=srv.base_url,
            otlp_token="tok-otlp",
            ingest_endpoint=srv.base_url,
            ingest_token="tok-ing",
        )
        sink.start_run("run-cost-1", "delivery")
        tp = sink.start_step("run-cost-1", "build", command="agent-run", role="worker", model="m-fast", harness="openai-compat")
        assert tp and TRACEPARENT_RE.fullmatch(tp)
        sink.finish_step(
            "run-cost-1",
            "build",
            status="done",
            duration_s=1.25,
            cost_usd=0.042,
            input_tokens=800,
            output_tokens=200,
            model="m-fast",
            harness="openai-compat",
            role="worker",
        )
        sink.record_escalation("run-cost-1", reason="blocker", to="owner", key="halt")
        sink.finish_run("run-cost-1", status="failed", error="blocked")

    otlp_spans = [
        sp
        for r in srv.requests if r["path"] == "/v1/traces"
        for rs in r["body"]["resourceSpans"]
        for ss in rs["scopeSpans"]
        for sp in ss["spans"]
    ]
    step_span = next(s for s in otlp_spans if s.get("parentSpanId"))
    root_span = next(s for s in otlp_spans if not s.get("parentSpanId"))
    assert _attrs_map(step_span["attributes"])["cost.usd"] == pytest.approx(0.042)
    assert _attrs_map(step_span["attributes"])["gen_ai.request.model"] == "m-fast"
    assert _attrs_map(step_span["attributes"])["gen_ai.usage.input_tokens"] == 800
    assert _attrs_map(root_span["attributes"])["cost.usd"] == pytest.approx(0.042)
    assert root_span["status"]["code"] == 2

    ingest_events = [ev for r in srv.requests if r["path"] == "/api/v1/ingest/events" for ev in r["body"]]
    assert any("EscalationObserved" in ev and ev["EscalationObserved"]["reason"] == "blocker" for ev in ingest_events)
    assert any(
        "SessionCallsBatchObserved" in ev
        and ev["SessionCallsBatchObserved"]["calls"][0]["cost_usd"] == pytest.approx(0.042)
        for ev in ingest_events
    )


def test_telemetry_fail_open_on_http_error_and_never_leaks_secret(tmp_path):
    """Adversarial: HTTP 500 or dead endpoint never fails a workflow run and never prints Bearer token."""
    root, _ = _build_org_root(tmp_path)
    secret_tok = "super-secret-otlp-token-99999"
    with _CaptureServer(status_code=500) as srv:
        sink = telemetry.TelemetrySink(
            otlp_endpoint=srv.base_url,
            otlp_token=secret_tok,
            ingest_endpoint=srv.base_url,
            ingest_token=secret_tok,
            timeout=1.0,
        )
        host = ort.OrgProcessHost(root, tmp_path / "sessions", env={})
        rt = ort.OrgRuntime(
            root,
            ledger_path=tmp_path / "run.ledger",
            ledger_key=KEY,
            ring=ort.KeyRing({}),
            host=host,
            snapshots=ort.UNENFORCED,
            frozen=ort.NO_OUTSIDE,
            allow_legacy_flat=True,
            collector=lambda *a, **k: 1,
            telemetry=sink,
        )
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            res = rt.run("delivery")
        assert res.status == "success", "telemetry failure must never abort workflow execution"
        assert sink.errors > 0
        assert secret_tok not in err_buf.getvalue()


def test_telemetry_rejects_non_http_schemes_and_child_env_allows_traceparent():
    """Adversarial: file:// or non-http(s) URLs are rejected; agent_run.child_env forwards TRACEPARENT."""
    with pytest.raises(ValueError):
        telemetry.TelemetrySink(otlp_endpoint="file:///etc/passwd")
    with pytest.raises(ValueError):
        telemetry.TelemetrySink(ingest_endpoint="ftp://otel.example.com/events")

    env = agent_run.child_env(
        {"PATH": "/usr/bin", "TRACEPARENT": "00-" + "a" * 32 + "-" + "b" * 16 + "-01", "TRACESTATE": "k=v"},
        "worker",
    )
    assert env["TRACEPARENT"] == "00-" + "a" * 32 + "-" + "b" * 16 + "-01"
    assert env["TRACESTATE"] == "k=v"


def test_telemetry_from_env_and_runtime_escalation_hook(tmp_path):
    """AT: TelemetrySink.from_env reads token files; OrgRuntime forwards live workflow escalations."""
    assert telemetry.TelemetrySink.from_env({}).enabled is False
    tok_file = tmp_path / "otlp.token"
    tok_file.write_text("file-bearer-token\n", encoding="utf-8")

    root, _ = _build_org_root(tmp_path, include_escalation=True)
    with _CaptureServer() as srv:
        sink = telemetry.TelemetrySink.from_env({
            "ORG_OTLP_ENDPOINT": srv.base_url + "/v1/traces",
            "ORG_OTLP_TOKEN_FILE": str(tok_file),
            "ORG_INGEST_ENDPOINT": srv.base_url + "/api/v1/ingest/events",
            "ORG_INGEST_TOKEN": "direct-ingest-tok",
            "ORG_OTLP_SERVICE_NAME": "env-engine",
            "ORG_TELEMETRY_TIMEOUT": "not-a-number",
        })
        assert sink.enabled is True
        host = ort.OrgProcessHost(root, tmp_path / "sessions", env={})
        rt = ort.OrgRuntime(
            root,
            ledger_path=tmp_path / "esc.ledger",
            ledger_key=KEY,
            ring=ort.KeyRing({}),
            host=host,
            snapshots=ort.UNENFORCED,
            frozen=ort.NO_OUTSIDE,
            allow_legacy_flat=True,
            collector=lambda *a, **k: 1,
            telemetry=sink,
        )
        res = rt.run("delivery", input={"event": {"data": {"kaneo_task_id": "t-99", "unit_id": "u-3"}}})
        assert res.status != "success"

    otlp_reqs = [r for r in srv.requests if r["path"] == "/v1/traces"]
    assert otlp_reqs and all(r["auth"] == "Bearer file-bearer-token" for r in otlp_reqs)
    ingest_events = [ev for r in srv.requests if r["path"] == "/api/v1/ingest/events" for ev in r["body"]]
    assert any("EscalationObserved" in ev and ev["EscalationObserved"]["reason"] == "blocker" for ev in ingest_events)
    assert any(
        "RunStepObserved" in ev and ev["RunStepObserved"]["kaneo_task_id"] == "t-99"
        for ev in ingest_events
    )


def test_telemetry_host_records_model_step_and_judge_cost():
    """Unit: _TelemetryHost records cost/tokens on agent-run steps and judge invocations."""
    class FakeHost:
        def __init__(self):
            self.env = {"ORG_HARNESS": "openai-compat"}
            self.root = "/tmp"
            self.tps = []

        def set_traceparent(self, tp):
            self.tps.append(tp)

        def run_step(self, req):
            return it.StepOutcome(
                exit_code=0,
                output={"cost": {"usd": 0.015, "input_tokens": 500, "output_tokens": 100}},
                duration=0.4,
            )

        def run_judge(self, req):
            return {
                "invocation": req.invocation,
                "type": "org.rubric-verdict",
                "data": {"verdict": "pass"},
                "cost": {"usd": 0.005, "input_tokens": 200, "output_tokens": 50, "seconds": 0.2},
            }

    with _CaptureServer() as srv:
        sink = telemetry.TelemetrySink(otlp_endpoint=srv.base_url, ingest_endpoint=srv.base_url)
        sink.start_run("run-judge-1", "delivery")
        raw = FakeHost()
        wrapped = ort._TelemetryHost(raw, sink, raw)
        step_req = it.StepRequest(
            key="build",
            rel="build",
            path="build",
            command="agent-run",
            arguments=[],
            argv=["agent-run", "--role", "builder", "--brief", "briefs/b.md", "--model", "fast-1"],
            role="builder",
            brief="briefs/b.md",
            by="model",
            input={},
            limit=60,
            run_id="run-judge-1",
        )
        wrapped.run_step(step_req)
        judge_req = it.JudgeRequest(
            key="build",
            item=0,
            role="reviewer",
            rubric="criteria/r.md",
            argv=["agent-run", "--role", "reviewer", "--brief", "criteria/r.md", "--model", "judge-1"],
            input_file="",
            run_id="run-judge-1",
            invocation=1,
        )
        wrapped.run_judge(judge_req)
        sink.finish_run("run-judge-1", status="success")

    # TRACEPARENT was bound before and cleared after each call
    assert any(tp and TRACEPARENT_RE.fullmatch(tp) for tp in raw.tps)
    assert raw.tps[-1] is None
    ingest_events = [ev for r in srv.requests if r["path"] == "/api/v1/ingest/events" for ev in r["body"]]
    calls = [c for ev in ingest_events if "SessionCallsBatchObserved" in ev for c in ev["SessionCallsBatchObserved"]["calls"]]
    assert len(calls) == 2
    assert calls[0]["model"] == "fast-1" and calls[0]["is_judge"] is False
    assert calls[1]["model"] == "judge-1" and calls[1]["is_judge"] is True


def test_telemetry_concurrent_traceparent_isolation(tmp_path):
    """Regression: concurrent threads on one OrgProcessHost must never clobber each other's TRACEPARENT."""
    root = tmp_path / "org-root"
    root.mkdir()
    host = ort.OrgProcessHost(root, tmp_path / "sessions", env={})
    barrier = threading.Barrier(2)
    seen = {}

    class BarrierInner:
        def __init__(self, root_dir):
            self.root = str(root_dir)

        def run_step(self, req):
            tp_before = host._env(req).get("TRACEPARENT")
            barrier.wait(timeout=5)
            tp_after = host._env(req).get("TRACEPARENT")
            seen[req.key] = (tp_before, tp_after)
            return it.StepOutcome(exit_code=0, output={}, duration=0.01)

    with _CaptureServer() as srv:
        sink = telemetry.TelemetrySink(otlp_endpoint=srv.base_url)
        sink.start_run("run-conc-1", "delivery")
        wrapped = ort._TelemetryHost(BarrierInner(root), sink, host)

        def worker(step_key):
            req = it.StepRequest(
                key=step_key,
                rel=step_key,
                path=step_key,
                command="agent-run",
                arguments=[],
                argv=["agent-run", "--role", "worker", "--brief", "briefs/w.md"],
                role="worker",
                brief="briefs/w.md",
                by="model",
                input={},
                limit=60,
                run_id="run-conc-1",
            )
            wrapped.run_step(req)

        t1 = threading.Thread(target=worker, args=("branch-a",))
        t2 = threading.Thread(target=worker, args=("branch-b",))
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)
        sink.finish_run("run-conc-1", status="success")

    tp_a1, tp_a2 = seen["branch-a"]
    tp_b1, tp_b2 = seen["branch-b"]
    assert tp_a1 == tp_a2 and TRACEPARENT_RE.fullmatch(tp_a1)
    assert tp_b1 == tp_b2 and TRACEPARENT_RE.fullmatch(tp_b1)
    assert tp_a1 != tp_b1, "concurrent branches must carry distinct span IDs"
    assert host._current_traceparent() is None


def test_telemetry_missing_ca_file_fails_open(tmp_path):
    """Regression: unreadable ORG_TELEMETRY_CA_FILE degrades fail-open and never aborts workflow execution."""
    root, _ = _build_org_root(tmp_path)
    sink = telemetry.TelemetrySink.from_env({
        "ORG_OTLP_ENDPOINT": "https://otel.example.com:4318",
        "ORG_TELEMETRY_CA_FILE": str(tmp_path / "does-not-exist.pem"),
    })
    assert sink.enabled is True
    host = ort.OrgProcessHost(root, tmp_path / "sessions", env={})
    rt = ort.OrgRuntime(
        root,
        ledger_path=tmp_path / "ca.ledger",
        ledger_key=KEY,
        ring=ort.KeyRing({}),
        host=host,
        snapshots=ort.UNENFORCED,
        frozen=ort.NO_OUTSIDE,
        allow_legacy_flat=True,
        collector=lambda *a, **k: 1,
        telemetry=sink,
    )
    err_buf = io.StringIO()
    with redirect_stderr(err_buf):
        res = rt.run("delivery")
    assert res.status == "success"
    assert sink.errors > 0


def test_telemetry_late_finish_step_after_finish_run_still_emits():
    """Regression: a trailing finish_step called after finish_run still flushes its OTLP span."""
    with _CaptureServer() as srv:
        sink = telemetry.TelemetrySink(otlp_endpoint=srv.base_url, ingest_endpoint=srv.base_url)
        sink.start_run("run-late-1", "delivery")
        tp = sink.start_step("run-late-1", "slow-step", command="probe")
        assert tp and TRACEPARENT_RE.fullmatch(tp)
        sink.finish_run("run-late-1", status="failed", error="aborted early")
        span_id = sink.finish_step("run-late-1", "slow-step", status="done", duration_s=0.5)
        assert span_id is not None

    spans = [
        sp
        for r in srv.requests if r["path"] == "/v1/traces"
        for rs in r["body"]["resourceSpans"]
        for ss in rs["scopeSpans"]
        for sp in ss["spans"]
    ]
    root_span = next(s for s in spans if not s.get("parentSpanId"))
    late_span = next(s for s in spans if s["name"] == "ows.step:slow-step")
    assert late_span["traceId"] == root_span["traceId"]
    assert late_span["parentSpanId"] == root_span["spanId"]


