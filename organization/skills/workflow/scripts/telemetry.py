"""OTLP/HTTP JSON trace exporter and Aperture-compatible push-ingest sink (stdlib only).

Emits standard OTLP/HTTP JSON (`ExportTraceServiceRequest`, camelCase, hex trace/span IDs,
string nanosecond timestamps) to `ORG_OTLP_ENDPOINT` and Aperture `ObservationEvent` batches
to `ORG_INGEST_ENDPOINT`. Always fail-open: network, TLS, or HTTP errors never abort or alter
workflow execution and never print secret tokens to stderr.
"""
from datetime import datetime, timezone
import json
import math
import os
import secrets
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

__all__ = ("TelemetrySink",)

DEFAULT_SERVICE_NAME = "ows-engine"
DEFAULT_TIMEOUT = 5.0
MIN_TIMEOUT = 0.1
MAX_TIMEOUT = 30.0


def _validate_http_url(url, label):
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"{label} must be a non-empty http(s) URL")
    cleaned = url.strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ValueError(f"{label} must not contain whitespace or control characters")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"{label} must be an http(s) URL, got scheme {parsed.scheme!r}")
    return cleaned.rstrip("/")


def _read_secret(direct, file_path):
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    if isinstance(file_path, str) and file_path.strip():
        try:
            with open(file_path.strip(), encoding="utf-8") as fh:
                val = fh.read().strip()
                if val:
                    return val
        except OSError:
            return None
    return None


def _iso_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _kv(key, value):
    if isinstance(value, bool):
        return {"key": key, "value": {"boolValue": value}}
    if isinstance(value, int):
        return {"key": key, "value": {"intValue": value}}
    if isinstance(value, float):
        return {"key": key, "value": {"doubleValue": value}}
    return {"key": key, "value": {"stringValue": str(value)}}


def _build_attrs(mapping):
    attrs = []
    for k, v in mapping.items():
        if v is None:
            continue
        if isinstance(v, float) and not math.isfinite(v):
            continue
        attrs.append(_kv(k, v))
    return attrs


class TelemetrySink:
    """Fail-open OTLP/HTTP JSON trace exporter and Aperture push-ingest client."""

    def __init__(
        self,
        *,
        otlp_endpoint=None,
        otlp_token=None,
        otlp_token_file=None,
        ingest_endpoint=None,
        ingest_token=None,
        ingest_token_file=None,
        service_name=DEFAULT_SERVICE_NAME,
        run_id_attr=None,
        ca_file=None,
        timeout=DEFAULT_TIMEOUT,
        opener=None,
    ):
        self._otlp_url = None
        if otlp_endpoint:
            base = _validate_http_url(otlp_endpoint, "otlp_endpoint")
            self._otlp_url = base if base.endswith("/v1/traces") else f"{base}/v1/traces"

        self._ingest_url = None
        if ingest_endpoint:
            base = _validate_http_url(ingest_endpoint, "ingest_endpoint")
            self._ingest_url = base if base.endswith("/api/v1/ingest/events") else f"{base}/api/v1/ingest/events"

        self._otlp_token = otlp_token
        self._otlp_token_file = otlp_token_file
        self._ingest_token = ingest_token
        self._ingest_token_file = ingest_token_file
        self._service_name = (service_name or DEFAULT_SERVICE_NAME).strip() or DEFAULT_SERVICE_NAME
        self._run_id_attr = run_id_attr.strip() if isinstance(run_id_attr, str) and run_id_attr.strip() else None

        try:
            t = float(timeout)
        except (TypeError, ValueError):
            t = DEFAULT_TIMEOUT
        if not math.isfinite(t):
            t = DEFAULT_TIMEOUT
        self._timeout = min(max(t, MIN_TIMEOUT), MAX_TIMEOUT)

        self._ssl_ctx = None
        self._ca_error = None
        if isinstance(ca_file, str) and ca_file.strip():
            try:
                self._ssl_ctx = ssl.create_default_context(cafile=ca_file.strip())
            except (OSError, ssl.SSLError) as e:
                # Fail-open without ever weakening TLS verification: record error and skip HTTPS posts.
                self._ca_error = f"CA bundle unavailable ({type(e).__name__})"

        self._opener = opener
        self._lock = threading.Lock()
        self._runs = {}
        self._finished_runs = {}
        self._finished_order = []
        self._steps = {}
        self.errors = 0

    @classmethod
    def from_env(cls, env=None):
        src = os.environ if env is None else env
        otlp = (src.get("ORG_OTLP_ENDPOINT") or "").strip() or None
        ingest = (src.get("ORG_INGEST_ENDPOINT") or "").strip() or None
        if not otlp and not ingest:
            return cls()
        return cls(
            otlp_endpoint=otlp,
            otlp_token=src.get("ORG_OTLP_TOKEN"),
            otlp_token_file=src.get("ORG_OTLP_TOKEN_FILE"),
            ingest_endpoint=ingest,
            ingest_token=src.get("ORG_INGEST_TOKEN"),
            ingest_token_file=src.get("ORG_INGEST_TOKEN_FILE"),
            service_name=src.get("ORG_OTLP_SERVICE_NAME") or DEFAULT_SERVICE_NAME,
            run_id_attr=src.get("ORG_OTLP_RUN_ID_ATTR"),
            ca_file=src.get("ORG_TELEMETRY_CA_FILE"),
            timeout=src.get("ORG_TELEMETRY_TIMEOUT") or DEFAULT_TIMEOUT,
        )

    @property
    def enabled(self):
        return bool(self._otlp_url or self._ingest_url)

    def _resource_attrs(self, run_id, workflow):
        mapping = {
            "service.name": self._service_name,
            "ows.run_id": run_id,
            "ows.workflow": workflow,
        }
        if self._run_id_attr:
            mapping[self._run_id_attr] = run_id
        return _build_attrs(mapping)

    def _post_json(self, url, payload, token, kind):
        if not url:
            return
        if self._ca_error is not None:
            with self._lock:
                self.errors += 1
            print(f"telemetry: {kind} export skipped: {self._ca_error}", file=sys.stderr, flush=True)
            return
        headers = {"Content-Type": "application/json", "User-Agent": "ows-engine"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        data = json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            if self._opener is not None:
                resp = self._opener(req, timeout=self._timeout)
            elif self._ssl_ctx is not None:
                resp = urllib.request.urlopen(req, timeout=self._timeout, context=self._ssl_ctx)
            else:
                resp = urllib.request.urlopen(req, timeout=self._timeout)
            with resp:
                resp.read(4096)
        except urllib.error.HTTPError as e:
            with self._lock:
                self.errors += 1
            print(f"telemetry: {kind} export failed: HTTP {e.code}", file=sys.stderr, flush=True)
        except Exception as e:  # noqa: BLE001  fail-open: telemetry must never break workflow execution
            with self._lock:
                self.errors += 1
            print(f"telemetry: {kind} export failed: {type(e).__name__}", file=sys.stderr, flush=True)

    def _emit_otlp_spans(self, run_id, workflow, spans):
        if not self._otlp_url or not spans:
            return
        token = _read_secret(self._otlp_token, self._otlp_token_file)
        body = {
            "resourceSpans": [
                {
                    "resource": {"attributes": self._resource_attrs(run_id, workflow)},
                    "scopeSpans": [
                        {
                            "scope": {"name": "ows-engine"},
                            "spans": spans,
                        }
                    ],
                }
            ]
        }
        self._post_json(self._otlp_url, body, token, "otlp")

    def _emit_ingest_events(self, events):
        if not self._ingest_url or not events:
            return
        token = _read_secret(self._ingest_token, self._ingest_token_file)
        self._post_json(self._ingest_url, events, token, "ingest")

    def start_run(self, run_id, workflow, *, kaneo_task_id=None, unit_id=None):
        if not self.enabled:
            return None
        trace_id = secrets.token_hex(16)
        root_span_id = secrets.token_hex(8)
        state = {
            "run_id": run_id,
            "workflow": workflow,
            "trace_id": trace_id,
            "root_span_id": root_span_id,
            "start_ns": time.time_ns(),
            "kaneo_task_id": kaneo_task_id,
            "unit_id": unit_id,
            "costs": [],
            "events": [],
        }
        with self._lock:
            self._runs[run_id] = state
        self._emit_ingest_events([
            {
                "RunStepObserved": {
                    "run_id": run_id,
                    "workflow_id": workflow,
                    "step": "__start__",
                    "status": "in_progress",
                    "kaneo_task_id": kaneo_task_id,
                    "unit_id": unit_id,
                }
            }
        ])
        return f"00-{trace_id}-{root_span_id}-01"

    def start_step(self, run_id, key, *, command, role=None, model=None, harness=None):
        if not self.enabled:
            return None
        with self._lock:
            run = self._runs.get(run_id)
            if run is None:
                return None
            span_id = secrets.token_hex(8)
            trace_id = run["trace_id"]
            workflow = run["workflow"]
            kaneo_task_id = run["kaneo_task_id"]
            unit_id = run["unit_id"]
            self._steps.setdefault((run_id, key), []).append({
                "span_id": span_id,
                "parent_span_id": run["root_span_id"],
                "trace_id": trace_id,
                "start_ns": time.time_ns(),
                "command": command,
                "role": role,
                "model": model,
                "harness": harness,
            })
        self._emit_ingest_events([
            {
                "RunStepObserved": {
                    "run_id": run_id,
                    "workflow_id": workflow,
                    "step": key,
                    "status": "in_progress",
                    "kaneo_task_id": kaneo_task_id,
                    "unit_id": unit_id,
                }
            }
        ])
        return f"00-{trace_id}-{span_id}-01"

    def finish_step(
        self,
        run_id,
        key,
        *,
        status,
        duration_s=None,
        cost_usd=None,
        input_tokens=None,
        output_tokens=None,
        model=None,
        harness=None,
        role=None,
        is_judge=False,
        error=None,
    ):
        if not self.enabled:
            return None
        end_ns = time.time_ns()
        with self._lock:
            run = self._runs.get(run_id) or self._finished_runs.get(run_id)
            if run is None:
                return None
            stack = self._steps.get((run_id, key))
            step = stack.pop() if stack else None
            if stack is not None and not stack:
                self._steps.pop((run_id, key), None)
            workflow = run["workflow"]
            trace_id = run["trace_id"]
            parent_span_id = run["root_span_id"]
            kaneo_task_id = run["kaneo_task_id"]
            unit_id = run["unit_id"]
            valid_cost = (
                isinstance(cost_usd, (int, float))
                and not isinstance(cost_usd, bool)
                and math.isfinite(cost_usd)
                and cost_usd >= 0
            )
            if valid_cost and run_id in self._runs:
                run["costs"].append(float(cost_usd))

        span_id = step["span_id"] if step else secrets.token_hex(8)
        start_ns = step["start_ns"] if step else (
            max(0, end_ns - int(duration_s * 1_000_000_000))
            if isinstance(duration_s, (int, float)) and math.isfinite(duration_s) and duration_s >= 0
            else end_ns
        )
        eff_role = role if role is not None else (step["role"] if step else None)
        eff_model = model if model is not None else (step["model"] if step else None)
        eff_harness = harness if harness is not None else (step["harness"] if step else None)
        eff_cmd = step["command"] if step else "step"

        attrs_map = {
            "ows.run_id": run_id,
            "ows.workflow": workflow,
            "ows.task": key,
            "ows.command": eff_cmd,
            "ows.role": eff_role,
            "ows.harness": eff_harness,
            "ows.is_judge": True if is_judge else None,
            "gen_ai.request.model": eff_model,
            "gen_ai.usage.input_tokens": input_tokens if isinstance(input_tokens, int) and not isinstance(input_tokens, bool) else None,
            "gen_ai.usage.output_tokens": output_tokens if isinstance(output_tokens, int) and not isinstance(output_tokens, bool) else None,
            "cost.usd": float(cost_usd) if valid_cost else None,
        }
        if self._run_id_attr:
            attrs_map[self._run_id_attr] = run_id

        ok = status in ("done", "ok", "pass", "success")
        span = {
            "traceId": trace_id,
            "spanId": span_id,
            "parentSpanId": parent_span_id,
            "name": f"ows.step:{key}",
            "kind": 1,
            "startTimeUnixNano": str(start_ns),
            "endTimeUnixNano": str(max(end_ns, start_ns)),
            "attributes": _build_attrs(attrs_map),
            "status": {
                "code": 1 if ok else 2,
                "message": "" if ok else (str(error or status)[:500]),
            },
        }
        self._emit_otlp_spans(run_id, workflow, [span])

        ingest_events = [
            {
                "RunStepObserved": {
                    "run_id": run_id,
                    "workflow_id": workflow,
                    "step": key,
                    "status": "done" if ok else "failed",
                    "kaneo_task_id": kaneo_task_id,
                    "unit_id": unit_id,
                }
            }
        ]
        if valid_cost:
            ingest_events.append({
                "SessionCallsBatchObserved": {
                    "run_id": run_id,
                    "calls": [
                        {
                            "timestamp": _iso_now(),
                            "step": key,
                            "model": eff_model or eff_harness or "unknown",
                            "input_tokens": input_tokens if isinstance(input_tokens, int) and not isinstance(input_tokens, bool) and input_tokens >= 0 else 0,
                            "output_tokens": output_tokens if isinstance(output_tokens, int) and not isinstance(output_tokens, bool) and output_tokens >= 0 else 0,
                            "cost_usd": float(cost_usd),
                            "is_judge": bool(is_judge),
                        }
                    ],
                }
            })
        self._emit_ingest_events(ingest_events)
        return span_id

    def record_escalation(self, run_id, *, reason, to=None, key=None):
        if not self.enabled:
            return None
        now_ns = time.time_ns()
        with self._lock:
            run = self._runs.get(run_id)
            if run is not None:
                run["events"].append({
                    "name": "ows.escalation",
                    "timeUnixNano": str(now_ns),
                    "attributes": _build_attrs({
                        "ows.escalation.reason": reason,
                        "ows.escalation.to": to,
                        "ows.task": key,
                    }),
                })
        self._emit_ingest_events([
            {
                "EscalationObserved": {
                    "run_id": run_id,
                    "reason": str(reason or "escalation"),
                    "timestamp": _iso_now(),
                }
            }
        ])
        return None

    def finish_run(self, run_id, *, status, error=None):
        if not self.enabled:
            return None
        end_ns = time.time_ns()
        with self._lock:
            run = self._runs.pop(run_id, None)
            if run is not None:
                # Retain bounded metadata so trailing async steps finishing after finish_run still flush spans.
                self._finished_runs[run_id] = {
                    "workflow": run["workflow"],
                    "trace_id": run["trace_id"],
                    "root_span_id": run["root_span_id"],
                    "kaneo_task_id": run["kaneo_task_id"],
                    "unit_id": run["unit_id"],
                }
                self._finished_order.append(run_id)
                while len(self._finished_order) > 64:
                    evicted = self._finished_order.pop(0)
                    self._finished_runs.pop(evicted, None)
                    for k in [sk for sk in self._steps if sk[0] == evicted]:
                        self._steps.pop(k, None)
        if run is None:
            return None

        ok = status in ("success", "done", "ok")
        attrs_map = {
            "ows.run_id": run_id,
            "ows.workflow": run["workflow"],
            "ows.status": status,
            "kaneo.task_id": run["kaneo_task_id"],
            "ows.unit_id": run["unit_id"],
        }
        if self._run_id_attr:
            attrs_map[self._run_id_attr] = run_id
        if run["costs"]:
            attrs_map["cost.usd"] = sum(run["costs"])

        root_span = {
            "traceId": run["trace_id"],
            "spanId": run["root_span_id"],
            "parentSpanId": "",
            "name": f"ows.workflow:{run['workflow']}",
            "kind": 1,
            "startTimeUnixNano": str(run["start_ns"]),
            "endTimeUnixNano": str(max(end_ns, run["start_ns"])),
            "attributes": _build_attrs(attrs_map),
            "status": {
                "code": 1 if ok else 2,
                "message": "" if ok else (str(error or status)[:500]),
            },
        }
        if run["events"]:
            root_span["events"] = run["events"]

        self._emit_otlp_spans(run_id, run["workflow"], [root_span])
        self._emit_ingest_events([
            {
                "RunStepObserved": {
                    "run_id": run_id,
                    "workflow_id": run["workflow"],
                    "step": "__end__",
                    "status": "done" if ok else "failed",
                    "kaneo_task_id": run["kaneo_task_id"],
                    "unit_id": run["unit_id"],
                }
            }
        ])
        return run["trace_id"]
