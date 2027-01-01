"""Hardened stdlib HTTP/HTTPS event and decision ingress for `ows-engine serve`.

Exposes:
  GET  /healthz       Liveness probe (no auth)
  GET  /readyz        Readiness probe (no auth; 503 until serve loop is ready)
  GET  /v1/status     Dispatcher & ledger status JSON (Bearer auth)
  POST /v1/events     Queue a workflow trigger event into the inbox (Bearer auth; rejects reserved prefixes)
  POST /v1/decisions  Queue a signed decision event into the inbox (Bearer auth; verified by InboxFeed key ring)

Standard library only. Always fail-closed on authentication and TLS configuration.
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import os
import secrets
import socket
import ssl
import threading
import time
import urllib.parse

import dispatcher as dp

__all__ = ("InboxHTTPServer", "parse_listen_addr", "resolve_auth_token", "DEFAULT_MAX_BODY_BYTES")

DEFAULT_MAX_BODY_BYTES = 256 * 1024  # 256 KiB
DEFAULT_SOCKET_TIMEOUT = 15.0


def _reject_constant(name):
    raise ValueError(f"{name} is not allowed")


def parse_listen_addr(addr):
    """Parse HOST:PORT (or [IPv6]:PORT) into (host, port). Raises ValueError on invalid input."""
    if not isinstance(addr, str) or not addr.strip():
        raise ValueError("--http-listen must be HOST:PORT")
    raw = addr.strip()
    if any(ch.isspace() for ch in raw):
        raise ValueError(f"--http-listen must not contain whitespace: {addr!r}")
    if raw.startswith("["):
        end = raw.find("]")
        if end < 2 or end + 2 > len(raw) or raw[end + 1] != ":":
            raise ValueError(f"--http-listen invalid IPv6 HOST:PORT: {addr!r}")
        host = raw[1:end]
        port_s = raw[end + 2:]
    else:
        if raw.count(":") != 1:
            raise ValueError(f"--http-listen must be HOST:PORT: {addr!r}")
        host, port_s = raw.split(":", 1)
    if not host:
        raise ValueError(f"--http-listen host must not be empty: {addr!r}")
    if not port_s.isdigit():
        raise ValueError(f"--http-listen port must be an integer 0..65535: {addr!r}")
    port = int(port_s)
    if port < 0 or port > 65535:
        raise ValueError(f"--http-listen port out of range (0..65535): {port}")
    return host, port


def resolve_auth_token(direct=None, file_path=None):
    """Return the configured Bearer token string, or None if unavailable/empty."""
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


def _atomic_write_inbox(inbox_dir, event):
    stamp, tag = f"{time.time_ns():020d}", secrets.token_hex(4)
    if "id" not in event:
        event["id"] = f"{stamp}-{tag}"
    name = f"{stamp}-{tag}.json"
    final = os.path.join(inbox_dir, name)
    tmp = os.path.join(inbox_dir, f".{name}.tmp")
    text = json.dumps(event, sort_keys=True, allow_nan=False)
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, final)
    except (OSError, ValueError):
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return event["id"]


def _build_ssl_context(cert_file, key_file):
    if not cert_file and not key_file:
        return None
    if not cert_file or not key_file:
        raise ValueError("TLS requires both --http-tls-cert and --http-tls-key")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
    except (OSError, ssl.SSLError) as e:
        raise ValueError(f"TLS cert/key could not be loaded ({type(e).__name__})") from None
    return ctx


class _ThreadedServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, server_address, RequestHandlerClass):
        if ":" in server_address[0]:
            self.address_family = socket.AF_INET6
        super().__init__(server_address, RequestHandlerClass)


class InboxHTTPServer:
    """Background HTTP(S) server that writes validated events/decisions into `--inbox`."""

    def __init__(
        self,
        listen_addr,
        *,
        inbox_dir,
        status_provider,
        auth_token=None,
        auth_token_file=None,
        tls_cert=None,
        tls_key=None,
        ready_event=None,
        wake_event=None,
        max_body_bytes=DEFAULT_MAX_BODY_BYTES,
    ):
        host, port = parse_listen_addr(listen_addr)
        if resolve_auth_token(auth_token, auth_token_file) is None:
            raise ValueError(
                "HTTP ingress requires a non-empty auth token via ORG_INGEST_AUTH_TOKEN or ORG_INGEST_AUTH_TOKEN_FILE"
            )
        ssl_ctx = _build_ssl_context(tls_cert, tls_key)

        self.inbox_dir = os.path.abspath(inbox_dir)
        self._status_provider = status_provider
        self._auth_token = auth_token
        self._auth_token_file = auth_token_file
        self.ready_event = ready_event or threading.Event()
        self.wake_event = wake_event or threading.Event()
        self.max_body_bytes = int(max_body_bytes)
        self._tls_enabled = ssl_ctx is not None

        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = DEFAULT_SOCKET_TIMEOUT

            def log_message(self, format, *args):  # noqa: A002
                return

            def _send_json(self, code, payload):
                raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(raw)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass

            def _check_auth(self):
                expected = resolve_auth_token(parent._auth_token, parent._auth_token_file)
                if not expected:
                    self._send_json(401, {"error": "unauthorized"})
                    return False
                header = self.headers.get("Authorization") or ""
                parts = header.split(None, 1)
                if len(parts) != 2 or parts[0].lower() != "bearer":
                    self._send_json(401, {"error": "unauthorized"})
                    return False
                if not hmac.compare_digest(parts[1].encode("utf-8"), expected.encode("utf-8")):
                    self._send_json(401, {"error": "unauthorized"})
                    return False
                return True

            def _read_json_object(self):
                ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
                if ctype != "application/json":
                    self._send_json(415, {"error": "Content-Type must be application/json"})
                    return None
                raw_len = self.headers.get("Content-Length")
                if raw_len is None:
                    self._send_json(411, {"error": "Content-Length header is required"})
                    return None
                try:
                    length = int(raw_len.strip())
                except ValueError:
                    self._send_json(400, {"error": "invalid Content-Length"})
                    return None
                if length < 0:
                    self._send_json(400, {"error": "invalid Content-Length"})
                    return None
                if length > parent.max_body_bytes:
                    self._send_json(413, {"error": f"payload exceeds {parent.max_body_bytes} bytes"})
                    return None
                body = self.rfile.read(length) if length > 0 else b""
                try:
                    doc = json.loads(body.decode("utf-8"), parse_constant=_reject_constant)
                except (UnicodeDecodeError, ValueError, RecursionError):
                    self._send_json(400, {"error": "request body must be strict UTF-8 JSON"})
                    return None
                if not isinstance(doc, dict):
                    self._send_json(400, {"error": "request body must be a JSON object"})
                    return None
                return doc

            def _path(self):
                return urllib.parse.urlsplit(self.path).path

            def do_GET(self):  # noqa: N802
                path = self._path()
                if path == "/healthz":
                    self._send_json(200, {"status": "ok"})
                    return
                if path == "/readyz":
                    if parent.ready_event.is_set():
                        self._send_json(200, {"status": "ready"})
                    else:
                        self._send_json(503, {"status": "starting"})
                    return
                if path == "/v1/status":
                    if not self._check_auth():
                        return
                    try:
                        payload = parent._status_provider()
                    except Exception:  # noqa: BLE001
                        self._send_json(500, {"error": "status unavailable"})
                        return
                    self._send_json(200, payload)
                    return
                if path in ("/v1/events", "/v1/decisions"):
                    self._send_json(405, {"error": "method not allowed"})
                    return
                self._send_json(404, {"error": "not found"})

            def do_POST(self):  # noqa: N802
                path = self._path()
                if path in ("/healthz", "/readyz", "/v1/status"):
                    self._send_json(405, {"error": "method not allowed"})
                    return
                if path not in ("/v1/events", "/v1/decisions"):
                    self._send_json(404, {"error": "not found"})
                    return
                if not self._check_auth():
                    return
                doc = self._read_json_object()
                if doc is None:
                    return
                if path == "/v1/events":
                    self._handle_event(doc)
                else:
                    self._handle_decision(doc)

            def _handle_event(self, doc):
                etype = doc.get("type")
                if not isinstance(etype, str) or not etype.strip():
                    self._send_json(400, {"error": "type must be a non-empty string"})
                    return
                if etype.startswith(dp.RESERVED_PREFIXES):
                    self._send_json(403, {"error": "reserved event prefix must be submitted to /v1/decisions"})
                    return
                event = {"type": etype}
                if "id" in doc and doc["id"] is not None:
                    if not isinstance(doc["id"], str) or not doc["id"].strip():
                        self._send_json(400, {"error": "id must be a non-empty string"})
                        return
                    event["id"] = doc["id"]
                if "source" in doc and doc["source"] is not None:
                    if not isinstance(doc["source"], str):
                        self._send_json(400, {"error": "source must be a string"})
                        return
                    event["source"] = doc["source"]
                if "data" in doc and doc["data"] is not None:
                    if not isinstance(doc["data"], dict):
                        self._send_json(400, {"error": "data must be a JSON object"})
                        return
                    event["data"] = doc["data"]
                try:
                    ev_id = _atomic_write_inbox(parent.inbox_dir, event)
                except (OSError, ValueError):
                    self._send_json(500, {"error": "failed to queue event"})
                    return
                parent.wake_event.set()
                self._send_json(202, {"id": ev_id, "status": "queued"})

            def _handle_decision(self, doc):
                etype = doc.get("type")
                if not isinstance(etype, str) or not etype.startswith(dp.RESERVED_PREFIXES):
                    self._send_json(400, {"error": "decision type must use a reserved decision prefix"})
                    return
                data = doc.get("data")
                if not isinstance(data, dict) or not isinstance(data.get("run"), str) or not data["run"].strip():
                    self._send_json(400, {"error": "decision data.run must be a non-empty string"})
                    return
                if "id" in doc and doc["id"] is not None:
                    if not isinstance(doc["id"], str) or not doc["id"].strip():
                        self._send_json(400, {"error": "id must be a non-empty string"})
                        return
                decision = dict(doc)
                try:
                    ev_id = _atomic_write_inbox(parent.inbox_dir, decision)
                except (OSError, ValueError):
                    self._send_json(500, {"error": "failed to queue decision"})
                    return
                parent.wake_event.set()
                self._send_json(202, {"id": ev_id, "status": "queued"})

            def _method_not_allowed(self):
                if self._path() in ("/healthz", "/readyz", "/v1/status", "/v1/events", "/v1/decisions"):
                    self._send_json(405, {"error": "method not allowed"})
                else:
                    self._send_json(404, {"error": "not found"})

            do_PUT = _method_not_allowed  # noqa: N802
            do_DELETE = _method_not_allowed  # noqa: N802
            do_PATCH = _method_not_allowed  # noqa: N802

        try:
            self._httpd = _ThreadedServer((host, port), Handler)
        except OSError as e:
            raise ValueError(f"--http-listen cannot bind {host}:{port}: {e.strerror or e}") from None
        if ssl_ctx is not None:
            try:
                self._httpd.socket = ssl_ctx.wrap_socket(self._httpd.socket, server_side=True)
            except (OSError, ssl.SSLError) as e:
                self._httpd.server_close()
                raise ValueError(f"TLS socket setup failed ({type(e).__name__})") from None
        self._thread = None

    @property
    def server_address(self):
        return self._httpd.server_address

    def start(self):
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._thread.start()

    def close(self):
        try:
            self._httpd.shutdown()
        except Exception:  # noqa: BLE001
            pass
        try:
            self._httpd.server_close()
        except Exception:  # noqa: BLE001
            pass
        if self._thread is not None:
            self._thread.join(timeout=5.0)
