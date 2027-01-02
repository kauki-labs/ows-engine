# ows-engine

Standalone Open Workflow Specification (OWS 1.1.0) governed execution engine, dispatcher, pack compiler (`mkOrgRoot`), and reproducible Nix OCI runtime extracted from `org-core`.

## Flake outputs

| Output | Purpose |
|---|---|
| `packages.<system>.ows-engine` (`default`, `org-core`) | Exposes `ows-engine`, `org`, `org-memory`, and `ows-watchdog` CLIs plus `share/org-core/` |
| `packages.x86_64-linux.ows-engine-image` | Non-root (`uid 65532`), read-only-rootfs Nix layered OCI image (`ghcr.io/kauki-labs/ows-engine`) |
| `lib.<system>.mkOrgRoot` | Pure Nix pack assembler producing deterministic `org-root` derivations and `org.lock.json` |
| `checks.<system>.ows-engine-tests` | Full `pytest` + `pytest-cov` suite (interpreter, runtime, dispatcher, watchdog, purity, vendored OWS parity) |

## Usage

```bash
# Run the full test and coverage suite
nix flake check

# Build the CLI package
nix build .#ows-engine

# Build the x86_64-linux OCI container image
nix build .#packages.x86_64-linux.ows-engine-image
```

## Runtime configuration

### Per-role routing (`stack.yaml` / `stack.json`)

Each entry under `roles.<workflow>.<role>` supports:

- `tools`, `workdir`, `model`
- `harness`: `claude-code`, `openai-compat`, or `scripted` (with `ORG_TEST_HARNESS=1`)
- `base_url`: `http(s)` base URL for `openai-compat`
- `sandbox`: `none`, `sandy`, or `sandyd` (remote pinned-mTLS `sandyd` microVM broker), plus `sandbox_template` and `sandbox_profile` (for `sandyd`, configured via `ORG_SANDYD_URL`, `ORG_SANDYD_PIN_SHA256`, `ORG_SANDYD_CLIENT_CERT`, `ORG_SANDYD_CLIENT_KEY`, and optional `ORG_SANDYD_PROFILE` / `ORG_SANDYD_ISOLATION`)
- `input_usd_per_1m`, `output_usd_per_1m`: finite non-negative token pricing for `openai-compat`

### OTLP telemetry and push-ingest

Set environment variables on `ows-engine serve` (fail-open, disabled when unset, never invoked on `replay()`):

- `ORG_OTLP_ENDPOINT`, `ORG_OTLP_TOKEN` / `ORG_OTLP_TOKEN_FILE`, `ORG_OTLP_SERVICE_NAME` (default `ows-engine`), `ORG_OTLP_RUN_ID_ATTR`
- `ORG_INGEST_ENDPOINT`, `ORG_INGEST_TOKEN` / `ORG_INGEST_TOKEN_FILE`
- `ORG_TELEMETRY_CA_FILE`, `ORG_TELEMETRY_TIMEOUT` (default `5.0`)
- Active step spans propagate W3C `TRACEPARENT` to child `agent-run` and `bin/` subprocesses (`openai-compat` forwards `traceparent` on `/chat/completions` and supports custom CA verification via `ORG_OPENAI_CA_FILE`).

### HTTP(S) event and decision ingress

Pass `--http-listen HOST:PORT` (or `ORG_HTTP_LISTEN`) to `ows-engine serve`, with optional `--http-tls-cert` / `--http-tls-key` (`ORG_HTTP_TLS_CERT` / `ORG_HTTP_TLS_KEY`):

- Fail-closed Bearer auth via `ORG_INGEST_AUTH_TOKEN` or `ORG_INGEST_AUTH_TOKEN_FILE` (refuses to start without a token or when combined with `--once`).
- `GET /healthz`, `GET /readyz`: unauthenticated liveness/readiness probes.
- `GET /v1/status`: authenticated dispatcher & ledger status JSON.
- `POST /v1/events`: authenticated event enqueue (strict JSON, 256 KiB cap, rejects `org.owner-`/`org.task-` prefixes, atomic write to `--inbox`, immediate poll wakeup).
- `POST /v1/decisions`: authenticated signed decision enqueue (`org.owner-`/`org.task-` with `data.run`, verified by the inbox key ring).
- `ows-engine decide --run <RUN> --task <TASK> --decision <VALUE> --key <SSH_KEY> [--url https://... | --inbox <DIR>]`: signs a decision event with `ssh-keygen -Y sign` (namespace `org-event`, compatible with hardware security keys) and prints, enqueues, or POSTs it.
- `ows-watchdog --state <STATE>`: alerts immediately on `escalation`, `human-gate` (active decision waits), `stale-run`, `refused-run`, and `version-incompatibility` via `STATE/notify.json`.
