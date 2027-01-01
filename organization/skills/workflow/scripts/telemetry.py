"""OTLP/HTTP JSON trace exporter and Aperture-compatible push-ingest sink (stdlib only)."""


class TelemetrySink:
    """No-op stub until implemented."""

    def __init__(self, **_kwargs):
        self.errors = 0

    @classmethod
    def from_env(cls, env=None):
        return cls()

    @property
    def enabled(self):
        return False

    def start_run(self, run_id, workflow, *, kaneo_task_id=None, unit_id=None):
        return None

    def start_step(self, run_id, key, *, command, role=None, model=None, harness=None):
        return None

    def finish_step(self, run_id, key, *, status, **kwargs):
        return None

    def record_escalation(self, run_id, *, reason, to=None, key=None):
        return None

    def finish_run(self, run_id, *, status, error=None):
        return None
