"""Acceptance and adversarial tests for per-role harness, endpoint, sandbox, and pricing routing in stack."""
import json
import os
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))

import interpreter as it  # noqa: E402
import org_runtime as ort  # noqa: E402

MANIFEST = {
    "owner": "example-owner",
    "namespace": "org",
    "vetoes": ["v"],
    "checks": {"ok": "shape"},
    "roles": {
        "advisor": {"escalates-to": "owner"},
        "builder": {"escalates-to": "owner"},
        "reviewer": {"escalates-to": "owner"},
    },
    "workflows": {"delivery": {"path": "workflows/delivery.json", "floors": []}},
}


def test_validate_stack_accepts_per_role_routing_fields():
    """AT: stack.roles.<wf>.<role> accepts harness, base_url, sandbox, sandbox_template, and pricing."""
    stack = {
        "bin-env": {"delivery": {"WORK": "/tmp"}},
        "roles": {
            "delivery": {
                "advisor": {
                    "harness": "openai-compat",
                    "model": "qwen2.5-7b-instruct",
                    "base_url": "https://llm.example.com/v1",
                    "sandbox": "none",
                    "input_usd_per_1m": 0.15,
                    "output_usd_per_1m": 0.60,
                    "tools": ["Read"],
                },
                "builder": {
                    "harness": "claude-code",
                    "model": "claude-sonnet-4-5",
                    "sandbox": "sandy",
                    "sandbox_template": "dev-rust",
                    "tools": ["Read", "Edit", "Bash"],
                    "workdir": "WORK",
                },
                "reviewer": {
                    "harness": "claude-code",
                    "sandbox": "sandyd",
                    "sandbox_template": "profile:claude",
                    "sandbox_profile": "forge-rw",
                    "tools": ["Read", "Grep"],
                },
            }
        },
    }
    assert ort.validate_stack(stack, MANIFEST) is None


@pytest.mark.parametrize(
    "role_cfg,expected_key",
    [
        ({"harness": "unknown-harness"}, "roles.delivery.advisor.harness"),
        ({"harness": 123}, "roles.delivery.advisor.harness"),
        ({"harness": "openai-compat", "base_url": "file:///etc/passwd"}, "roles.delivery.advisor.base_url"),
        ({"harness": "openai-compat", "base_url": "https://llm.example.com/v1 bad"}, "roles.delivery.advisor.base_url"),
        ({"harness": "claude-code", "base_url": "https://llm.example.com/v1"}, "roles.delivery.advisor.base_url"),
        ({"base_url": "https://llm.example.com/v1"}, "roles.delivery.advisor.base_url"),
        ({"sandbox": "docker"}, "roles.delivery.advisor.sandbox"),
        ({"sandbox": "sandy", "sandbox_template": "--evil-flag"}, "roles.delivery.advisor.sandbox_template"),
        ({"sandbox": "sandy", "sandbox_template": "../escape"}, "roles.delivery.advisor.sandbox_template"),
        ({"sandbox": "sandyd", "sandbox_template": "a/../b"}, "roles.delivery.advisor.sandbox_template"),
        ({"sandbox": "none", "sandbox_template": "dev-rust"}, "roles.delivery.advisor.sandbox_template"),
        ({"sandbox": "none", "sandbox_profile": "forge-rw"}, "roles.delivery.advisor.sandbox_profile"),
        ({"sandbox": "sandy", "sandbox_profile": "forge-rw"}, "roles.delivery.advisor.sandbox_profile"),
        ({"sandbox": "sandyd", "sandbox_profile": "--evil"}, "roles.delivery.advisor.sandbox_profile"),
        ({"sandbox_profile": "forge-rw"}, "roles.delivery.advisor.sandbox_profile"),
        ({"harness": "openai-compat", "input_usd_per_1m": -0.1}, "roles.delivery.advisor.input_usd_per_1m"),
        ({"harness": "openai-compat", "input_usd_per_1m": True}, "roles.delivery.advisor.input_usd_per_1m"),
        ({"input_usd_per_1m": 0.25}, "roles.delivery.advisor.input_usd_per_1m"),
        ({"harness": "openai-compat", "output_usd_per_1m": float("inf")}, "roles.delivery.advisor.output_usd_per_1m"),
        ({"harness": "openai-compat", "output_usd_per_1m": float("nan")}, "roles.delivery.advisor.output_usd_per_1m"),
        ({"unknown_knob": "x"}, "roles.delivery.advisor.unknown_knob"),
    ],
)
def test_validate_stack_rejects_invalid_per_role_routing(role_cfg, expected_key):
    """Adversarial: invalid harness, URL scheme, sandbox backend/template, or pricing fails closed."""
    stack = {"bin-env": {}, "roles": {"delivery": {"advisor": role_cfg}}}
    err = ort.validate_stack(stack, MANIFEST)
    assert err is not None, f"expected validation error for {role_cfg!r}"
    assert err[0] == expected_key


def test_org_process_host_routes_distinct_harness_and_sandbox_per_role(tmp_path):
    """AT: OrgProcessHost injects per-role ORG_HARNESS/BASE_URL/SANDBOX/pricing into step and judge calls."""
    root = tmp_path / "org-root"
    root.mkdir()
    sessions = tmp_path / "sessions"
    host = ort.OrgProcessHost(
        root,
        sessions,
        env={
            "ORG_HARNESS": "openai-compat",
            "ORG_SANDBOX": "sandy",
            "ORG_SANDBOX_TEMPLATE": "default-box",
            "ORG_OPENAI_BASE_URL": "https://default.example.com/v1",
            "ORG_OPENAI_INPUT_USD_PER_1M": "0.5",
            "ORG_OPENAI_OUTPUT_USD_PER_1M": "1.5",
        },
    )
    stack = {
        "bin-env": {},
        "roles": {
            "delivery": {
                "advisor": {
                    "harness": "openai-compat",
                    "base_url": "https://advisor.example.com/v1",
                    "sandbox": "none",
                    "input_usd_per_1m": 0.25,
                    "output_usd_per_1m": 1.0,
                },
                "builder": {
                    "harness": "claude-code",
                    "sandbox": "sandy",
                    "sandbox_template": "builder-box",
                },
                "reviewer": {
                    "harness": "openai-compat",
                    "base_url": "https://judge.example.com/v1",
                    "sandbox": "none",
                },
            }
        },
    }
    host.bind_stack(stack, lambda _key: "delivery")

    advisor_req = it.StepRequest(
        key="advise",
        rel="advise",
        path="advise",
        command="agent-run",
        arguments=[],
        argv=["agent-run", "--role", "advisor", "--brief", "briefs/a.md"],
        role="advisor",
        brief="briefs/a.md",
        by="model",
        input={},
        limit=60,
        run_id="run-12345678",
    )
    advisor_env = host._env(advisor_req)
    assert advisor_env["ORG_HARNESS"] == "openai-compat"
    assert advisor_env["ORG_OPENAI_BASE_URL"] == "https://advisor.example.com/v1"
    assert advisor_env["ORG_SANDBOX"] == "none"
    assert "ORG_SANDBOX_TEMPLATE" not in advisor_env
    assert advisor_env["ORG_OPENAI_INPUT_USD_PER_1M"] == "0.25"
    assert advisor_env["ORG_OPENAI_OUTPUT_USD_PER_1M"] == "1.0"

    builder_req = it.StepRequest(
        key="code",
        rel="code",
        path="code",
        command="agent-run",
        arguments=[],
        argv=["agent-run", "--role", "builder", "--brief", "briefs/b.md"],
        role="builder",
        brief="briefs/b.md",
        by="model",
        input={},
        limit=60,
        run_id="run-12345678",
    )
    builder_env = host._env(builder_req)
    assert builder_env["ORG_HARNESS"] == "claude-code"
    assert builder_env["ORG_SANDBOX"] == "sandy"
    assert builder_env["ORG_SANDBOX_TEMPLATE"] == "builder-box"
    assert "ORG_OPENAI_BASE_URL" not in builder_env
    assert "ORG_OPENAI_INPUT_USD_PER_1M" not in builder_env
    assert "ORG_OPENAI_OUTPUT_USD_PER_1M" not in builder_env

    # Judge call routes via judge role's own stack entry
    judge_req = it.JudgeRequest(
        key="code",
        item=0,
        role="reviewer",
        rubric="criteria/r.md",
        argv=["agent-run", "--role", "reviewer", "--brief", "criteria/r.md"],
        input_file="",
        run_id="run-12345678",
        invocation=1,
    )
    judge_env = host._env(judge_req, item=0)
    assert judge_env["ORG_HARNESS"] == "openai-compat"
    assert judge_env["ORG_OPENAI_BASE_URL"] == "https://judge.example.com/v1"
    assert judge_env["ORG_SANDBOX"] == "none"
    assert judge_env["ORG_ITEM"] == "0"


def test_org_process_host_routes_sandyd_profile_and_clears_on_none(tmp_path):
    """AT: OrgProcessHost injects ORG_SANDBOX=sandyd, template and ORG_SANDYD_PROFILE per role."""
    root = tmp_path / "org-root"
    root.mkdir()
    sessions = tmp_path / "sessions"
    host = ort.OrgProcessHost(
        root,
        sessions,
        env={
            "ORG_SANDBOX": "sandyd",
            "ORG_SANDBOX_TEMPLATE": "profile:default",
            "ORG_SANDYD_PROFILE": "default-profile",
            "ORG_SANDYD_URL": "https://sandyd.example.com:8443",
        },
    )
    stack = {
        "bin-env": {},
        "roles": {
            "delivery": {
                "builder": {
                    "harness": "claude-code",
                    "sandbox": "sandyd",
                    "sandbox_template": "profile:claude",
                    "sandbox_profile": "forge-rw",
                },
                "advisor": {
                    "harness": "openai-compat",
                    "sandbox": "none",
                },
            }
        },
    }
    host.bind_stack(stack, lambda _key: "delivery")

    b_req = it.StepRequest(
        key="code", rel="code", path="code", command="agent-run", arguments=[],
        argv=["agent-run", "--role", "builder", "--brief", "briefs/b.md"],
        role="builder", brief="briefs/b.md", by="model", input={}, limit=60, run_id="run-12345678",
    )
    b_env = host._env(b_req)
    assert b_env["ORG_HARNESS"] == "claude-code"
    assert b_env["ORG_SANDBOX"] == "sandyd"
    assert b_env["ORG_SANDBOX_TEMPLATE"] == "profile:claude"
    assert b_env["ORG_SANDYD_PROFILE"] == "forge-rw"
    assert b_env["ORG_SANDYD_URL"] == "https://sandyd.example.com:8443"

    a_req = it.StepRequest(
        key="advise", rel="advise", path="advise", command="agent-run", arguments=[],
        argv=["agent-run", "--role", "advisor", "--brief", "briefs/a.md"],
        role="advisor", brief="briefs/a.md", by="model", input={}, limit=60, run_id="run-12345678",
    )
    a_env = host._env(a_req)
    assert a_env["ORG_SANDBOX"] == "none"
    assert "ORG_SANDBOX_TEMPLATE" not in a_env
    assert "ORG_SANDYD_PROFILE" not in a_env
