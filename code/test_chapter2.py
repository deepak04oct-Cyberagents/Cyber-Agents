"""Unit tests for Chapter 2: Secret Redaction, Log Slicing, and Model Routing."""

from redactor import redact_secrets, slice_security_logs
from router import SecurityTask, call_local_model, pick_model_tier


def test_redacts_aws_and_bearer_secrets():
    raw = "key=AKIA1234567890ABCDEF header=Bearer abcdef1234567890xyz"
    cleaned = redact_secrets(raw)
    assert "AKIA1234567890ABCDEF" not in cleaned
    assert "abcdef1234567890xyz" not in cleaned
    assert "[REDACTED_AWS_ACCESS_KEY]" in cleaned
    assert "[REDACTED_BEARER_TOKEN]" in cleaned


def test_log_slicer_filters_noise_and_respects_budget():
    lines = ["INFO heartbeat ok"] * 500 + [
        "WARN sshd Failed password for root from 185.220.101.4",
        "ERROR unauthorized access using AKIA9999888877776666",
    ]
    out = slice_security_logs(lines, max_chars=400)
    assert "Failed password" in out
    assert "AKIA9999888877776666" not in out
    assert "[REDACTED_AWS_ACCESS_KEY]" in out
    assert len(out) <= 400


def test_router_picks_fast_for_triage_and_heavy_for_code():
    t1 = SecurityTask(task_type="triage", prompt="Check IP 185.220.101.4")
    t2 = SecurityTask(task_type="code_review", prompt="Trace SQL injection in login.py")
    assert pick_model_tier(t1) == "fast_8b"
    assert pick_model_tier(t2) == "heavy_32b"


def test_router_escalates_large_triage_prompts():
    big_task = SecurityTask(task_type="log_summary", prompt="x" * 3000)
    assert pick_model_tier(big_task) == "heavy_32b"


def test_mock_call_redacts_before_inference():
    task = SecurityTask(task_type="triage", prompt="Leak check: AKIA1111222233334444")
    res = call_local_model(task, backend="mock")
    assert res["tier"] == "fast_8b"
    assert "AKIA1111222233334444" not in res["redacted_prompt_preview"]
    assert "[REDACTED_AWS_ACCESS_KEY]" in res["redacted_prompt_preview"]
