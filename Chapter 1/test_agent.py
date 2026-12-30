"""Unit tests verifying Chapter 1 guardrails and circuit breakers."""

from agent import make_mock_model, run_agent
from guardrails import run_tool_safely


def test_blocks_unlisted_tool():
    res = run_tool_safely("run_shell", {"cmd": "rm -rf /"})
    assert res["ok"] is False
    assert "BLOCKED" in res["output"]


def test_blocks_shell_injection_in_ip():
    res = run_tool_safely("check_ip", {"ip": "185.220.101.4; rm -rf /"})
    assert res["ok"] is False
    assert "INVALID ARGS" in res["output"]


def test_blocks_invalid_domain_injection():
    res = run_tool_safely("check_domain", {"domain": "evil.com && whoami"})
    assert res["ok"] is False
    assert "INVALID ARGS" in res["output"]


def test_valid_bad_ip_returns_match():
    res = run_tool_safely("check_ip", {"ip": "185.220.101.4"})
    assert res["ok"] is True
    assert "MATCH:" in res["output"]


def test_mock_agent_completes_with_evidence():
    res = run_agent("Alert: failed SSH login from 185.220.101.4", make_mock_model(), max_steps=5)
    assert res["status"] == "COMPLETED"
    assert res["verdict"] == "MALICIOUS"
    assert res["steps_used"] == 3
    assert len(res["trace"]) == 2


def test_circuit_breaker_stops_runaway_loop():
    def stuck_model(_history):
        return {"done": False, "tool": "check_ip", "args": {"ip": "185.220.101.4"}}

    res = run_agent("Alert: loop test", stuck_model, max_steps=4)
    assert res["status"] == "ESCALATED"
    assert res["steps_used"] == 4
    assert "Circuit breaker" in res["final_report"]
