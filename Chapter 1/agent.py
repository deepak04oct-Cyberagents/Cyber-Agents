"""
Chapter 1: Bounded Cyber Agent Loop with Hard Circuit Breakers & Audit Trace.

Run in offline demo mode (no model download required):
    python agent.py --alert "Suspicious login from 185.220.101.4"

Run against a local Ollama server (localhost:11434):
    python agent.py --mode ollama --model llama3.1:8b --alert "Suspicious login from 185.220.101.4"
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any, Callable, Dict, List

import httpx

from guardrails import ALLOWED_TOOLS, run_tool_safely

SYSTEM_PROMPT = """You are a careful, read-only security triage agent.
You must respond with valid JSON only. No extra prose outside JSON.

Available tools:
- check_ip: {"ip": "<IPv4 or IPv6>"}
- check_logs: {"ip": "<IPv4 or IPv6>", "hours": 24}
- check_domain: {"domain": "<hostname>"}

To call a tool, reply with:
{"done": false, "tool": "<tool_name>", "args": {...}}

Once you have enough evidence, reply with:
{"done": true, "verdict": "MALICIOUS|SUSPICIOUS|BENIGN", "final_report": "<short proof>"}
"""


def run_agent(
    alert_text: str,
    model_decide: Callable[[List[Dict[str, Any]]], Dict[str, Any]],
    max_steps: int = 5,
    trace_path: Path | None = None,
) -> Dict[str, Any]:
    """
    Runs a bounded Observe -> Plan -> Act -> Verify loop.
    Stops immediately and escalates to a human if max_steps is reached.
    """
    history: List[Dict[str, Any]] = [{"role": "user", "content": alert_text}]
    audit_trace: List[Dict[str, Any]] = []

    for step in range(1, max_steps + 1):
        action = model_decide(history)

        if action.get("done"):
            result = {
                "status": "COMPLETED",
                "steps_used": step,
                "verdict": action.get("verdict", "UNKNOWN"),
                "final_report": action.get("final_report", ""),
                "trace": audit_trace,
            }
            _save_trace(trace_path, result)
            return result

        tool_name = str(action.get("tool", ""))
        raw_args = action.get("args", {})
        if not isinstance(raw_args, dict):
            raw_args = {}

        tool_result = run_tool_safely(tool_name, raw_args)
        audit_trace.append({
            "step": step,
            "requested_tool": tool_name,
            "requested_args": raw_args,
            **tool_result,
        })
        history.append({
            "role": "tool",
            "step": step,
            "tool": tool_name,
            "output": tool_result["output"],
        })

    escalated = {
        "status": "ESCALATED",
        "steps_used": max_steps,
        "verdict": "NEEDS_HUMAN_REVIEW",
        "final_report": f"Circuit breaker tripped after {max_steps} steps.",
        "trace": audit_trace,
    }
    _save_trace(trace_path, escalated)
    return escalated


def _save_trace(trace_path: Path | None, payload: Dict[str, Any]) -> None:
    if trace_path is not None:
        trace_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


# ---------------------------------------------------------------------------
# Backends: Offline Mock Model (for instant testing) & Local Ollama Server
# ---------------------------------------------------------------------------

def make_mock_model() -> Callable[[List[Dict[str, Any]]], Dict[str, Any]]:
    """Simulates a 3-step triage agent so readers can test the loop offline."""

    def decide(history: List[Dict[str, Any]]) -> Dict[str, Any]:
        alert = history[0]["content"]
        ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", alert)
        ip = ip_match.group(0) if ip_match else "185.220.101.4"
        tool_steps = [h for h in history if h["role"] == "tool"]

        if len(tool_steps) == 0:
            return {"done": False, "tool": "check_ip", "args": {"ip": ip}}
        if len(tool_steps) == 1:
            return {"done": False, "tool": "check_logs", "args": {"ip": ip, "hours": 24}}

        evidence = " | ".join(s["output"] for s in tool_steps)
        verdict = "MALICIOUS" if "MATCH:" in evidence else "BENIGN"
        return {
            "done": True,
            "verdict": verdict,
            "final_report": f"Triage complete for {ip}. Evidence: {evidence}",
        }

    return decide


def make_ollama_model(model_name: str, host: str = "http://localhost:11434") -> Callable:
    """Calls a local Ollama server over localhost so zero data leaves your LAN."""

    def decide(history: List[Dict[str, Any]]) -> Dict[str, Any]:
        messages = [{"role": "system", "content": SYSTEM_PROMPT}]
        for item in history:
            if item["role"] == "tool":
                messages.append({
                    "role": "user",
                    "content": f"Tool '{item['tool']}' returned: {item['output']}",
                })
            else:
                messages.append(item)

        resp = httpx.post(
            f"{host}/api/chat",
            json={"model": model_name, "messages": messages, "format": "json", "stream": False},
            timeout=60.0,
        )
        resp.raise_for_status()
        content = resp.json()["message"]["content"]
        return json.loads(content)

    return decide


def main() -> None:
    parser = argparse.ArgumentParser(description="Chapter 1: Safe Cyber Agent Demo")
    parser.add_argument("--alert", default="Suspicious login from 185.220.101.4")
    parser.add_argument("--mode", choices=["mock", "ollama"], default="mock")
    parser.add_argument("--model", default="llama3.1:8b")
    parser.add_argument("--max-steps", type=int, default=5)
    parser.add_argument("--trace", default="trace.json")
    args = parser.parse_args()

    model_fn = make_mock_model() if args.mode == "mock" else make_ollama_model(args.model)
    result = run_agent(
        alert_text=args.alert,
        model_decide=model_fn,
        max_steps=args.max_steps,
        trace_path=Path(args.trace),
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
