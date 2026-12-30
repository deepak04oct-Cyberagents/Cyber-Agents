"""
Chapter 1: Deterministic Guardrails & Safe Read-Only Security Tools.

This module enforces strict input validation (via Pydantic) and a narrow
tool allowlist so a language model can never pass shell commands, invalid
IPs, or unlisted tool names into your environment.
"""

from __future__ import annotations

import ipaddress
import re
import time
from typing import Any, Callable, Dict, Tuple, Type

from pydantic import BaseModel, Field, field_validator


# ---------------------------------------------------------------------------
# 1. Strict Input Schemas (Deterministic Guardrails)
# ---------------------------------------------------------------------------

class CheckIPArgs(BaseModel):
    """Validates that the model passes a real IPv4 or IPv6 address only."""

    ip: str = Field(..., description="A single IPv4 or IPv6 address to inspect.")

    @field_validator("ip")
    @classmethod
    def must_be_valid_ip(cls, value: str) -> str:
        cleaned = value.strip()
        # Rejects shell metacharacters, spaces, flags, or junk text automatically
        ipaddress.ip_address(cleaned)
        return cleaned


class CheckLogsArgs(BaseModel):
    """Validates log lookup queries with a strict IP and bounded time window."""

    ip: str = Field(..., description="Source IP address to look up in local logs.")
    hours: int = Field(default=24, ge=1, le=168, description="Lookback window (1 to 168 hours).")

    @field_validator("ip")
    @classmethod
    def must_be_valid_ip(cls, value: str) -> str:
        cleaned = value.strip()
        ipaddress.ip_address(cleaned)
        return cleaned


class CheckDomainArgs(BaseModel):
    """Validates a clean hostname with no protocol, path, or shell characters."""

    domain: str = Field(..., min_length=3, max_length=253)

    @field_validator("domain")
    @classmethod
    def must_be_valid_domain(cls, value: str) -> str:
        cleaned = value.strip().lower()
        pattern = r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.[a-z0-9-]{1,63})+$"
        if not re.match(pattern, cleaned):
            raise ValueError(f"Invalid domain format: {value!r}")
        return cleaned


# ---------------------------------------------------------------------------
# 2. Narrow, Read-Only Local Security Tools
# ---------------------------------------------------------------------------

LOCAL_BAD_IPS = {
    "185.220.101.4": "Known Tor exit node tied to credential stuffing",
    "45.155.205.9": "Flagged brute-force scanner in local threat feed",
}

LOCAL_BAD_DOMAINS = {
    "invoice-verify-now.example": "Reported phishing landing page",
    "login-reset-secure.example": "Credential harvesting clone",
}

LOCAL_AUTH_LOGS = {
    "185.220.101.4": {"failed_logins": 14, "target_user": "admin", "status": "locked"},
    "10.0.4.22": {"failed_logins": 2, "target_user": "dev_alex", "status": "ok"},
}


def check_ip(args: CheckIPArgs) -> str:
    """Checks an IP address against the local threat intelligence feed."""
    reason = LOCAL_BAD_IPS.get(args.ip)
    if reason:
        return f"MATCH: {args.ip} is on the local blocklist ({reason})."
    return f"CLEAN: {args.ip} was not found in the local blocklist."


def check_logs(args: CheckLogsArgs) -> str:
    """Queries the local authentication log store for recent login activity."""
    record = LOCAL_AUTH_LOGS.get(args.ip)
    if not record:
        return f"NO EVENTS: Zero auth events for {args.ip} in the last {args.hours}h."
    return (
        f"LOG HIT ({args.hours}h): {args.ip} had {record['failed_logins']} failed "
        f"logins against '{record['target_user']}' (status: {record['status']})."
    )


def check_domain(args: CheckDomainArgs) -> str:
    """Checks a domain name against the local phishing blocklist."""
    reason = LOCAL_BAD_DOMAINS.get(args.domain)
    if reason:
        return f"MATCH: {args.domain} is flagged ({reason})."
    return f"CLEAN: {args.domain} is not on the local phishing list."


# ---------------------------------------------------------------------------
# 3. Allowlist Registry & Safe Tool Runner
# ---------------------------------------------------------------------------

ToolEntry = Tuple[Type[BaseModel], Callable[[Any], str]]

ALLOWED_TOOLS: Dict[str, ToolEntry] = {
    "check_ip": (CheckIPArgs, check_ip),
    "check_logs": (CheckLogsArgs, check_logs),
    "check_domain": (CheckDomainArgs, check_domain),
}


def run_tool_safely(tool_name: str, raw_args: dict) -> Dict[str, Any]:
    """
    Executes a tool only if it passes both the allowlist and schema checks.
    Always returns a structured dict so every attempt can be audited.
    """
    started = time.perf_counter()

    if tool_name not in ALLOWED_TOOLS:
        return {
            "ok": False,
            "tool": tool_name,
            "output": f"BLOCKED: Tool '{tool_name}' is not on the allowlist.",
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
        }

    schema_cls, func = ALLOWED_TOOLS[tool_name]
    try:
        validated_args = schema_cls(**raw_args)
    except Exception as err:
        return {
            "ok": False,
            "tool": tool_name,
            "output": f"INVALID ARGS: {err}",
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
        }

    output = func(validated_args)
    return {
        "ok": True,
        "tool": tool_name,
        "output": output,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
    }
