"""
Chapter 2: Local Open-Weights Model Router (Ollama, vLLM, and Offline Mock).

Routes fast, simple triage tasks to a small 8B model and sends complex code
or multi-step forensics to a heavier 32B model, all on localhost / private LAN.
"""

from __future__ import annotations

import time
from typing import Any, Dict, Literal

import httpx
from pydantic import BaseModel, Field

from redactor import redact_secrets

ModelTier = Literal["fast_8b", "heavy_32b"]


class SecurityTask(BaseModel):
    task_type: Literal["triage", "log_summary", "code_review", "cve_hunt"]
    prompt: str = Field(..., min_length=1)
    max_tokens: int = Field(default=400, ge=32, le=4096)


MODEL_MAP: Dict[str, Dict[ModelTier, str]] = {
    "ollama": {
        "fast_8b": "llama3.1:8b",
        "heavy_32b": "qwen2.5-coder:32b",
    },
    "vllm": {
        "fast_8b": "meta-llama/Llama-3.1-8B-Instruct",
        "heavy_32b": "Qwen/Qwen2.5-Coder-32B-Instruct",
    },
    "mock": {
        "fast_8b": "mock-8b-fast",
        "heavy_32b": "mock-32b-deep",
    },
}


def pick_model_tier(task: SecurityTask) -> ModelTier:
    """Deterministic router: small model for triage, big model for deep reasoning."""
    if task.task_type in ("code_review", "cve_hunt"):
        return "heavy_32b"
    if len(task.prompt) > 2500:
        return "heavy_32b"
    return "fast_8b"


def call_local_model(
    task: SecurityTask,
    backend: Literal["mock", "ollama", "vllm"] = "mock",
    host: str = "http://localhost:11434",
) -> Dict[str, Any]:
    """Redacts secrets, selects the right tier, and runs local inference."""
    tier = pick_model_tier(task)
    model_name = MODEL_MAP[backend][tier]
    safe_prompt = redact_secrets(task.prompt)
    started = time.perf_counter()

    if backend == "mock":
        answer = (
            f"[{model_name}] Completed {task.task_type} safely. "
            f"Prompt length={len(safe_prompt)} chars."
        )
    elif backend == "ollama":
        resp = httpx.post(
            f"{host}/api/generate",
            json={"model": model_name, "prompt": safe_prompt, "stream": False},
            timeout=90.0,
        )
        resp.raise_for_status()
        answer = resp.json().get("response", "").strip()
    else:
        # vLLM serves an OpenAI-compatible API right on your private LAN
        resp = httpx.post(
            f"{host}/v1/chat/completions",
            json={
                "model": model_name,
                "messages": [{"role": "user", "content": safe_prompt}],
                "max_tokens": task.max_tokens,
                "temperature": 0.1,
            },
            timeout=90.0,
        )
        resp.raise_for_status()
        answer = resp.json()["choices"][0]["message"]["content"].strip()

    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    return {
        "backend": backend,
        "tier": tier,
        "model": model_name,
        "elapsed_ms": elapsed_ms,
        "redacted_prompt_preview": safe_prompt[:120],
        "response": answer,
    }
