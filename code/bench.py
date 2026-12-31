"""
Chapter 2 CLI Demo: Test secret redaction, log slicing, and model routing.

Run offline:
    python bench.py --backend mock

Run with Ollama:
    python bench.py --backend ollama --host http://localhost:11434

Run with vLLM:
    python bench.py --backend vllm --host http://localhost:8000
"""

from __future__ import annotations

import argparse
import json

from redactor import slice_security_logs
from router import SecurityTask, call_local_model

SAMPLE_LOGS = [
    "2026-11-30 02:10:01 INFO healthcheck ok",
    "2026-11-30 02:10:02 INFO healthcheck ok",
    "2026-11-30 02:11:15 INFO user=dev_alex token=Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
    "2026-11-30 02:11:16 WARN sshd Failed password for admin from 185.220.101.4",
    "2026-11-30 02:11:17 WARN sshd Failed password for admin from 185.220.101.4",
    "2026-11-30 02:11:20 ERROR db query denied for AKIA1234567890ABCDEF",
]


def main() -> None:
    parser = argparse.ArgumentParser(description="Chapter 2: Local Model Router Demo")
    parser.add_argument("--backend", choices=["mock", "ollama", "vllm"], default="mock")
    parser.add_argument("--host", default="http://localhost:11434")
    args = parser.parse_args()

    sliced = slice_security_logs(SAMPLE_LOGS, max_chars=800)

    tasks = [
        SecurityTask(task_type="triage", prompt=f"Triage these logs:\n{sliced}"),
        SecurityTask(
            task_type="code_review",
            prompt="Check for SQLi: cursor.execute(f'SELECT * FROM users WHERE id={user_id}')",
        ),
    ]

    results = [call_local_model(t, backend=args.backend, host=args.host) for t in tasks]
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
