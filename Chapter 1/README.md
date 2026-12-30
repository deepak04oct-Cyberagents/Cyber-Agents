# Chapter 1 Companion Code: Safe Cyber Agent Lab

This folder holds the complete, runnable Python project for **Chapter 1: Why Most Security Bots Fail (And How Yours Won't)** from *Build Your Own Cyber Agent: A Hands-On Field Guide*.

In the book, you read the core security snippets and follow the architecture through **Figures 1.1 to 1.7**. Here, you get the full working lab, local Ollama connector, audit trace writer, and unit tests.

## Folder Structure

```text
chapter-01/code/
├── agent.py            # Bounded agent loop, circuit breaker, mock + Ollama backends
├── guardrails.py       # Pydantic input schemas, read-only tools, strict allowlist
├── test_agent.py       # Pytest suite testing injection blocks and loop limits
├── requirements.txt    # Minimal dependencies (pydantic, httpx, pytest)
└── README.md           # Setup, run commands, and lab exercises
```

## Quick Start (2 Minutes)

### 1. Create a virtual environment and install packages

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

**Windows (PowerShell):**
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Run the offline demo (no GPU or model download needed)

```bash
python agent.py --alert "Suspicious SSH login from 185.220.101.4"
```

This runs the full **Observe -> Plan -> Act -> Verify** loop using the built-in mock decision backend and saves a full audit trail to `trace.json`.

### 3. Run with a real local open-weights model (Ollama)

Install [Ollama](https://ollama.com), pull a local 8B model, and point `agent.py` at `localhost:11434`:

```bash
ollama pull llama3.1:8b
python agent.py --mode ollama --model llama3.1:8b --alert "Suspicious SSH login from 185.220.101.4"
```

Zero data leaves your machine.

### 4. Run the guardrail and circuit-breaker tests

```bash
pytest -v
```

You should see all 6 tests pass, proving that:
* Unlisted tools like `run_shell` get blocked immediately.
* Shell injection payloads inside IPs or domains fail Pydantic validation.
* A stuck model hits `max_steps` and escalates cleanly instead of looping forever.

## Try the Chapter 1 Exercises

1. **Test a prompt-injection payload:** Run `python -c "from guardrails import run_tool_safely; print(run_tool_safely('check_ip', {'ip': '1.2.3.4 && cat /etc/passwd'}))"` and inspect the blocked response.
2. **Trip the circuit breaker:** Run `python agent.py --max-steps 1` and open `trace.json` to see how the escalation record looks.
3. **Add a new read-only tool:** Add a `check_hash` tool in `guardrails.py` that accepts only a 64-character SHA-256 hex string, register it in `ALLOWED_TOOLS`, and write a new test in `test_agent.py`.
