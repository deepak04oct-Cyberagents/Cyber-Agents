# Chapter 2 Companion Code: Local Open-Weights Router & Log Slicer

This folder holds the complete runnable Python project for **Chapter 2: Running Open-Weights Models Without Leaking Secrets** from *Build Your Own Cyber Agent: A Hands-On Field Guide*.

## Folder Structure

```text
chapter-02/code/
├── redactor.py         # Deterministic secret redactor & context-safe log slicer
├── router.py           # 8B vs. 32B local model router (Ollama, vLLM, and mock)
├── bench.py            # CLI script to test slicing and routing side by side
├── test_chapter2.py    # Pytest suite verifying redaction, slicing, and routing
├── requirements.txt    # Minimal dependencies (pydantic, httpx, pytest)
└── README.md           # Setup and run instructions
```

## Quick Start

### 1. Install dependencies
```bash
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Run the offline router demo
```bash
python bench.py --backend mock
```

### 3. Run against local Ollama (laptop / dev machine)
```bash
ollama pull llama3.1:8b
ollama pull qwen2.5-coder:32b
python bench.py --backend ollama --host http://localhost:11434
```

### 4. Run against local vLLM (team GPU server)
```bash
python bench.py --backend vllm --host http://localhost:8000
```

### 5. Run unit tests
```bash
pytest -v
```
