# Starter — Vulnerable Bookstore

⚠️ **This app contains INTENTIONAL vulnerabilities** for the scan-and-fix exercise.
Do **not** deploy it or reuse this code in real projects. The planted issues are listed
in the header of `main.py` — that's your answer key.

## Setup
```bash
pip install -r requirements.txt
pytest                      # 3 tests should pass
uvicorn main:app --reload   # http://localhost:8000  (docs at /docs)
```

## Scan
```bash
semgrep scan --config auto                       # registry rules
semgrep scan --config semgrep/ .                 # custom hardcoded-secrets rule
pip-audit -r requirements.txt                    # known CVEs in dependencies
```
Before/after results are in `scans/`; the writeup is `writeup.md`.

## Configuration (environment variables)
See `.env.example`. `BOOKSTORE_API_KEY`, `BOOKSTORE_ADMIN_TOKEN`,
`BOOKSTORE_ALLOWED_ORIGINS` (comma-separated, default `http://localhost:8000`),
`OLLAMA_URL`, `OLLAMA_MODEL` (default `llama3.1:8b`).

## Prompt-injection demo
```bash
ollama pull llama3.1:8b
python tools/injection_demo.py   # writes evidence/injection-results.md
```

## Endpoints
- `GET /books?q=...`, `GET /books/{id}`
- `POST /reviews` `{ "book_id": 1, "text": ... }`, `GET /reviews/{id}`
- `POST /summarize-review` `{ "text": ... }` — needs Ollama running (`llama3.1:8b`) for
  the prompt-injection exercise

## Files
- `main.py` — the vulnerable app (planted-issue list in the header)
- `static/index.html` — frontend with an XSS sink
- `test_main.py` — pytest suite (non-LLM paths)
