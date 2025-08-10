## AI Pentest Agent (FastAPI)

Minimal, non‑invasive OWASP Top 10 heuristic scanner with GPT summary and PDF export.

### What it does
- Crawls target site (same‑origin) and runs heuristic checks for OWASP Top 10 areas
- Optional async TCP port scan of the target host
- Generates an AI executive summary and prioritized remediation (requires OpenAI key)
- Exports a PDF report (with severity chart and, if enabled, open ports section)

### IMPORTANT and Legal
- Non‑invasive by design (GET requests + static analysis + safe probes). No destructive payloads.
- Only scan assets you own or are explicitly authorized to test.
- Results are heuristic; use as a quick triage, not a substitute for a formal pentest.

### Requirements
- Python 3.10+
- Optional: `OPENAI_API_KEY` env var for AI summaries

### Setup
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
# Optional for AI summaries
export OPENAI_API_KEY=sk-...           # do NOT commit this
# Optional: choose model (defaults to gpt-5, fallback gpt-4o-mini)
export OPENAI_MODEL=gpt-5
```

### Run
```bash
uvicorn app.main:app --reload --port 8000
```
Browse: `http://localhost:8000`

### Using the App
- Enter the target URL
- Optionally provide an OpenAI API key (masked, sent only for this request)
- Optionally enable Port Scan (uses a curated common set if ports are blank)
- Submit and wait for the report; you can preview and download the PDF

### Output
- PDF report is saved under `reports/` (ignored by git)
- Web UI shows severity distribution and an open ports diagram (if port scan is enabled)

### Git Hygiene (avoid secrets)
- A `.gitignore` is included to exclude:
  - Virtualenvs (`.venv/`), local env files (`.env`, `*.env`, `.env.*`)
  - OS/editor junk, logs, caches
  - Generated reports (`reports/`, `*.pdf`)
- Never hardcode API keys; set them via environment variables or use your shell’s secrets manager.
- Before committing, you can run a basic scan for secrets:
  ```bash
  # Examples (optional tools)
  git status
  git diff --staged | grep -i "api_key\|secret\|password" || true
  # or with trufflehog (if installed):
  trufflehog git file://$(pwd) --since-commit $(git rev-list --max-parents=0 HEAD)
  ```

### Notes & Limits
- Heuristics include: security headers, CSP/CORS checks, cookies flags, HTTPS/HSTS, mixed content, directory listing hints, exposed files (`/.env`, `/.git/HEAD`), version checks (jQuery/Bootstrap), CSRF/login form hints, SSRF/open-redirect params, basic reflected input and SQL error‑based probes, logging/monitoring hints. Optional async TCP port scan.
- Scanning depth/limits are tuned for a balanced default; adjust in code if needed.

### Disclaimer
For educational and authorized use only. Authors are not responsible for misuse or damage.
