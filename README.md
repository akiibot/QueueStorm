# QueueStorm Ticket Sorter

CRM ticket triage service — SUST CSE Carnival 2026, Codex Community Hackathon, Mock Preliminary Round.

Reads one customer support message and returns: case type, severity, owning department, a safe one-sentence agent summary, a human-review flag, and a confidence score.

---

## Architecture

Hybrid classifier with three layers of safety:

1. **Primary — Gemini 2.0 Flash (Vertex AI):** classifies the message via a structured JSON-mode prompt (no markdown fence stripping needed). Authenticated via Google service account OAuth2 Bearer token — no API key in the URL. 8-second client timeout keeps the service inside the 30-second SLA.

2. **Fallback — deterministic rules engine:** if Gemini fails, times out, returns malformed JSON, or returns an enum value outside the spec, the rules engine classifies instead. Zero latency, zero dependencies, zero downtime risk. Covers English and Bengali (Unicode + transliterated).

3. **Safety passes (always run, regardless of engine):**
   - `sanitize_summary()` — regex-blocks any agent_summary that asks the customer to share a PIN, OTP, password, or card number.
   - `injection_override()` — independently re-scans the raw message for credential-harvesting keywords and force-escalates to `phishing_or_social_engineering / critical`, preventing prompt-injection via the message field.
   - `derive_department()` — deterministically enforces the spec department mapping so the LLM cannot route to the wrong team.

---

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Service health check — responds within 10 s |
| POST | `/sort-ticket` | Classify one ticket — responds within 30 s |

### Request

```json
{
  "ticket_id": "T-001",
  "channel": "app",
  "locale": "en",
  "message": "I sent 5000 taka to a wrong number this morning, please help me get it back"
}
```

### Response

```json
{
  "ticket_id": "T-001",
  "case_type": "wrong_transfer",
  "severity": "high",
  "department": "dispute_resolution",
  "agent_summary": "Customer reports sending money to the wrong recipient and requests recovery.",
  "human_review_required": true,
  "confidence": 0.92
}
```

---

## Environment variables

| Variable | Required | Default | Notes |
|---|---|---|---|
| `GOOGLE_SERVICE_ACCOUNT_JSON` | No | — | Full service account JSON as a single-line string. Falls back to rules-only if unset. |
| `VERTEX_AI_PROJECT` | No | `imprnt-ai` | GCP project ID |
| `VERTEX_AI_LOCATION` | No | `us-central1` | Vertex AI region |
| `GEMINI_MODEL` | No | `gemini-2.0-flash-001` | Vertex AI model name |
| `GEMINI_TIMEOUT_SECONDS` | No | `8` | Gemini client timeout |

**No secrets are committed to this repository.**

---

## Run locally

```bash
git clone <repo-url>
cd queuestorm
pip install -r requirements.txt

# Optional — omit to run rules-only
export GOOGLE_SERVICE_ACCOUNT_JSON="$(cat /path/to/service-account.json | tr -d '\n')"

uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Test:

```bash
curl http://localhost:8000/health

curl -X POST http://localhost:8000/sort-ticket \
  -H "Content-Type: application/json" \
  -d '{"ticket_id":"T-001","message":"I sent 5000 taka to a wrong number this morning"}'
```

---

## Run tests

```bash
pip install -r requirements.txt
pytest tests/ -v
```

Tests run against the rules-based fallback only (no credentials needed in CI).

---

## Deploy to Render (runbook)

1. Push this repo to a **public** GitHub repository.
2. On [render.com](https://render.com), click **New → Web Service** and connect the repo.
3. Render will auto-detect `render.yaml` and pre-fill build/start commands.
   - Build: `pip install -r requirements.txt`
   - Start: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
4. In the Render dashboard → **Environment**, add:
   - `GOOGLE_SERVICE_ACCOUNT_JSON` = paste the full service account JSON as a **single line** (use `cat key.json | tr -d '\n'` to flatten it).
5. Click **Deploy**. Wait for the build to finish.
6. Confirm: `curl https://<your-app>.onrender.com/health` returns `{"status":"ok",...}`.
7. **Warm-up:** Render free tier cold-starts after inactivity. Hit `/health` once manually right before submitting the form.

---

## Deploy via Docker (local replication)

```bash
docker build -t queuestorm .

docker run -p 8000:8000 \
  -e GOOGLE_SERVICE_ACCOUNT_JSON="$(cat /path/to/service-account.json | tr -d '\n')" \
  queuestorm
```

---

## LLM usage

**Yes** — Google Gemini (`gemini-2.0-flash-001`) via Vertex AI, with a deterministic rules-based fallback. See Architecture above.

---

## Known design decisions

- `human_review_required` is `true` for `high` or `critical` severity, or any phishing case — matching the provided example response.
- Department routing for `refund_request` is severity-aware: `low` → `customer_support`, `medium/high/critical` → `dispute_resolution`.
- The service never surfaces internal exceptions to callers — all Gemini errors are caught and fall through to the rules engine.
