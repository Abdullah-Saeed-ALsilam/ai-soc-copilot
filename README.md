# AI SOC Analyst Copilot

A multi-agent system that triages security alerts, enriches them with threat intelligence, maps them to MITRE ATT&CK and writes incident reports. It ships with a REST API, a Streamlit dashboard and a Docker Compose setup.

> **Status:** v1.0, a portfolio project built with a company-style workflow (issues, branches, pull requests, CI). It runs on **synthetic** alerts, not on production traffic.

![Dashboard](docs/images/dashboard.png)

## How it works

```mermaid
flowchart LR
    A[Security alert] --> B[Enrichment<br/>AbuseIPDB]
    B --> C[Triage<br/>Gemini via LangGraph]
    C --> D[ATT&CK mapping<br/>local JSON]
    D --> E[Report<br/>Gemini + templates]
    E --> F[(SQLite)]
    F --> G[FastAPI]
    G --> H[Streamlit dashboard]
```

| Step | What it does | Uses an LLM |
|---|---|---|
| Enrichment | Looks up public source IPs on AbuseIPDB; private IPs and missing keys are skipped safely | No |
| Triage | Returns verdict, category, severity and reasoning as structured output | Yes |
| ATT&CK mapping | Maps the category to a technique from a local JSON file, so IDs are never invented | No |
| Report | The model writes the summary and the response steps; code renders evidence, threat intel and the technique | Partly |

Design choices:
- **Deterministic where it matters.** Technique IDs and the evidence section come from code and data, not from the model.
- **Benign alerts get no report.**
- **Everything is testable offline.** The tests use fake models and a temporary database, so CI needs no API keys.

## Quick start

### With Docker

```bash
cp .env.example .env        # then add your own keys
docker compose up --build
```

- API docs: http://localhost:8000/docs
- Dashboard: http://localhost:8501

Fill the database with demo alerts:

```bash
docker compose run --rm api sh -c "python scripts/generate_logs.py && python -m scripts.run_triage 10"
```

### Locally

```bash
python -m venv venv
venv\Scripts\activate           # Windows (source venv/bin/activate on Linux/macOS)
pip install -r requirements.txt
cp .env.example .env            # then add your own keys

python scripts/generate_logs.py
python -m scripts.run_triage 10
uvicorn api.main:app --reload   # terminal 1
streamlit run dashboard/app.py  # terminal 2
```

### Configuration (`.env`)

| Variable | Purpose |
|---|---|
| `GOOGLE_API_KEY` | Gemini API key (required for triage and reports) |
| `GEMINI_MODEL` | Model name (default `gemini-3.5-flash-lite`) |
| `ABUSEIPDB_API_KEY` | Optional; without it, IP enrichment is skipped |

## API

| Method | Endpoint | Description |
|---|---|---|
| POST | `/alerts` | Run the full pipeline on a new alert and store the result |
| GET | `/alerts` | List alerts (filters: `verdict`, `severity`, `limit`) |
| GET | `/alerts/{id}` | One alert with verdict, enrichment, technique and report |
| GET | `/alerts/{id}/report` | The incident report |
| GET | `/stats` | Counts by verdict, severity and category |
| GET | `/health` | Health check |

Example:

```bash
curl -X POST http://localhost:8000/alerts \
  -H "Content-Type: application/json" \
  -d '{"timestamp":"2026-12-27T10:00:00","source_ip":"203.0.113.45","message":"147 failed SSH logins for root from 203.0.113.45 in 2 minutes"}'
```

![Swagger UI](docs/images/swagger_overview.png)
![POST /alerts](docs/images/post_alert.png)

## Evaluation

Measured on 100 synthetic alerts (seed 42) with `gemini-3.5-flash-lite`, triage step only:

| Metric | Result |
|---|---|
| Accuracy | 99.0% |
| Recall (detection rate) | 100.0% |
| Precision | 98.1% |
| False positive rate | 2.1% |

The single error was a lone blocked connection attempt classified as malicious. Details and the confusion matrix: [docs/evaluation.md](docs/evaluation.md). Reproduce with:

```bash
python -m scripts.evaluate 100
```

**Read these numbers carefully.** The data is synthetic and templated, the sample is small, and only the triage step is measured. They show the pipeline works end to end, not that it will perform like this on real traffic.

## Sample report

See [docs/sample_incident_report.md](docs/sample_incident_report.md).

## Project structure

```
agents/      enrichment, triage, mapping, report and the LangGraph pipeline
api/         FastAPI application
dashboard/   Streamlit app and API client
storage/     SQLite persistence
scripts/     alert generator, batch runner, evaluation
tests/       unit and API tests (no network or keys required)
docs/        evaluation, sample report, screenshots
```

## Development

```bash
pip install -r requirements.txt pytest ruff
ruff check .
pytest
```

Work happens on feature branches and pull requests; CI runs lint, tests and a Docker build on every PR.

## Limitations

- Synthetic data only; no real log sources are connected.
- The ATT&CK mapping covers three techniques (brute force, port scanning, PowerShell).
- No authentication on the API; it is meant for local use.
- Enrichment depends on AbuseIPDB free-tier limits.
- Alerts are processed one at a time; there is no queue.

## License

MIT, see [LICENSE](LICENSE).