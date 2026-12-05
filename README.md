# AI SOC

A defensive, portfolio-oriented SOC triage demo. Phase 1 ingests simulated,
normalized alerts, groups alerts by entity and time, assigns a transparent
baseline risk score, and presents incidents in a small analyst queue. All
response steps are suggestions only; this MVP does not execute actions.

## Architecture and data flow

```mermaid
flowchart LR
    S[Simulated JSON replay] --> N[Alert validation / normalization]
    N --> C[Entity + time-window correlation]
    C --> P[Explainable baseline priority score]
    P --> DB[(PostgreSQL)]
    DB --> API[FastAPI incident API]
    API --> UI[React analyst queue]
```

In the full design, Wazuh, Suricata, and ELK adapters feed the same normalized
alert contract. Redis will support asynchronous enrichment and caching; an
ATT&CK/playbook knowledge base and a provider-agnostic LLM wrapper will support
evidence-grounded investigations. Those components are intentionally deferred
from this first slice.

## Project structure

```text
backend/
  app/
    api.py                 # Alert ingestion and incident endpoints
    correlation.py         # Entity/time grouping and baseline scoring
    database.py            # Async SQLAlchemy/PostgreSQL setup
    main.py                # FastAPI application
    models.py              # Persistence models
    schemas.py             # Validated API contracts
  tests/
    test_correlation.py
  Dockerfile
  pyproject.toml
frontend/
  src/
    App.tsx                # Incident queue and selected incident details
    main.tsx
    styles.css
  Dockerfile
  package.json
  vite.config.ts
samples/
  brute-force-lateral-movement.json
tools/
  replay_demo.py
docker-compose.yml
```

## Phase-wise build plan

1. **MVP (this phase):** normalized alert intake, entity/time correlation,
   explainable rule-based scoring, simulated replay, PostgreSQL persistence,
   and a basic React incident queue.
2. **Ingestion and operations:** Wazuh/Suricata/ELK adapters, resilient replay,
   Redis-backed asynchronous processing, and ingestion metrics.
3. **Investigation context:** enrichment providers with cache/offline data,
   asset inventory, and ATT&CK STIX mapping and visualization.
4. **ML triage:** trained risk model, analyst feedback, SHAP explanations, and
   evaluation on labeled public data.
5. **LLM + RAG:** Claude-default provider abstraction with an Ollama option,
   retrieved runbooks, validated structured output, evidence checks, and
   prompt-injection defenses.
6. **Hardening and evaluation:** auth/RBAC, migrations, CI, metrics, quality
   evaluation, limitations, and a polished demo.

## Run the MVP

Requirements: Docker Compose. Start the API, PostgreSQL, and frontend:

```powershell
docker compose up --build
```

Open <http://localhost:5173>, then in another terminal replay the simulated
sequence:

```powershell
python tools\replay_demo.py
```

The replay represents repeated authentication failures followed by a remote
logon and suspicious process alert against the same simulated server. It uses
documentation-only IP addresses and sends no traffic to those addresses.
Refresh the queue to see the grouped incident. The API docs are at
<http://localhost:8000/docs>.

The default correlation window is 15 minutes. The risk score is
`max severity points + 5 points per additional alert`, capped at 100; the API
returns the score components so analysts can inspect the reason. The demo
correlates on the first available entity in this order: host, user, source IP,
destination IP.

## Dashboard workspaces

The left navigation opens the incident console, investigation workspace, asset
inventory, and recent telemetry. Queue filtering, global search (`Ctrl+K`),
priority notifications, incident feedback, and refresh controls are interactive.
The investigation workspace requests validated, evidence-cited analysis from the
configured LLM provider; without a provider key it displays the API error
instead of presenting a fabricated summary. Response recommendations remain
suggestions and are never executed.

The asset inventory is read from `samples/asset-inventory.csv`. The telemetry
workspace uses `GET /api/alerts?limit=200` (up to 500 alerts), and the complete
configured inventory is available at `GET /api/assets`.

## Deploy with Render

The repository includes a Render Blueprint at `render.yaml`. It creates:

- `ai-soc-vsai2406-api-mibj`: FastAPI Docker web service
- `ai-soc-vsai2406-mibj`: React/Vite static site

**Live deployment**

- Dashboard: <https://ai-soc-vsai2406-mibj.onrender.com>
- API health: <https://ai-soc-vsai2406-api-mibj.onrender.com/api/health>
- API docs: <https://ai-soc-vsai2406-api-mibj.onrender.com/docs>

**Deploy on Render:** [Create a Blueprint from this GitHub repository](https://dashboard.render.com/blueprint/new?repo=https%3A%2F%2Fgithub.com%2Fvsai2406%2Fai-soc).

Service names must remain unique within your Render account. If you rename
either service, update `CORS_ORIGINS` and `VITE_API_URL` in `render.yaml`
before deploying. The demo database is SQLite on ephemeral Render storage;
use PostgreSQL and a managed persistent disk for production.

The free API service can spin down when idle, so its first request may take
longer while it starts.

## Limitations

This is a demo, not a production SOC tool. The current score is a transparent
heuristic, not a trained model; correlation uses one primary entity and a
fixed time window; data is not yet access-controlled; and no live threat
intelligence, ATT&CK mapping, RAG, or LLM analysis is enabled. Validate any
future response recommendation against local procedures and human review.
