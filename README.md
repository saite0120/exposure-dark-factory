# Exposure — Dark Factory submission

Built by a three-seat agent factory (Planner / Builder / Checker) on BAND for the
Dark Factory Hackathon. See `FACTORY.md` for how the factory works and
`mandates/` for each seat's generic mandate.

## What it is

Exposure is a backend service for tracking a fleet's software exposure:
installed software and versions, security advisories, risk acceptance, and
daily patch plans. It was delivered in four stages, each independently
verified by the Checker seat before the next began:

- `stage-1/` — core service: fleet/software inventory, advisories, exposure
  computation, health endpoint.
- `stage-2/` — adds the self-contained operations dashboard at `/dashboard`.
- `stage-3/` — extended exposure logic and dashboard.
- `stage-4/` — final version: risk acceptance and daily patch planning,
  including fixes for late-scan history, same-day accepted risks, and import
  history replay found during verification.

## Run it

Each stage is self-contained. From a stage directory:

```sh
docker build -t exposure-stage-4 .
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-stage-4
```

Or without Docker (Python 3, standard library only):

```sh
PORT=8080 DATA_DIR=./data python3 app.py
```

The service listens on `0.0.0.0:$PORT`, stores its SQLite database under
`/data` (or `$DATA_DIR`), and `GET /health` returns HTTP 200 when ready.
No outbound network is required at runtime.

## Also in this submission

- `FACTORY.md` — factory design, seats, standing rules, formal-run record.
- `mandates/` — the generic mandate each seat ran under.
- `room.json` — BAND room export (3,449 messages, formal run).
- `usage.json` — model usage record for the formal run (790 requests, exported from the Copilot CLI session store).
- Demo video (≤5 min, includes the BAND room recording) — linked from the submission form.
