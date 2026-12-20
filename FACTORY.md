# FACTORY.md — saite's Dark Factory

A three-seat coding-agent factory built on BAND for the Dark Factory Hackathon
(Starfield Labs × BAND, December 2026). Team "saite" (solo).

## Seats

| Seat | Mandate | Owns |
|---|---|---|
| Planner | mandates/planner.md | The plan: staged work items with acceptance criteria, the board |
| Builder | mandates/builder.md | Implementation, one stage at a time, runnable workspace |
| Checker | mandates/checker.md | Verification with evidence, PASS/FAIL verdicts, final clean-room check |

Handoffs happen by @mention in one BAND room:
Planner → (stage item) → Builder → (build report) → Checker → (verdict) → Planner.

## Standing rules for every seat

- Mandates are generic by design: no task-specific detail ever goes into a mandate.
  Task detail lives only in the job posted into the room at kick-off.
- No secrets in the repo. Configuration via environment variables only.
- The delivered service must build and run from a clean container with no outbound network.
- A stage is done only when the Checker passes it with evidence.

## Runtime

- Coding-agent runtime for all three seats: GitHub Copilot CLI (account `saite0120`,
  pay-as-you-go AI credits).
- BAND account: binyu jiang, handle @saite.lili0120.
- The factory ran on a cloud server (Ubuntu 24.04) for the formal run, after local
  network constraints made the agent VM unsuitable for keeping three seats connected.

## Formal run (16 Dec 2026)

- Room: "Dark Factory Final" — https://app.band.ai/rooms/d38384aa-0d4b-4330-b0e3-c21b8fd02dd3
- Job dispatched 19:32 Beijing time; all four Exposure stages implemented and
  independently re-verified by the Checker by ~20:43 the same evening.
- No human steering inside the room after dispatch: Planner decomposed the job into
  four stages, Builder implemented each stage, Checker verified each stage with
  evidence before the next began. Stage 4 fixed three defects found in verification
  (late-scan history view, same-day accepted risks entering the patch plan, import
  history replay) and was re-verified.
- Deliverables: `stage-1/` … `stage-4/`, each a self-contained service
  (Dockerfile, RUN.md, source). Python standard library only; SQLite state under
  `/data`; `GET /health` returns 200 when ready; stages 2–4 serve an operations
  dashboard at `/dashboard`.
