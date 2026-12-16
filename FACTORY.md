# Exposure AI Factory — Factory Design & Operations Guide

> **Status:** Phase 0 initialized. Full architecture rationale, recovery case studies, and final measured telemetry/wall-clock logs will be finalized upon Stage 4 completion.

## 1. Factory Seats & Ownership

| Seat | Mandate File | Harness | Model | Effort |
|---|---|---|---|---|
| **Factory Lead** | `mandates/factory-lead.md` | Antigravity ACP | `gemini-4-hydrogen` | `medium` |
| **Spec Analyst** | `mandates/spec-analyst.md` | Antigravity ACP | `gemini-4-hydrogen` | `high` |
| **Builder** | `mandates/builder.md` | Antigravity ACP | `gemini-4-hydrogen` | `high` |
| **Reviewer** | `mandates/reviewer.md` | Antigravity ACP | `gemini-4-hydrogen` | `high` |
| **Quality Engineer** | `mandates/quality-engineer.md` | Antigravity ACP | `gemini-4-hydrogen` | `high` |
| **Security Engineer** | `mandates/security-engineer.md` | Antigravity ACP | `gemini-4-hydrogen` | `high` |

## 2. Stage-Isolation & Verification Protocol

1. **Sequential Stage Unlocking:** `stage-(N+1)` specifications and simulation tests are never opened until `stage-N` is committed, verified in `--mode isolated`, and locked.
2. **Independent Adversarial Review:** External specification-conformance suites live outside the submission repository (`band-work/reviewer-suite/`).
3. **Runtime Accounting:** `harness usage` inspects only `~/.claude*` and `~/.codex*` session logs; because all six seats run on **Antigravity ACP (`antigravityacp`)**, `usage.json` reports `0` automated sessions and manual per-stage wall-clock, session, and retry logs are maintained here honestly.
