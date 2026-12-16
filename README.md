# Exposure AI Factory — Dark Factory Hackathon Submission

- **Track:** `exposure`
- **Factory Architecture:** 6-seat Band Desktop autonomous software engineering factory (`Factory Lead`, `Spec Analyst`, `Builder`, `Reviewer`, `Quality Engineer`, `Security Engineer`)
- **Target Runtime Stack:** Go 1.23+ (`net/http` / `chi`), single static binary, in-memory state engine + `fsync` append-only length/CRC32 WAL, `//go:embed` UI (Stage 2+), Alpine/distroless Docker container

## Repository Structure

```text
.
├── README.md        # Overview, stack, and verification instructions
├── FACTORY.md       # Factory design, seat roles, runtime notes, and usage log
├── mandates/        # Generic role mandates (Harness, Model, Effort; zero track terms)
├── room.json        # Full Band session export (populated upon completion)
├── usage.json       # Harness usage report (populated upon completion)
├── stage-1/         # Stage 1 self-contained service (Dockerfile, RUN.md, source)
├── stage-2/         # Stage 2 self-contained service (added at Stage 2)
├── stage-3/         # Stage 3 self-contained service (added at Stage 3)
└── stage-4/         # Stage 4 self-contained service (added at Stage 4)
```

> **Status:** Initialized during Phase 0. Stage implementation begins only after Phase 0 verification passes and Stage 1 is authorized.
