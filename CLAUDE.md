# OpenSRE — CLAUDE.md

## Project Vision

OpenSRE is an evidence-based CLI that audits repositories for SRE and Platform Engineering maturity. It works deterministically — no AI, no external services, no guessing. Every score is derived from concrete evidence found in the repository.

**Core principle:** Never say a technology is present without evidence. Never score a rule without explaining why.

---

## Commands

```bash
make build          # compile binary
make test           # go test ./... -race
make lint           # go vet + golangci-lint
make audit-demo     # run on testdata/go-gin-postgres --verbose
make audit-demo-md  # generate testdata/go-gin-postgres/report.md
```

Run tests:
```bash
go test ./...
go test ./internal/rules/... -v
go test ./internal/detector/... -v -run TestPostgres
```

---

## Architecture

```
cmd/opensre/main.go         CLI entry point (Cobra)
internal/
  app/          audit.go    Orchestrates the full pipeline
  scanner/                  Walks filesystem, reads files
  evidence/     models.go   Shared data models (Evidence, Finding, AuditReport)
  detector/                 Technology detectors (languages, frameworks, databases, platform)
  inventory/                Runs all detectors, builds technology list
  rules/                    SRE rules (reliability, observability, security, platform)
  score/                    Weighted score calculation
  report/                   Assembles findings into AuditReport
  renderer/                 Text and Markdown output
  config/                   (reserved for YAML config in future)
```

### Data flow

```
scanner.Scanner → inventory.Build() → report.Generate() → renderer.Render()
```

1. `scanner.Scanner` walks the path, collecting `*File` objects
2. `inventory.Build()` runs all `Detector` implementations → `[]Technology`
3. `report.Generate()` runs all `Rule` implementations → `[]Finding`
4. `score.Calculate()` computes weighted category and overall scores
5. `renderer.Render()` writes text or Markdown to stdout or file

---

## Adding a Detector

See `.claude/skills/add-detector.md` for step-by-step instructions.

Quick summary:
1. Create a struct implementing `detector.Detector` in `internal/detector/`
2. Use `s.FindByName`, `s.Grep`, `s.GrepIn` to collect evidence
3. Use `evidence.WeightStrong/Medium/Weak` and `clamp()` for confidence
4. Register in `inventory/inventory.go`
5. Add tests in `internal/detector/detector_test.go`

---

## Adding a Rule

See `.claude/skills/add-rule.md` for step-by-step instructions.

Quick summary:
1. Create a struct implementing `rules.Rule` in `internal/rules/`
2. Return `evidence.Finding` with ID, Title, Category, Score, MaxScore, Status
3. Use `evidence.StatusPass/Fail/Partial/NotApplicable`
4. Register in `report/report.go`
5. Add tests in `internal/rules/rules_test.go`

---

## Adding a Renderer

See `.claude/skills/add-renderer.md`.

Implement `renderer.Renderer` interface (single `Render(*AuditReport, io.Writer) error` method), register in `renderer/renderer.go`.

---

## Code Patterns

### Evidence weight constants
```go
evidence.WeightStrong = 40  // definitive proof (go.mod dependency)
evidence.WeightMedium = 20  // supporting evidence (docker-compose image)
evidence.WeightWeak   = 5   // weak signal (env var name)
```

### Confidence clamped to 0-100
```go
tech.Confidence = clamp(score)  // never exceed 100
```

### Status constants
```go
evidence.StatusPass          // score == maxScore or all criteria met
evidence.StatusPartial       // some criteria met
evidence.StatusFail          // no criteria met
evidence.StatusNotApplicable // rule doesn't apply (K8s not detected)
```

### Category constants
```go
evidence.CategoryReliability
evidence.CategoryObservability
evidence.CategorySecurity
evidence.CategoryPlatform
```

---

## Score Calculation

Category scores are normalized to 0-100, then weighted:
- Reliability: 30%
- Observability: 30%
- Security: 25%
- Platform: 15%

`not_applicable` findings are excluded from calculation. This avoids penalizing projects for features that don't apply to their context (e.g., K8s rules for a non-K8s project).

---

## Principles

1. **No AI in core** — all detection is deterministic pattern matching
2. **Evidence first** — every finding must cite specific files/lines
3. **Deterministic output** — same repo always produces same report
4. **No guessing** — if evidence is absent, the finding is absent
5. **Explain every score** — `Missing` and `Suggestion` fields for non-pass findings
6. **Applicability** — rules that don't apply return `not_applicable`

---

## Testing

- Tests live alongside source in `*_test.go` files
- Use `t.TempDir()` for isolated filesystem tests
- Use `buildScanner(t, map[string]string{...})` helper pattern
- `testdata/` contains real-looking projects for integration tests
- Run `make test` before any commit
