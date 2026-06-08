# OpenSRE

[![CI](https://github.com/opensre/opensre/actions/workflows/ci.yml/badge.svg)](https://github.com/opensre/opensre/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/go-1.22-blue)](https://go.dev)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**OpenSRE** is an evidence-based CLI that audits repositories for SRE and Platform Engineering maturity — without AI, without guessing, and without external services.

> Every score is derived from real evidence found in your code. No black boxes.

---

## Installation

```bash
git clone https://github.com/VieiraGabrielAlexandre/open-sre
cd opensre
go build -o opensre ./cmd/opensre
```

---

## Usage

```bash
# Audit a repository (terminal output)
opensre audit .

# Save Markdown report
opensre audit . --output report.md

# Verbose mode (shows all evidence)
opensre audit . --verbose

# Fail CI if score is below threshold
opensre audit . --fail-under 70
```

### Flags

| Flag | Description |
|---|---|
| `--output <file>` | Write report to file |
| `--format text\|markdown` | Output format (default: text) |
| `--fail-under <n>` | Exit code 2 if score < n |
| `--verbose` / `-v` | Show detailed evidence |

---

## Build e testes locais

### Pré-requisito

```bash
go version   # Go 1.22 ou superior
```

Se não tiver Go instalado: [go.dev/dl](https://go.dev/dl/)

### Passo a passo

```bash
# 1. Clonar o repositório
git clone https://github.com/VieiraGabrielAlexandre/open-sre
cd open-sre

# 2. Baixar dependências
go mod tidy

# 3. Rodar os testes
make test
# ou diretamente:
go test ./... -race -count=1

# 4. Compilar o binário
make build
# ou diretamente:
go build -o opensre ./cmd/opensre

# 5. Testar com o projeto de exemplo incluído
make audit-demo
```

Saída esperada dos testes:

```
ok  github.com/VieiraGabrielAlexandre/open-sre/internal/app
ok  github.com/VieiraGabrielAlexandre/open-sre/internal/detector
ok  github.com/VieiraGabrielAlexandre/open-sre/internal/renderer
ok  github.com/VieiraGabrielAlexandre/open-sre/internal/rules
ok  github.com/VieiraGabrielAlexandre/open-sre/internal/scanner
ok  github.com/VieiraGabrielAlexandre/open-sre/internal/score
```

---

## Example Output

```text
OpenSRE Audit Report
──────────────────────────────────────────────────

Overall Score: [█████████████████████████░░░░░] 85/100

  Reliability:     [██████████████████░░] 93/100
  Observability:   [███████████░░░░░░░░░] 56/100
  Security:        [████████████████████] 100/100
  Platform:        [████████████████████] 100/100

Detected Stack:
  - Go             language, confidence 65%
  - Gin            framework, confidence 60%
  - PostgreSQL     database, confidence 85%
  - Redis          cache, confidence 80%
  - Docker         platform, confidence 60%
  - Kubernetes     platform, confidence 60%

Findings:
  ✓ Healthcheck                    [Reliability] 10/10
  ✓ Graceful Shutdown              [Reliability] 10/10
  ⚠ Timeouts                       [Reliability] 8/10
  ⚠ Structured Logging             [Observability] 7/10
  ✓ Metrics                        [Observability] 10/10
  ✗ Distributed Tracing            [Observability] 0/10
  ✓ Secrets Hygiene                [Security] 10/10
  ✓ CORS Safety                    [Security] 10/10
  ✓ Containerization               [Platform] 10/10
  ✓ Kubernetes Readiness           [Platform] 10/10
  ✓ CI/CD Pipeline                 [Platform] 10/10
```

---

## Philosophy: Evidence-Based SRE Audit

OpenSRE never guesses. Every finding is backed by concrete evidence:

```text
Graceful Shutdown ✓  10/10
  Evidence:
    · cmd/server/main.go:50 — signal.Notify
    · cmd/server/main.go:56 — server.Shutdown()
    · cmd/server/main.go:53 — context.WithTimeout
```

The pipeline is:

```
Inventory → Evidence → Rules → Score → Report
```

1. **Scan** — walk the repository, read text files
2. **Detect** — identify technologies from file evidence
3. **Evaluate** — apply deterministic rules per category
4. **Score** — weighted average across applicable rules
5. **Report** — text or Markdown output

---

## Categories & Rules

### Reliability (30%)
- Healthcheck endpoint
- Graceful shutdown
- HTTP timeouts

### Observability (30%)
- Structured logging
- Metrics (Prometheus / OTel)
- Distributed tracing (OpenTelemetry)

### Security (25%)
- Secrets hygiene
- CORS safety

### Platform (15%)
- Containerization (Docker)
- Kubernetes readiness
- CI/CD pipeline

---

## Detected Technologies

| Category | Detected |
|---|---|
| Languages | Go, Node.js, Python, PHP, Java |
| Frameworks | Gin, Echo, Fiber, Gorilla Mux, Express, FastAPI, Laravel, NestJS |
| Databases | PostgreSQL, MySQL, MongoDB |
| Cache | Redis |
| Messaging | RabbitMQ, Kafka |
| Platform | Docker, Kubernetes, GitHub Actions, GitLab CI, Jenkins |
| Cloud | AWS |

---



---

## Contributing

1. Fork and clone the repo
2. Add your rule or detector following the patterns in `internal/rules/` or `internal/detector/`
3. Add tests in the corresponding `*_test.go` file
4. Run `make test` to verify
5. Open a pull request

See `.claude/skills/` for step-by-step guides on adding detectors, rules, and renderers.

---

## License

[MIT](LICENSE) © OpenSRE Contributors
