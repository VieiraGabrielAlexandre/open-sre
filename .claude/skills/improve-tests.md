# Skill: Improve Tests

## When to use this skill

Use when the user asks to improve test coverage, add edge case tests, or harden existing tests.

## Guidelines

### Architecture contract: never break these

1. Tests must use `t.TempDir()` — never leave files on disk
2. Each detector test must have a "not present" case to confirm no false positives
3. Rule tests must cover: pass, fail, partial (if applicable), not_applicable (if applicable)
4. Renderer tests must verify actual output content, not just "no error"

### Helper pattern

Always use the existing helper:

```go
// In detector tests
s := buildScanner(t, map[string]string{
    "filename": "content",
})

// In rule tests
s, inv := buildEnv(t, map[string]string{
    "filename": "content",
})
```

### What to test

**Detectors** (`internal/detector/detector_test.go`):
- Each strong evidence source independently
- Multiple evidence sources together (higher confidence)
- Zero evidence (confidence == 0)
- Overlapping evidence (e.g., go.mod AND docker-compose both present)

**Rules** (`internal/rules/rules_test.go`):
- Full pass case (all criteria met, score == 10)
- Full fail case (no evidence, score == 0)
- Partial cases for each tier in the scoring logic
- not_applicable when the prerequisite technology is absent
- Edge case: evidence present but filtered (e.g., .env.example with placeholder values)

**Score** (`internal/score/score_test.go`):
- All pass → 100
- All fail → 0
- Mixed → between 0 and 100
- Not-applicable findings excluded from denominator

**Renderer** (`internal/renderer/renderer_test.go`):
- Verify structural output (headings, table headers)
- Verify data values (score numbers, technology names)
- Verbose mode shows evidence
- Non-pass findings show suggestion

### Avoid these patterns

- Do NOT mock the scanner — use real temp files
- Do NOT test internal implementation details, test behavior
- Do NOT write tests that only test that code compiles
- Do NOT copy-paste tests without understanding the difference being tested

### Coverage targets

- Detectors: test each public detector with at least 2 cases
- Rules: test every score tier (not just pass/fail)
- Score: test boundary conditions
- Renderer: test all output sections

### Running tests

```bash
make test                                          # all tests
go test ./internal/rules/... -v                   # verbose rules
go test ./internal/detector/... -run TestPostgres  # specific detector
go test ./... -race -count=1                      # with race detector
```
