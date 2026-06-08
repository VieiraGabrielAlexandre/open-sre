# Skill: Add a Rule

## When to use this skill

Use when the user asks to add a new SRE maturity rule (a new check in any category).

## Rule categories and their weights

- `evidence.CategoryReliability` — 30% of overall score
- `evidence.CategoryObservability` — 30%
- `evidence.CategorySecurity` — 25%
- `evidence.CategoryPlatform` — 15%

## Steps

### 1. Choose or create the right file

- `internal/rules/reliability.go` — uptime, SLO, resilience patterns
- `internal/rules/observability.go` — logging, metrics, tracing, alerting
- `internal/rules/security.go` — secrets, auth, CORS, dependencies
- `internal/rules/platform.go` — Docker, Kubernetes, CI/CD

### 2. Implement the struct

```go
type MyNewRule struct{}

func (r *MyNewRule) Evaluate(s *scanner.Scanner, inv *inventory.Inventory) evidence.Finding {
    f := evidence.Finding{
        ID:       "category-rule-name",    // kebab-case, unique
        Title:    "Human Readable Title",
        Category: evidence.CategoryXxx,
        Severity: evidence.SeverityHigh,  // high|medium|low|info
        MaxScore: 10,                     // always 10 for consistency
    }

    // Check applicability first
    if !inv.Has("RequiredTech") {
        f.Status = evidence.StatusNotApplicable
        return f
    }

    score := 0

    // Collect evidence
    if matches := s.Grep("some_pattern"); len(matches) > 0 {
        score += 5
        f.Evidence = append(f.Evidence, evidence.Evidence{
            Type: "content", Technology: "MyRule",
            Source: matches[0].File.RelPath,
            File:   matches[0].File.RelPath,
            Line:   matches[0].LineNum,
            Value:  "some_pattern found",
        })
    }

    f.Score = score

    // Populate Missing and Suggestion for non-pass findings
    if score < 10 {
        f.Missing = append(f.Missing, "Thing not found")
        f.Suggestion = "Add X to improve this."
    }

    // Set status
    switch {
    case score == 10:
        f.Status = evidence.StatusPass
    case score == 0:
        f.Status = evidence.StatusFail
    default:
        f.Status = evidence.StatusPartial
    }

    return f
}
```

### 3. Register in report

In `internal/report/report.go`, add to `allRules`:

```go
&rules.MyNewRule{},
```

### 4. Add tests

In `internal/rules/rules_test.go`:

```go
func TestMyNewRule_Pass(t *testing.T) {
    s, inv := buildEnv(t, map[string]string{
        "main.go": `package main
// the evidence pattern
some_pattern here`,
    })
    f := (&rules.MyNewRule{}).Evaluate(s, inv)
    assert.Equal(t, evidence.StatusPass, f.Status)
    assert.Equal(t, 10, f.Score)
}

func TestMyNewRule_Fail(t *testing.T) {
    s, inv := buildEnv(t, map[string]string{
        "main.go": "package main",
    })
    f := (&rules.MyNewRule{}).Evaluate(s, inv)
    assert.Equal(t, evidence.StatusFail, f.Status)
    assert.Equal(t, 0, f.Score)
}

func TestMyNewRule_NotApplicable(t *testing.T) {
    // only if the rule uses inv.Has()
    s, inv := buildEnv(t, map[string]string{
        "main.go": "package main",  // no required tech
    })
    f := (&rules.MyNewRule{}).Evaluate(s, inv)
    assert.Equal(t, evidence.StatusNotApplicable, f.Status)
}
```

### 5. Verify

```bash
go test ./internal/rules/... -v -run TestMyNew
make test
```

## Score Design Guidelines

Always use MaxScore=10. Define 3-4 tiers:

| Score | Meaning |
|---|---|
| 0 | Nothing found |
| 3-5 | Minimal / partial evidence |
| 7-8 | Most criteria met |
| 10 | All criteria met |

Keep scoring deterministic — same input must always produce same output.

## Applicability

If a rule only makes sense for certain technologies, check at the top:

```go
if !inv.Has("Kubernetes") {
    f.Status = evidence.StatusNotApplicable
    return f
}
```

This prevents penalizing projects where the rule is irrelevant.
