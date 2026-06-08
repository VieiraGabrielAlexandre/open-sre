# Skill: Add a Detector

## When to use this skill

Use this when the user asks to detect a new technology (language, framework, database, cache, messaging, cloud, etc.).

## Steps

### 1. Choose the right file

- Language detector → `internal/detector/languages.go`
- Framework detector → `internal/detector/frameworks.go`
- Database/cache → `internal/detector/databases.go`
- Platform/infra/CI → `internal/detector/platform.go`

### 2. Implement the struct

```go
type MyTechDetector struct{}

func (d *MyTechDetector) Detect(s *scanner.Scanner) *evidence.Technology {
    tech := &evidence.Technology{Name: "MyTech", Category: evidence.TechCategoryXxx}
    score := 0

    // Strong evidence (Weight 40): definitive files like go.mod, package.json
    if files := s.FindByName("go.mod"); len(files) > 0 {
        if matches := s.GrepIn(files, "mytech/package"); len(matches) > 0 {
            score += evidence.WeightStrong
            tech.Evidence = append(tech.Evidence, evidence.Evidence{
                Type: "dependency", Technology: "MyTech", Source: "go.mod",
                File: matches[0].File.RelPath, Line: matches[0].LineNum,
                Value: "mytech/package", Weight: evidence.WeightStrong,
            })
        }
    }

    // Medium evidence (Weight 20): docker-compose image, env vars
    // Weak evidence (Weight 5): single source signal

    tech.Confidence = clamp(score)
    return tech
}
```

### 3. Register in inventory

Add to `internal/inventory/inventory.go` in the `detectors` slice:

```go
&detector.MyTechDetector{},
```

### 4. Add tests

In `internal/detector/detector_test.go`:

```go
func TestMyTechDetector(t *testing.T) {
    s := buildScanner(t, map[string]string{
        "go.mod": "module test\n\nrequire mytech/package v1.0.0",
    })
    tech := (&detector.MyTechDetector{}).Detect(s)
    assert.GreaterOrEqual(t, tech.Confidence, 40)
    assert.Equal(t, "MyTech", tech.Name)
    assert.NotEmpty(t, tech.Evidence)
}

func TestMyTechDetector_NotPresent(t *testing.T) {
    s := buildScanner(t, map[string]string{
        "main.go": "package main",
    })
    tech := (&detector.MyTechDetector{}).Detect(s)
    assert.Equal(t, 0, tech.Confidence)
}
```

### 5. Verify

```bash
go test ./internal/detector/... -v -run TestMyTech
go build ./...
```

## Evidence Weights Reference

| Weight | When to use |
|---|---|
| `WeightStrong` (40) | Definitive: go.mod dependency, package.json dep, dedicated config file |
| `WeightMedium` (20) | Supporting: docker-compose image, env var with correct value |
| `WeightWeak` (5) | Weak signal: env var name only, single import line |

## Category Constants

```go
evidence.TechCategoryLanguage
evidence.TechCategoryFramework
evidence.TechCategoryDatabase
evidence.TechCategoryCache
evidence.TechCategoryMessaging
evidence.TechCategoryPlatform
evidence.TechCategoryCloud
evidence.TechCategoryObservability
evidence.TechCategoryCICD
```
