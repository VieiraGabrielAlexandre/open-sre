# Skill: Add a Renderer

## When to use this skill

Use when the user asks for a new output format (JSON, HTML, SARIF, JUnit XML, etc.).

## Steps

### 1. Create the renderer file

In `internal/renderer/`, create `myformat.go`:

```go
package renderer

import (
    "io"
    "github.com/VieiraGabrielAlexandre/open-sre/internal/evidence"
)

// MyFormatRenderer renders an AuditReport as MyFormat.
type MyFormatRenderer struct {
    Verbose bool
}

func (r *MyFormatRenderer) Render(report *evidence.AuditReport, w io.Writer) error {
    // write your format to w
    return nil
}
```

### 2. Register in renderer.go

In `internal/renderer/renderer.go`, add a case:

```go
case "myformat", "mf":
    return &MyFormatRenderer{Verbose: verbose}
```

### 3. Accept the format flag

The CLI already passes `--format` through to `renderer.New()`. No CLI changes needed unless you want a dedicated output flag.

### 4. Add tests

In `internal/renderer/renderer_test.go`:

```go
func TestMyFormatRenderer(t *testing.T) {
    r := renderer.New("myformat", false)
    var buf bytes.Buffer
    require.NoError(t, r.Render(sampleReport(), &buf))
    out := buf.String()
    // assert the expected structure
    assert.Contains(t, out, "expected-content")
}
```

### 5. Verify

```bash
go test ./internal/renderer/...
./opensre audit testdata/go-gin-postgres --format myformat
```

## Renderer interface

```go
type Renderer interface {
    Render(report *evidence.AuditReport, w io.Writer) error
}
```

The `AuditReport` has:
- `OverallScore int`
- `Categories map[string]CategoryScore` (Score 0-100)
- `Technologies []Technology`
- `Findings []Finding` (each has Status, Score, MaxScore, Evidence, Missing, Suggestion)

## Existing renderers for reference

- `internal/renderer/text.go` — terminal text with progress bars
- `internal/renderer/markdown.go` — GitHub Markdown tables
