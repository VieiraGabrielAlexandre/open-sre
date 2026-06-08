package renderer_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/VieiraGabrielAlexandre/open-sre/internal/evidence"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/renderer"
)

func sampleReport() *evidence.AuditReport {
	return &evidence.AuditReport{
		Path:         "/test/project",
		OverallScore: 75,
		Categories: map[string]evidence.CategoryScore{
			evidence.CategoryReliability:   {Score: 80},
			evidence.CategoryObservability: {Score: 60},
			evidence.CategorySecurity:      {Score: 90},
			evidence.CategoryPlatform:      {Score: 70},
		},
		Technologies: []evidence.Technology{
			{Name: "Go", Category: evidence.TechCategoryLanguage, Confidence: 95},
			{Name: "Gin", Category: evidence.TechCategoryFramework, Confidence: 90},
			{Name: "PostgreSQL", Category: evidence.TechCategoryDatabase, Confidence: 85},
		},
		Findings: []evidence.Finding{
			{
				ID:       "reliability-healthcheck",
				Title:    "Healthcheck",
				Category: evidence.CategoryReliability,
				Status:   evidence.StatusPass,
				Score:    10,
				MaxScore: 10,
				Evidence: []evidence.Evidence{
					{File: "main.go", Line: 42, Value: "/health route found"},
				},
			},
			{
				ID:         "observability-metrics",
				Title:      "Metrics",
				Category:   evidence.CategoryObservability,
				Status:     evidence.StatusFail,
				Score:      0,
				MaxScore:   10,
				Missing:    []string{"No /metrics endpoint found"},
				Suggestion: "Add Prometheus metrics.",
			},
		},
	}
}

func TestTextRenderer(t *testing.T) {
	r := renderer.New("text", false)
	var buf bytes.Buffer
	require.NoError(t, r.Render(sampleReport(), &buf))
	out := buf.String()

	assert.Contains(t, out, "OpenSRE Audit Report")
	assert.Contains(t, out, "75/100")
	assert.Contains(t, out, "Healthcheck")
	assert.Contains(t, out, "Metrics")
	assert.Contains(t, out, "✓")
	assert.Contains(t, out, "✗")
}

func TestTextRenderer_Verbose(t *testing.T) {
	r := renderer.New("text", true)
	var buf bytes.Buffer
	require.NoError(t, r.Render(sampleReport(), &buf))
	out := buf.String()

	assert.Contains(t, out, "main.go:42")
	assert.Contains(t, out, "/health route found")
	assert.Contains(t, out, "No /metrics endpoint found")
}

func TestMarkdownRenderer(t *testing.T) {
	r := renderer.New("markdown", false)
	var buf bytes.Buffer
	require.NoError(t, r.Render(sampleReport(), &buf))
	out := buf.String()

	assert.Contains(t, out, "# OpenSRE Audit Report")
	assert.Contains(t, out, "**75 / 100**")
	assert.Contains(t, out, "| Reliability |")
	assert.Contains(t, out, "| Go |")
	assert.Contains(t, out, "### Healthcheck")
	assert.Contains(t, out, "### Metrics")
	assert.True(t, strings.HasPrefix(out, "# OpenSRE"))
}

func TestMarkdownRenderer_Evidence(t *testing.T) {
	r := renderer.New("markdown", false)
	var buf bytes.Buffer
	require.NoError(t, r.Render(sampleReport(), &buf))
	out := buf.String()

	assert.Contains(t, out, "`main.go:42`")
	assert.Contains(t, out, "No /metrics endpoint found")
}

func TestRendererNew_DefaultsToText(t *testing.T) {
	r := renderer.New("", false)
	_, isText := r.(*renderer.TextRenderer)
	assert.True(t, isText)
}

func TestRendererNew_Markdown(t *testing.T) {
	r := renderer.New("markdown", false)
	_, isMD := r.(*renderer.MarkdownRenderer)
	assert.True(t, isMD)
}
