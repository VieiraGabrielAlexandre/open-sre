package app_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/VieiraGabrielAlexandre/open-sre/internal/app"
)

func TestAudit_GoGinPostgres(t *testing.T) {
	// Use the testdata project
	testdataPath := filepath.Join("..", "..", "testdata", "go-gin-postgres")
	if _, err := os.Stat(testdataPath); err != nil {
		t.Skip("testdata/go-gin-postgres not found")
	}

	score, err := app.Audit(app.AuditOptions{
		Path:   testdataPath,
		Format: "text",
	})
	require.NoError(t, err)
	assert.Greater(t, score, 0)
	assert.LessOrEqual(t, score, 100)
}

func TestAudit_OutputFile(t *testing.T) {
	testdataPath := filepath.Join("..", "..", "testdata", "go-gin-postgres")
	if _, err := os.Stat(testdataPath); err != nil {
		t.Skip("testdata/go-gin-postgres not found")
	}

	outFile := filepath.Join(t.TempDir(), "report.md")
	score, err := app.Audit(app.AuditOptions{
		Path:   testdataPath,
		Output: outFile,
	})
	require.NoError(t, err)
	assert.Greater(t, score, 0)

	content, err := os.ReadFile(outFile)
	require.NoError(t, err)
	assert.Contains(t, string(content), "# OpenSRE Audit Report")
}

func TestAudit_InvalidPath(t *testing.T) {
	_, err := app.Audit(app.AuditOptions{Path: "/nonexistent/path/xyz"})
	assert.Error(t, err)
}

func TestAudit_BasicAPI(t *testing.T) {
	testdataPath := filepath.Join("..", "..", "testdata", "go-basic-api")
	if _, err := os.Stat(testdataPath); err != nil {
		t.Skip("testdata/go-basic-api not found")
	}
	score, err := app.Audit(app.AuditOptions{
		Path:   testdataPath,
		Format: "text",
	})
	require.NoError(t, err)
	// basic api has fewer SRE features, expect a lower score
	assert.Less(t, score, 70)
}
