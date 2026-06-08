package app

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/VieiraGabrielAlexandre/open-sre/internal/inventory"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/renderer"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/report"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/scanner"
)

// AuditOptions configures an audit run.
type AuditOptions struct {
	Path      string
	Format    string
	Output    string
	FailUnder int
	Verbose   bool
}

// Audit runs the full audit pipeline and writes the report.
// Returns the overall score and any error.
func Audit(opts AuditOptions) (int, error) {
	absPath, err := filepath.Abs(opts.Path)
	if err != nil {
		return 0, fmt.Errorf("invalid path: %w", err)
	}

	if _, err := os.Stat(absPath); err != nil {
		return 0, fmt.Errorf("path does not exist: %s", absPath)
	}

	s := scanner.New(absPath)
	if err := s.Scan(); err != nil {
		return 0, fmt.Errorf("scan failed: %w", err)
	}

	inv := inventory.Build(s)
	r := report.Generate(s, inv)

	// Determine format from output filename when --format not set
	format := opts.Format
	if format == "" && opts.Output != "" {
		ext := filepath.Ext(opts.Output)
		if ext == ".md" || ext == ".markdown" {
			format = "markdown"
		}
	}
	if format == "" {
		format = "text"
	}

	rend := renderer.New(format, opts.Verbose)

	var out io.Writer = os.Stdout
	if opts.Output != "" {
		f, err := os.Create(opts.Output)
		if err != nil {
			return 0, fmt.Errorf("cannot create output file: %w", err)
		}
		defer f.Close()
		out = f
	}

	if err := rend.Render(r, out); err != nil {
		return 0, fmt.Errorf("render failed: %w", err)
	}

	return r.OverallScore, nil
}
