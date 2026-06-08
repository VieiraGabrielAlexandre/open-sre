package renderer

import (
	"io"

	"github.com/VieiraGabrielAlexandre/open-sre/internal/evidence"
)

// Renderer renders an audit report to a writer.
type Renderer interface {
	Render(report *evidence.AuditReport, w io.Writer) error
}

// New returns a renderer for the given format.
func New(format string, verbose bool) Renderer {
	switch format {
	case "markdown", "md":
		return &MarkdownRenderer{Verbose: verbose}
	default:
		return &TextRenderer{Verbose: verbose}
	}
}
