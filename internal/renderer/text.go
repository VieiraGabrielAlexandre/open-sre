package renderer

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/VieiraGabrielAlexandre/open-sre/internal/evidence"
)

// TextRenderer renders an AuditReport as human-readable terminal text.
type TextRenderer struct {
	Verbose bool
}

func (r *TextRenderer) Render(report *evidence.AuditReport, w io.Writer) error {
	scoreBar := buildBar(report.OverallScore, 30)
	fmt.Fprintf(w, "\nOpenSRE Audit Report\n")
	fmt.Fprintf(w, "%s\n\n", strings.Repeat("─", 50))

	fmt.Fprintf(w, "Overall Score: %s %d/100\n\n", scoreBar, report.OverallScore)

	// Category scores
	catOrder := []string{
		evidence.CategoryReliability,
		evidence.CategoryObservability,
		evidence.CategorySecurity,
		evidence.CategoryPlatform,
	}
	for _, cat := range catOrder {
		cs, ok := report.Categories[cat]
		if !ok {
			continue
		}
		bar := buildBar(cs.Score, 20)
		fmt.Fprintf(w, "  %-16s %s %d/100\n", cat+":", bar, cs.Score)
	}

	// Detected stack
	if len(report.Technologies) > 0 {
		fmt.Fprintf(w, "\nDetected Stack:\n")
		// sort by category then confidence
		techs := make([]evidence.Technology, len(report.Technologies))
		copy(techs, report.Technologies)
		sort.Slice(techs, func(i, j int) bool {
			if techs[i].Category != techs[j].Category {
				return techs[i].Category < techs[j].Category
			}
			return techs[i].Confidence > techs[j].Confidence
		})
		for _, t := range techs {
			fmt.Fprintf(w, "  - %-14s %s, confidence %d%%\n", t.Name, t.Category, t.Confidence)
		}
	}

	// Findings
	fmt.Fprintf(w, "\nFindings:\n")
	for _, f := range report.Findings {
		icon := statusIcon(f.Status)
		pct := 0
		if f.MaxScore > 0 {
			pct = f.Score * 100 / f.MaxScore
		}
		fmt.Fprintf(w, "  %s %-30s [%s] %d/%d\n", icon, f.Title, f.Category, f.Score, f.MaxScore)

		if r.Verbose {
			if len(f.Evidence) > 0 {
				fmt.Fprintf(w, "      Evidence:\n")
				for _, ev := range f.Evidence {
					loc := ev.File
					if ev.Line > 0 {
						loc = fmt.Sprintf("%s:%d", ev.File, ev.Line)
					}
					if loc != "" {
						fmt.Fprintf(w, "        · %s — %s\n", loc, ev.Value)
					} else {
						fmt.Fprintf(w, "        · %s\n", ev.Value)
					}
				}
			}
			if len(f.Missing) > 0 {
				fmt.Fprintf(w, "      Missing:\n")
				for _, m := range f.Missing {
					fmt.Fprintf(w, "        ! %s\n", m)
				}
			}
			if f.Suggestion != "" && f.Status != evidence.StatusPass {
				fmt.Fprintf(w, "      Suggestion: %s\n", f.Suggestion)
			}
		}
		_ = pct
	}

	fmt.Fprintln(w)
	return nil
}

func statusIcon(status string) string {
	switch status {
	case evidence.StatusPass:
		return "✓"
	case evidence.StatusFail:
		return "✗"
	case evidence.StatusPartial:
		return "⚠"
	case evidence.StatusNotApplicable:
		return "–"
	default:
		return "?"
	}
}

func buildBar(score, width int) string {
	filled := score * width / 100
	if filled > width {
		filled = width
	}
	bar := strings.Repeat("█", filled) + strings.Repeat("░", width-filled)
	return "[" + bar + "]"
}
