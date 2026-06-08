package detector

import (
	"strings"

	"github.com/VieiraGabrielAlexandre/open-sre/internal/evidence"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/scanner"
)

// Detector detects a single technology from the scanned files.
type Detector interface {
	Detect(s *scanner.Scanner) *evidence.Technology
}

// clamp limits confidence to [0, 100].
func clamp(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

// contains checks if a string is in a slice.
func contains(s []string, v string) bool {
	for _, item := range s {
		if strings.EqualFold(item, v) {
			return true
		}
	}
	return false
}

// matchesAny checks if content contains any needle.
func matchesAny(content string, needles ...string) (string, bool) {
	for _, n := range needles {
		if strings.Contains(content, n) {
			return n, true
		}
	}
	return "", false
}
