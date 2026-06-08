package score

import (
	"github.com/VieiraGabrielAlexandre/open-sre/internal/evidence"
)

// CategoryWeight defines the weight of each category in the overall score.
var CategoryWeight = map[string]float64{
	evidence.CategoryReliability:   0.30,
	evidence.CategoryObservability: 0.30,
	evidence.CategorySecurity:      0.25,
	evidence.CategoryPlatform:      0.15,
}

// Calculate computes the overall score from findings.
func Calculate(findings []evidence.Finding) (int, map[string]evidence.CategoryScore) {
	categories := map[string]evidence.CategoryScore{}

	for _, f := range findings {
		if f.Status == evidence.StatusNotApplicable {
			continue
		}
		cat := categories[f.Category]
		cat.Score += f.Score
		cat.MaxScore += f.MaxScore
		cat.Applied++
		categories[f.Category] = cat
	}

	totalWeighted := 0.0
	totalWeight := 0.0

	for cat, cs := range categories {
		if cs.MaxScore == 0 || cs.Applied == 0 {
			continue
		}
		pct := float64(cs.Score) / float64(cs.MaxScore) * 100.0
		w := CategoryWeight[cat]
		if w == 0 {
			w = 0.10
		}
		totalWeighted += pct * w
		totalWeight += w
	}

	overall := 0
	if totalWeight > 0 {
		overall = int(totalWeighted / totalWeight)
	}

	// Normalize each category to 0-100
	normalized := map[string]evidence.CategoryScore{}
	for cat, cs := range categories {
		if cs.MaxScore > 0 {
			cs.Score = int(float64(cs.Score) / float64(cs.MaxScore) * 100)
		}
		normalized[cat] = cs
	}

	return overall, normalized
}
