package score_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/VieiraGabrielAlexandre/open-sre/internal/evidence"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/score"
)

func TestCalculate_AllPass(t *testing.T) {
	findings := []evidence.Finding{
		{Category: evidence.CategoryReliability, Score: 10, MaxScore: 10, Status: evidence.StatusPass},
		{Category: evidence.CategoryObservability, Score: 10, MaxScore: 10, Status: evidence.StatusPass},
		{Category: evidence.CategorySecurity, Score: 10, MaxScore: 10, Status: evidence.StatusPass},
		{Category: evidence.CategoryPlatform, Score: 10, MaxScore: 10, Status: evidence.StatusPass},
	}
	overall, cats := score.Calculate(findings)
	assert.Equal(t, 100, overall)
	assert.Equal(t, 100, cats[evidence.CategoryReliability].Score)
}

func TestCalculate_AllFail(t *testing.T) {
	findings := []evidence.Finding{
		{Category: evidence.CategoryReliability, Score: 0, MaxScore: 10, Status: evidence.StatusFail},
		{Category: evidence.CategoryObservability, Score: 0, MaxScore: 10, Status: evidence.StatusFail},
		{Category: evidence.CategorySecurity, Score: 0, MaxScore: 10, Status: evidence.StatusFail},
		{Category: evidence.CategoryPlatform, Score: 0, MaxScore: 10, Status: evidence.StatusFail},
	}
	overall, _ := score.Calculate(findings)
	assert.Equal(t, 0, overall)
}

func TestCalculate_NotApplicableExcluded(t *testing.T) {
	findings := []evidence.Finding{
		{Category: evidence.CategoryReliability, Score: 10, MaxScore: 10, Status: evidence.StatusPass},
		{Category: evidence.CategoryPlatform, Score: 0, MaxScore: 10, Status: evidence.StatusNotApplicable},
	}
	overall, cats := score.Calculate(findings)
	assert.Equal(t, 100, overall)
	// not_applicable finding should not appear in categories
	_, hasK8s := cats[evidence.CategoryPlatform]
	assert.False(t, hasK8s)
}

func TestCalculate_Mixed(t *testing.T) {
	findings := []evidence.Finding{
		{Category: evidence.CategoryReliability, Score: 8, MaxScore: 10, Status: evidence.StatusPartial},
		{Category: evidence.CategoryReliability, Score: 5, MaxScore: 10, Status: evidence.StatusPartial},
		{Category: evidence.CategoryObservability, Score: 0, MaxScore: 10, Status: evidence.StatusFail},
		{Category: evidence.CategorySecurity, Score: 10, MaxScore: 10, Status: evidence.StatusPass},
	}
	overall, _ := score.Calculate(findings)
	assert.Greater(t, overall, 0)
	assert.Less(t, overall, 100)
}
