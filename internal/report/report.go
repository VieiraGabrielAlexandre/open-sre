package report

import (
	"github.com/VieiraGabrielAlexandre/internal/evidence"
	"github.com/VieiraGabrielAlexandre/internal/inventory"
	"github.com/VieiraGabrielAlexandre/internal/rules"
	"github.com/VieiraGabrielAlexandre/internal/scanner"
	"github.com/VieiraGabrielAlexandre/internal/score"
)

// Generate runs all rules and produces a full AuditReport.
func Generate(s *scanner.Scanner, inv *inventory.Inventory) *evidence.AuditReport {
	allRules := []rules.Rule{
		// Reliability
		&rules.HealthcheckRule{},
		&rules.GracefulShutdownRule{},
		&rules.TimeoutRule{},
		// Observability
		&rules.StructuredLoggingRule{},
		&rules.MetricsRule{},
		&rules.TracingRule{},
		// Security
		&rules.SecretsHygieneRule{},
		&rules.CORSSafetyRule{},
		// Platform
		&rules.ContainerizationRule{},
		&rules.KubernetesReadinessRule{},
		&rules.CICDRule{},
	}

	var findings []evidence.Finding
	for _, rule := range allRules {
		findings = append(findings, rule.Evaluate(s, inv))
	}

	overall, categories := score.Calculate(findings)

	return &evidence.AuditReport{
		Path:         s.Root,
		OverallScore: overall,
		Categories:   categories,
		Technologies: inv.Technologies,
		Findings:     findings,
	}
}
