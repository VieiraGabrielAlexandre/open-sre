package rules

import (
	"github.com/VieiraGabrielAlexandre/open-sre/internal/evidence"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/inventory"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/scanner"
)

// HealthcheckRule checks for health endpoints and Docker/K8s health configuration.
type HealthcheckRule struct{}

func (r *HealthcheckRule) Evaluate(s *scanner.Scanner, inv *inventory.Inventory) evidence.Finding {
	f := evidence.Finding{
		ID:       "reliability-healthcheck",
		Title:    "Healthcheck",
		Category: evidence.CategoryReliability,
		Severity: evidence.SeverityHigh,
		MaxScore: 10,
	}

	score := 0
	hasEndpoint := false
	hasDockerHealthcheck := false
	hasProbes := false

	// Check HTTP health endpoints
	for _, needle := range []string{"/health", "/healthz", "/ready", "/ping"} {
		if matches := s.Grep(needle); len(matches) > 0 {
			hasEndpoint = true
			score = max(score, 5)
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "content", Technology: "Healthcheck", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle + " route found",
			})
			break
		}
	}

	// Dockerfile HEALTHCHECK
	dockerfiles := s.FindByName("Dockerfile")
	if matches := s.GrepIn(dockerfiles, "HEALTHCHECK"); len(matches) > 0 {
		hasDockerHealthcheck = true
		f.Evidence = append(f.Evidence, evidence.Evidence{
			Type: "infrastructure", Technology: "Healthcheck", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "Dockerfile HEALTHCHECK directive",
		})
	}

	// Kubernetes probes
	yamlFiles := append(s.FindByExt(".yaml"), s.FindByExt(".yml")...)
	for _, needle := range []string{"readinessProbe", "livenessProbe"} {
		if matches := s.GrepIn(yamlFiles, needle); len(matches) > 0 {
			hasProbes = true
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "manifest", Technology: "Healthcheck", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle + " found",
			})
			break
		}
	}

	if hasEndpoint && hasDockerHealthcheck {
		score = max(score, 7)
	}
	if hasEndpoint && hasProbes {
		score = 10
	}
	if hasDockerHealthcheck && score < 7 {
		score = max(score, 6)
	}

	f.Score = score

	if !hasEndpoint {
		f.Missing = append(f.Missing, "Health endpoint (/health, /healthz, /ready) not found")
	}
	if !hasDockerHealthcheck {
		f.Missing = append(f.Missing, "Dockerfile HEALTHCHECK not found")
	}
	if inv.Has("Kubernetes") && !hasProbes {
		f.Missing = append(f.Missing, "Kubernetes readinessProbe/livenessProbe not found")
	}

	switch {
	case score == 10:
		f.Status = evidence.StatusPass
	case score == 0:
		f.Status = evidence.StatusFail
		f.Suggestion = "Add a /health or /healthz HTTP endpoint to your service."
	default:
		f.Status = evidence.StatusPartial
		f.Suggestion = "Add readiness and liveness probes for production deployments."
	}

	return f
}

// GracefulShutdownRule checks for graceful shutdown patterns.
type GracefulShutdownRule struct{}

func (r *GracefulShutdownRule) Evaluate(s *scanner.Scanner, inv *inventory.Inventory) evidence.Finding {
	f := evidence.Finding{
		ID:       "reliability-graceful-shutdown",
		Title:    "Graceful Shutdown",
		Category: evidence.CategoryReliability,
		Severity: evidence.SeverityHigh,
		MaxScore: 10,
	}

	score := 0
	hasSignal := false
	hasShutdown := false
	hasTimeout := false

	for _, needle := range []string{"signal.Notify", "signal.NotifyContext", "os.Interrupt", "syscall.SIGTERM"} {
		if matches := s.Grep(needle); len(matches) > 0 {
			hasSignal = true
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "content", Technology: "Graceful Shutdown", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle,
			})
			break
		}
	}

	if matches := s.Grep("server.Shutdown"); len(matches) > 0 {
		hasShutdown = true
		f.Evidence = append(f.Evidence, evidence.Evidence{
			Type: "content", Technology: "Graceful Shutdown", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "server.Shutdown()",
		})
	} else if matches := s.Grep(".Shutdown("); len(matches) > 0 {
		hasShutdown = true
		f.Evidence = append(f.Evidence, evidence.Evidence{
			Type: "content", Technology: "Graceful Shutdown", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: ".Shutdown() call found",
		})
	}

	if matches := s.Grep("context.WithTimeout"); len(matches) > 0 {
		hasTimeout = true
		f.Evidence = append(f.Evidence, evidence.Evidence{
			Type: "content", Technology: "Graceful Shutdown", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "context.WithTimeout",
		})
	}

	if hasSignal {
		score = 5
	}
	if hasSignal && hasShutdown {
		score = 8
	}
	if hasSignal && hasShutdown && hasTimeout {
		score = 10
	}

	f.Score = score

	if !hasSignal {
		f.Missing = append(f.Missing, "No signal handler found (signal.Notify, signal.NotifyContext)")
	}
	if !hasShutdown {
		f.Missing = append(f.Missing, "No graceful shutdown call found (server.Shutdown)")
	}
	if !hasTimeout {
		f.Missing = append(f.Missing, "No shutdown timeout found (context.WithTimeout)")
	}

	switch {
	case score == 10:
		f.Status = evidence.StatusPass
	case score == 0:
		f.Status = evidence.StatusFail
		f.Suggestion = "Handle OS signals (SIGTERM, SIGINT) and call server.Shutdown() with a timeout."
	default:
		f.Status = evidence.StatusPartial
		f.Suggestion = "Complete the graceful shutdown pattern: signal → server.Shutdown with context.WithTimeout."
	}

	return f
}

// TimeoutRule checks for HTTP server and client timeout configuration.
type TimeoutRule struct{}

func (r *TimeoutRule) Evaluate(s *scanner.Scanner, inv *inventory.Inventory) evidence.Finding {
	f := evidence.Finding{
		ID:       "reliability-timeouts",
		Title:    "Timeouts",
		Category: evidence.CategoryReliability,
		Severity: evidence.SeverityMedium,
		MaxScore: 10,
	}

	score := 0
	hasServerTimeout := false
	hasClientTimeout := false
	hasContextTimeout := false

	for _, needle := range []string{"ReadTimeout", "WriteTimeout", "IdleTimeout"} {
		if matches := s.Grep(needle); len(matches) > 0 {
			hasServerTimeout = true
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "content", Technology: "Timeouts", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle + " configured",
			})
			break
		}
	}

	for _, needle := range []string{"http.Client{", "http.Client {"} {
		if matches := s.Grep(needle); len(matches) > 0 {
			// Check nearby for Timeout field
			if m2 := s.Grep("Timeout:"); len(m2) > 0 {
				hasClientTimeout = true
				f.Evidence = append(f.Evidence, evidence.Evidence{
					Type: "content", Technology: "Timeouts", Source: m2[0].File.RelPath,
					File: m2[0].File.RelPath, Line: m2[0].LineNum,
					Value: "http.Client Timeout configured",
				})
			}
			break
		}
	}

	if matches := s.Grep("context.WithTimeout"); len(matches) > 0 {
		hasContextTimeout = true
		f.Evidence = append(f.Evidence, evidence.Evidence{
			Type: "content", Technology: "Timeouts", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "context.WithTimeout",
		})
	} else if matches := s.Grep("context.WithDeadline"); len(matches) > 0 {
		hasContextTimeout = true
		f.Evidence = append(f.Evidence, evidence.Evidence{
			Type: "content", Technology: "Timeouts", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "context.WithDeadline",
		})
	}

	if hasServerTimeout || hasClientTimeout || hasContextTimeout {
		score = 5
	}
	if hasServerTimeout || hasClientTimeout {
		score = max(score, 8)
	}
	if hasServerTimeout && hasClientTimeout && hasContextTimeout {
		score = 10
	}

	f.Score = score

	if !hasServerTimeout {
		f.Missing = append(f.Missing, "HTTP server timeouts not configured (ReadTimeout, WriteTimeout, IdleTimeout)")
	}
	if !hasClientTimeout {
		f.Missing = append(f.Missing, "HTTP client timeout not configured")
	}
	if !hasContextTimeout {
		f.Missing = append(f.Missing, "No context.WithTimeout usage found")
	}

	switch {
	case score == 10:
		f.Status = evidence.StatusPass
	case score == 0:
		f.Status = evidence.StatusFail
		f.Suggestion = "Configure ReadTimeout, WriteTimeout, and IdleTimeout on your HTTP server."
	default:
		f.Status = evidence.StatusPartial
		f.Suggestion = "Add timeouts to both HTTP server and outgoing HTTP clients."
	}

	return f
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
