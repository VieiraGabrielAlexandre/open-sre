package rules

import (
	"github.com/VieiraGabrielAlexandre/open-sre/internal/evidence"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/inventory"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/scanner"
)

// StructuredLoggingRule checks for structured logging usage.
type StructuredLoggingRule struct{}

func (r *StructuredLoggingRule) Evaluate(s *scanner.Scanner, inv *inventory.Inventory) evidence.Finding {
	f := evidence.Finding{
		ID:       "observability-structured-logging",
		Title:    "Structured Logging",
		Category: evidence.CategoryObservability,
		Severity: evidence.SeverityMedium,
		MaxScore: 10,
	}

	score := 0
	hasStructuredLogger := false
	hasSimpleLogger := false
	hasCorrelationID := false

	// Strong structured loggers
	for _, needle := range []string{
		"go.uber.org/zap", `"github.com/rs/zerolog"`, `"github.com/sirupsen/logrus"`,
		`"log/slog"`, "slog.New(", "zap.NewProduction", "zerolog.New",
		"logrus.WithField", "logrus.WithFields",
	} {
		if matches := s.Grep(needle); len(matches) > 0 {
			hasStructuredLogger = true
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "content", Technology: "Structured Logging", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle,
			})
			break
		}
	}

	// Simple loggers (weak evidence)
	if !hasStructuredLogger {
		for _, needle := range []string{"log.Println", "log.Printf", "log.Print", "fmt.Println"} {
			if matches := s.Grep(needle); len(matches) > 0 {
				hasSimpleLogger = true
				f.Evidence = append(f.Evidence, evidence.Evidence{
					Type: "content", Technology: "Structured Logging", Source: matches[0].File.RelPath,
					File: matches[0].File.RelPath, Line: matches[0].LineNum,
					Value: needle + " (simple logging)",
				})
				break
			}
		}
	}

	// Correlation / trace ID
	for _, needle := range []string{"request_id", "trace_id", "correlation_id", "X-Request-ID", "X-Correlation-ID"} {
		if matches := s.Grep(needle); len(matches) > 0 {
			hasCorrelationID = true
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "content", Technology: "Structured Logging", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle + " correlation ID",
			})
			break
		}
	}

	if hasSimpleLogger {
		score = 3
	}
	if hasStructuredLogger {
		score = 7
	}
	if hasStructuredLogger && hasCorrelationID {
		score = 10
	}

	f.Score = score

	if !hasStructuredLogger && !hasSimpleLogger {
		f.Missing = append(f.Missing, "No logging found (slog, zap, zerolog, logrus)")
	}
	if !hasStructuredLogger {
		f.Missing = append(f.Missing, "No structured logger found (using simple log package)")
	}
	if !hasCorrelationID {
		f.Missing = append(f.Missing, "No request_id or trace_id in log context")
	}

	switch {
	case score == 10:
		f.Status = evidence.StatusPass
	case score == 0:
		f.Status = evidence.StatusFail
		f.Suggestion = "Add structured logging (slog, zap, or zerolog) to your service."
	default:
		f.Status = evidence.StatusPartial
		f.Suggestion = "Use a structured logger and include request_id or trace_id in log entries."
	}

	return f
}

// MetricsRule checks for metrics instrumentation.
type MetricsRule struct{}

func (r *MetricsRule) Evaluate(s *scanner.Scanner, inv *inventory.Inventory) evidence.Finding {
	f := evidence.Finding{
		ID:       "observability-metrics",
		Title:    "Metrics",
		Category: evidence.CategoryObservability,
		Severity: evidence.SeverityMedium,
		MaxScore: 10,
	}

	score := 0
	hasLibrary := false
	hasEndpoint := false
	hasREDMetrics := false

	// Metrics libraries
	for _, needle := range []string{
		"prometheus", "go.opentelemetry.io/otel/metric",
		"otelmetric", "promhttp",
	} {
		if matches := s.Grep(needle); len(matches) > 0 {
			hasLibrary = true
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "content", Technology: "Metrics", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle,
			})
			break
		}
	}

	// /metrics endpoint
	if matches := s.Grep(`"/metrics"`); len(matches) > 0 {
		hasEndpoint = true
		f.Evidence = append(f.Evidence, evidence.Evidence{
			Type: "content", Technology: "Metrics", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "/metrics endpoint",
		})
	}

	// RED metrics signals
	for _, needle := range []string{"request_total", "requests_total", "error_total", "errors_total",
		"request_duration", "duration_seconds", "Counter(", "Histogram("} {
		if matches := s.Grep(needle); len(matches) > 0 {
			hasREDMetrics = true
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "content", Technology: "Metrics", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle + " (RED metric)",
			})
			break
		}
	}

	if hasLibrary {
		score = 5
	}
	if hasLibrary && hasEndpoint {
		score = 7
	}
	if hasLibrary && hasEndpoint && hasREDMetrics {
		score = 10
	}

	f.Score = score

	if !hasLibrary {
		f.Missing = append(f.Missing, "No metrics library found (prometheus, opentelemetry)")
	}
	if !hasEndpoint {
		f.Missing = append(f.Missing, "No /metrics endpoint found")
	}
	if !hasREDMetrics {
		f.Missing = append(f.Missing, "No RED metrics found (request rate, errors, duration)")
	}

	switch {
	case score == 10:
		f.Status = evidence.StatusPass
	case score == 0:
		f.Status = evidence.StatusFail
		f.Suggestion = "Add Prometheus or OpenTelemetry metrics to your service."
	default:
		f.Status = evidence.StatusPartial
		f.Suggestion = "Expose /metrics endpoint and add rate, error, and duration metrics."
	}

	return f
}

// TracingRule checks for distributed tracing.
type TracingRule struct{}

func (r *TracingRule) Evaluate(s *scanner.Scanner, inv *inventory.Inventory) evidence.Finding {
	f := evidence.Finding{
		ID:       "observability-tracing",
		Title:    "Distributed Tracing",
		Category: evidence.CategoryObservability,
		Severity: evidence.SeverityLow,
		MaxScore: 10,
	}

	score := 0
	hasOtel := false
	hasExporter := false
	hasPropagation := false

	// OpenTelemetry presence
	for _, needle := range []string{
		"go.opentelemetry.io/otel",
		"otel.SetTracerProvider",
		"trace.Start",
		"tracer.Start",
	} {
		if matches := s.Grep(needle); len(matches) > 0 {
			hasOtel = true
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "content", Technology: "Tracing", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle,
			})
			break
		}
	}

	// OTLP exporter
	for _, needle := range []string{"otlptrace", "otlptracehttp", "otlptracegrpc", "jaeger", "zipkin"} {
		if matches := s.Grep(needle); len(matches) > 0 {
			hasExporter = true
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "content", Technology: "Tracing", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle + " (exporter)",
			})
			break
		}
	}

	// Context propagation
	for _, needle := range []string{"propagation", "W3C", "TraceContext", "Baggage", "otel.GetTextMapPropagator"} {
		if matches := s.Grep(needle); len(matches) > 0 {
			hasPropagation = true
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "content", Technology: "Tracing", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle + " (propagation)",
			})
			break
		}
	}

	if hasOtel {
		score = 5
	}
	if hasOtel && hasExporter {
		score = 7
	}
	if hasOtel && hasExporter && hasPropagation {
		score = 10
	}

	f.Score = score

	if !hasOtel {
		f.Missing = append(f.Missing, "OpenTelemetry not found")
	}
	if !hasExporter {
		f.Missing = append(f.Missing, "No trace exporter configured (OTLP, Jaeger, Zipkin)")
	}
	if !hasPropagation {
		f.Missing = append(f.Missing, "No context propagation found")
	}

	switch {
	case score == 10:
		f.Status = evidence.StatusPass
	case score == 0:
		f.Status = evidence.StatusFail
		f.Suggestion = "Add OpenTelemetry tracing with an OTLP exporter."
	default:
		f.Status = evidence.StatusPartial
		f.Suggestion = "Configure a trace exporter and enable W3C context propagation."
	}

	return f
}
