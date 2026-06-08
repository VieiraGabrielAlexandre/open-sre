package rules_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/VieiraGabrielAlexandre/open-sre/internal/evidence"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/inventory"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/rules"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/scanner"
)

func buildEnv(t *testing.T, files map[string]string) (*scanner.Scanner, *inventory.Inventory) {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0644))
	}
	s := scanner.New(root)
	require.NoError(t, s.Scan())
	inv := inventory.Build(s)
	return s, inv
}

// ---- Healthcheck ----

func TestHealthcheckRule_Pass(t *testing.T) {
	s, inv := buildEnv(t, map[string]string{
		"main.go": `package main
func routes() {
    r.GET("/health", healthHandler)
    r.GET("/ready", readyHandler)
}`,
		"Dockerfile": "FROM golang:1.22\nHEALTHCHECK CMD curl /health\n",
		"k8s/deploy.yaml": `
kind: Deployment
spec:
  template:
    spec:
      containers:
        - readinessProbe:
            httpGet:
              path: /ready
`,
	})
	f := (&rules.HealthcheckRule{}).Evaluate(s, inv)
	assert.Equal(t, evidence.StatusPass, f.Status)
	assert.Equal(t, 10, f.Score)
}

func TestHealthcheckRule_Fail(t *testing.T) {
	s, inv := buildEnv(t, map[string]string{
		"main.go": "package main\nfunc main() {}",
	})
	f := (&rules.HealthcheckRule{}).Evaluate(s, inv)
	assert.Equal(t, evidence.StatusFail, f.Status)
	assert.Equal(t, 0, f.Score)
}

func TestHealthcheckRule_PartialEndpointOnly(t *testing.T) {
	s, inv := buildEnv(t, map[string]string{
		"main.go": `package main
func routes() { r.GET("/health", h) }`,
	})
	f := (&rules.HealthcheckRule{}).Evaluate(s, inv)
	assert.Equal(t, evidence.StatusPartial, f.Status)
	assert.Equal(t, 5, f.Score)
}

// ---- Graceful Shutdown ----

func TestGracefulShutdownRule_Full(t *testing.T) {
	s, inv := buildEnv(t, map[string]string{
		"main.go": `package main
import (
    "context"
    "os/signal"
    "syscall"
    "time"
)
func main() {
    quit := make(chan os.Signal, 1)
    signal.Notify(quit, syscall.SIGTERM)
    <-quit
    ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
    defer cancel()
    server.Shutdown(ctx)
}`,
	})
	f := (&rules.GracefulShutdownRule{}).Evaluate(s, inv)
	assert.Equal(t, evidence.StatusPass, f.Status)
	assert.Equal(t, 10, f.Score)
}

func TestGracefulShutdownRule_Fail(t *testing.T) {
	s, inv := buildEnv(t, map[string]string{
		"main.go": "package main\nfunc main() { http.ListenAndServe(\":8080\", nil) }",
	})
	f := (&rules.GracefulShutdownRule{}).Evaluate(s, inv)
	assert.Equal(t, evidence.StatusFail, f.Status)
	assert.Equal(t, 0, f.Score)
}

// ---- Metrics ----

func TestMetricsRule_Pass(t *testing.T) {
	s, inv := buildEnv(t, map[string]string{
		"go.mod": `module test

go 1.22

require github.com/prometheus/client_golang v1.17.0`,
		"metrics.go": `package main
import "github.com/prometheus/client_golang/prometheus"
var requestsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
    Name: "http_requests_total",
}, []string{"method"})
`,
		"server.go": `package main
func routes() {
    r.GET("/metrics", promHandler)
}`,
	})
	f := (&rules.MetricsRule{}).Evaluate(s, inv)
	assert.GreaterOrEqual(t, f.Score, 7)
}

func TestMetricsRule_Fail(t *testing.T) {
	s, inv := buildEnv(t, map[string]string{
		"main.go": "package main",
	})
	f := (&rules.MetricsRule{}).Evaluate(s, inv)
	assert.Equal(t, evidence.StatusFail, f.Status)
	assert.Equal(t, 0, f.Score)
}

// ---- Secrets Hygiene ----

func TestSecretsHygiene_GoodPractice(t *testing.T) {
	s, inv := buildEnv(t, map[string]string{
		".env.example": "DATABASE_URL=postgres://user:pass@localhost/db\n",
		"main.go": `package main
import "os"
func main() {
    db := os.Getenv("DATABASE_URL")
    _ = db
}`,
	})
	f := (&rules.SecretsHygieneRule{}).Evaluate(s, inv)
	assert.Equal(t, evidence.StatusPass, f.Status)
	assert.Equal(t, 10, f.Score)
}

func TestSecretsHygiene_Fail(t *testing.T) {
	s, inv := buildEnv(t, map[string]string{
		"config.go": `package main
const password = "supersecret123"
`,
	})
	f := (&rules.SecretsHygieneRule{}).Evaluate(s, inv)
	assert.Equal(t, evidence.StatusFail, f.Status)
	assert.Equal(t, 0, f.Score)
}

// ---- CORS Safety ----

func TestCORSSafety_Pass(t *testing.T) {
	s, inv := buildEnv(t, map[string]string{
		"main.go": `package main
func corsConfig() {
    cors.Config{AllowOrigins: []string{"https://example.com"}}
}`,
	})
	f := (&rules.CORSSafetyRule{}).Evaluate(s, inv)
	assert.Equal(t, evidence.StatusPass, f.Status)
	assert.Equal(t, 10, f.Score)
}

func TestCORSSafety_Wildcard(t *testing.T) {
	s, inv := buildEnv(t, map[string]string{
		"main.go": `package main
func corsConfig() {
    cors.Config{AllowAllOrigins: true}
}`,
	})
	f := (&rules.CORSSafetyRule{}).Evaluate(s, inv)
	assert.Equal(t, evidence.StatusPartial, f.Status)
	assert.Equal(t, 3, f.Score)
}

// ---- Kubernetes Readiness ----

func TestKubernetesReadiness_NotApplicable(t *testing.T) {
	s, inv := buildEnv(t, map[string]string{
		"Dockerfile": "FROM golang:1.22",
	})
	f := (&rules.KubernetesReadinessRule{}).Evaluate(s, inv)
	assert.Equal(t, evidence.StatusNotApplicable, f.Status)
}

func TestKubernetesReadiness_Full(t *testing.T) {
	s, inv := buildEnv(t, map[string]string{
		"k8s/deploy.yaml": `
apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
        - name: app
          readinessProbe:
            httpGet:
              path: /ready
          livenessProbe:
            httpGet:
              path: /health
          resources:
            requests:
              cpu: 100m
            limits:
              cpu: 500m
`,
	})
	f := (&rules.KubernetesReadinessRule{}).Evaluate(s, inv)
	assert.Equal(t, evidence.StatusPass, f.Status)
	assert.Equal(t, 10, f.Score)
}
