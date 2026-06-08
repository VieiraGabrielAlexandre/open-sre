package detector_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/VieiraGabrielAlexandre/open-sre/internal/detector"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/scanner"
)

func buildScanner(t *testing.T, files map[string]string) *scanner.Scanner {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0644))
	}
	s := scanner.New(root)
	require.NoError(t, s.Scan())
	return s
}

// ---- Language detectors ----

func TestGoDetector_WithGoMod(t *testing.T) {
	s := buildScanner(t, map[string]string{
		"go.mod":  "module test\n\ngo 1.22",
		"go.sum":  "",
		"main.go": "package main\n\nfunc main() {}",
	})
	tech := (&detector.GoDetector{}).Detect(s)
	assert.GreaterOrEqual(t, tech.Confidence, 60)
	assert.Equal(t, "Go", tech.Name)
}

func TestGoDetector_NoGoFiles(t *testing.T) {
	s := buildScanner(t, map[string]string{
		"package.json": `{"name": "test"}`,
	})
	tech := (&detector.GoDetector{}).Detect(s)
	assert.Equal(t, 0, tech.Confidence)
}

func TestNodeDetector_WithPackageJSON(t *testing.T) {
	s := buildScanner(t, map[string]string{
		"package.json":      `{"name": "test", "dependencies": {}}`,
		"package-lock.json": `{}`,
	})
	tech := (&detector.NodeDetector{}).Detect(s)
	assert.GreaterOrEqual(t, tech.Confidence, 60)
	assert.Equal(t, "Node.js", tech.Name)
}

// ---- Framework detectors ----

func TestGinDetector_WithGoMod(t *testing.T) {
	s := buildScanner(t, map[string]string{
		"go.mod": "module test\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.9.1",
		"main.go": `package main
import "github.com/gin-gonic/gin"
func main() { r := gin.Default(); _ = r }`,
	})
	tech := (&detector.GinDetector{}).Detect(s)
	assert.GreaterOrEqual(t, tech.Confidence, 40)
	assert.Equal(t, "Gin", tech.Name)
	assert.NotEmpty(t, tech.Evidence)
}

func TestGinDetector_NotPresent(t *testing.T) {
	s := buildScanner(t, map[string]string{
		"go.mod": "module test\n\ngo 1.22",
	})
	tech := (&detector.GinDetector{}).Detect(s)
	assert.Equal(t, 0, tech.Confidence)
}

// ---- Database detectors ----

func TestPostgresDetector_GoMod(t *testing.T) {
	s := buildScanner(t, map[string]string{
		"go.mod": "module test\n\ngo 1.22\n\nrequire github.com/jackc/pgx/v5 v5.5.0",
	})
	tech := (&detector.PostgresDetector{}).Detect(s)
	assert.GreaterOrEqual(t, tech.Confidence, 40)
	assert.Equal(t, "PostgreSQL", tech.Name)
}

func TestPostgresDetector_DockerCompose(t *testing.T) {
	s := buildScanner(t, map[string]string{
		"docker-compose.yml": `
services:
  db:
    image: postgres:16
    environment:
      POSTGRES_DB: mydb
`,
	})
	tech := (&detector.PostgresDetector{}).Detect(s)
	assert.GreaterOrEqual(t, tech.Confidence, 20)
}

func TestPostgresDetector_EnvExample(t *testing.T) {
	s := buildScanner(t, map[string]string{
		".env.example": "DATABASE_URL=postgres://user:pass@localhost/mydb\n",
	})
	tech := (&detector.PostgresDetector{}).Detect(s)
	assert.GreaterOrEqual(t, tech.Confidence, 20)
}

func TestRedisDetector(t *testing.T) {
	s := buildScanner(t, map[string]string{
		"go.mod": "module test\n\ngo 1.22\n\nrequire github.com/redis/go-redis/v9 v9.3.0",
		"docker-compose.yml": `
services:
  redis:
    image: redis:7-alpine
`,
	})
	tech := (&detector.RedisDetector{}).Detect(s)
	assert.GreaterOrEqual(t, tech.Confidence, 60)
}

// ---- Platform detectors ----

func TestDockerDetector_WithDockerfile(t *testing.T) {
	s := buildScanner(t, map[string]string{
		"Dockerfile":         "FROM golang:1.22-alpine\nRUN echo hello",
		"docker-compose.yml": "version: \"3\"\nservices: {}",
	})
	tech := (&detector.DockerDetector{}).Detect(s)
	assert.GreaterOrEqual(t, tech.Confidence, 60)
	assert.Equal(t, "Docker", tech.Name)
}

func TestDockerDetector_NoDockerfile(t *testing.T) {
	s := buildScanner(t, map[string]string{
		"main.go": "package main",
	})
	tech := (&detector.DockerDetector{}).Detect(s)
	assert.Equal(t, 0, tech.Confidence)
}

func TestKubernetesDetector(t *testing.T) {
	s := buildScanner(t, map[string]string{
		"k8s/deployment.yaml": `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: myapp
spec:
  template:
    spec:
      containers:
        - name: myapp
          readinessProbe:
            httpGet:
              path: /ready
`,
	})
	tech := (&detector.KubernetesDetector{}).Detect(s)
	assert.GreaterOrEqual(t, tech.Confidence, 60)
	assert.Equal(t, "Kubernetes", tech.Name)
}

func TestKubernetesDetector_NotPresent(t *testing.T) {
	s := buildScanner(t, map[string]string{
		"Dockerfile": "FROM golang:1.22",
	})
	tech := (&detector.KubernetesDetector{}).Detect(s)
	assert.Equal(t, 0, tech.Confidence)
}
