package rules

import (
	"github.com/VieiraGabrielAlexandre/open-sre/internal/evidence"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/inventory"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/scanner"
)

// ContainerizationRule checks for Docker and container best practices.
type ContainerizationRule struct{}

func (r *ContainerizationRule) Evaluate(s *scanner.Scanner, inv *inventory.Inventory) evidence.Finding {
	f := evidence.Finding{
		ID:       "platform-containerization",
		Title:    "Containerization",
		Category: evidence.CategoryPlatform,
		Severity: evidence.SeverityMedium,
		MaxScore: 10,
	}

	score := 0
	hasDockerfile := false
	hasCompose := false
	hasMultiStage := false
	hasNonRoot := false
	hasHealthcheck := false

	dockerfiles := s.FindByName("Dockerfile")
	if len(dockerfiles) > 0 {
		hasDockerfile = true
		score = 5
		f.Evidence = append(f.Evidence, evidence.Evidence{
			Type: "file", Technology: "Docker", Source: dockerfiles[0].RelPath,
			File: dockerfiles[0].RelPath, Value: "Dockerfile present",
		})

		// Multi-stage build
		if matches := s.GrepIn(dockerfiles, "FROM "); len(matches) > 1 {
			hasMultiStage = true
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "content", Technology: "Docker", Source: dockerfiles[0].RelPath,
				File: dockerfiles[0].RelPath, Value: "Multi-stage build detected",
			})
		} else if matches2 := s.GrepIn(dockerfiles, "AS builder"); len(matches2) > 0 {
			hasMultiStage = true
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "content", Technology: "Docker", Source: dockerfiles[0].RelPath,
				File: dockerfiles[0].RelPath, Line: matches2[0].LineNum,
				Value: "Multi-stage build (AS builder)",
			})
		}

		// Non-root user
		for _, needle := range []string{"USER nonroot", "USER nobody", "useradd", "adduser", "USER 1000", "USER 65534"} {
			if matches := s.GrepIn(dockerfiles, needle); len(matches) > 0 {
				hasNonRoot = true
				f.Evidence = append(f.Evidence, evidence.Evidence{
					Type: "content", Technology: "Docker", Source: dockerfiles[0].RelPath,
					File: dockerfiles[0].RelPath, Line: matches[0].LineNum,
					Value: needle + " (non-root user)",
				})
				break
			}
		}

		// Dockerfile HEALTHCHECK
		if matches := s.GrepIn(dockerfiles, "HEALTHCHECK"); len(matches) > 0 {
			hasHealthcheck = true
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "content", Technology: "Docker", Source: dockerfiles[0].RelPath,
				File: dockerfiles[0].RelPath, Line: matches[0].LineNum,
				Value: "HEALTHCHECK directive",
			})
		}
	}

	for _, name := range []string{"docker-compose.yml", "docker-compose.yaml", "compose.yaml", "compose.yml"} {
		if files := s.FindByName(name); len(files) > 0 {
			hasCompose = true
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "file", Technology: "Docker", Source: files[0].RelPath,
				File: files[0].RelPath, Value: name + " present",
			})
			break
		}
	}

	if hasDockerfile && hasCompose {
		score = 7
	}
	if hasMultiStage && hasNonRoot && hasHealthcheck {
		score = 10
	} else if hasMultiStage || hasNonRoot || hasHealthcheck {
		if score < 8 {
			score = 8
		}
	}

	f.Score = score

	if !hasDockerfile {
		f.Missing = append(f.Missing, "Dockerfile not found")
		f.Status = evidence.StatusFail
		f.Suggestion = "Add a Dockerfile to containerize your service."
		return f
	}
	if !hasCompose {
		f.Missing = append(f.Missing, "docker-compose file not found")
	}
	if !hasMultiStage {
		f.Missing = append(f.Missing, "Multi-stage build not detected")
	}
	if !hasNonRoot {
		f.Missing = append(f.Missing, "Non-root USER directive not found")
	}
	if !hasHealthcheck {
		f.Missing = append(f.Missing, "Dockerfile HEALTHCHECK not found")
	}

	switch {
	case score == 10:
		f.Status = evidence.StatusPass
	case score == 0:
		f.Status = evidence.StatusFail
	default:
		f.Status = evidence.StatusPartial
		f.Suggestion = "Improve Dockerfile: use multi-stage builds, non-root user, and HEALTHCHECK."
	}

	return f
}

// KubernetesReadinessRule checks Kubernetes deployment quality.
type KubernetesReadinessRule struct{}

func (r *KubernetesReadinessRule) Evaluate(s *scanner.Scanner, inv *inventory.Inventory) evidence.Finding {
	f := evidence.Finding{
		ID:       "platform-kubernetes-readiness",
		Title:    "Kubernetes Readiness",
		Category: evidence.CategoryPlatform,
		Severity: evidence.SeverityMedium,
		MaxScore: 10,
	}

	if !inv.Has("Kubernetes") {
		f.Status = evidence.StatusNotApplicable
		f.Score = 0
		return f
	}

	score := 0
	hasProbes := false
	hasRequests := false
	hasLimits := false

	yamlFiles := append(s.FindByExt(".yaml"), s.FindByExt(".yml")...)

	for _, needle := range []string{"readinessProbe", "livenessProbe"} {
		if matches := s.GrepIn(yamlFiles, needle); len(matches) > 0 {
			hasProbes = true
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "manifest", Technology: "Kubernetes", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle,
			})
			break
		}
	}

	if matches := s.GrepIn(yamlFiles, "requests:"); len(matches) > 0 {
		hasRequests = true
		f.Evidence = append(f.Evidence, evidence.Evidence{
			Type: "manifest", Technology: "Kubernetes", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "resources.requests configured",
		})
	}

	if matches := s.GrepIn(yamlFiles, "limits:"); len(matches) > 0 {
		hasLimits = true
		f.Evidence = append(f.Evidence, evidence.Evidence{
			Type: "manifest", Technology: "Kubernetes", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "resources.limits configured",
		})
	}

	if hasProbes {
		score = 5
	}
	if hasProbes && hasRequests {
		score = 8
	}
	if hasProbes && hasRequests && hasLimits {
		score = 10
	}

	f.Score = score

	if !hasProbes {
		f.Missing = append(f.Missing, "readinessProbe and livenessProbe not configured")
	}
	if !hasRequests {
		f.Missing = append(f.Missing, "resources.requests not configured")
	}
	if !hasLimits {
		f.Missing = append(f.Missing, "resources.limits not configured")
	}

	switch {
	case score == 10:
		f.Status = evidence.StatusPass
	case score == 0:
		f.Status = evidence.StatusFail
		f.Suggestion = "Add readinessProbe, livenessProbe, and resource requests/limits to your Deployment."
	default:
		f.Status = evidence.StatusPartial
		f.Suggestion = "Complete Kubernetes configuration with resource requests and limits."
	}

	return f
}

// CICDRule checks for CI/CD pipeline configuration.
type CICDRule struct{}

func (r *CICDRule) Evaluate(s *scanner.Scanner, inv *inventory.Inventory) evidence.Finding {
	f := evidence.Finding{
		ID:       "platform-cicd",
		Title:    "CI/CD Pipeline",
		Category: evidence.CategoryPlatform,
		Severity: evidence.SeverityMedium,
		MaxScore: 10,
	}

	score := 0
	hasCI := false
	hasTests := false
	hasLintBuild := false

	// Find CI files
	var ciFiles []*scanner.File
	for _, file := range s.Files {
		if len(file.RelPath) >= 18 && file.RelPath[:18] == ".github/workflows/" {
			ciFiles = append(ciFiles, file)
		}
	}
	if gitlabCI := s.FindByName(".gitlab-ci.yml"); len(gitlabCI) > 0 {
		ciFiles = append(ciFiles, gitlabCI...)
	}
	if jenkinsfile := s.FindByName("Jenkinsfile"); len(jenkinsfile) > 0 {
		ciFiles = append(ciFiles, jenkinsfile...)
	}

	if len(ciFiles) > 0 {
		hasCI = true
		score = 5
		f.Evidence = append(f.Evidence, evidence.Evidence{
			Type: "file", Technology: "CI/CD", Source: ciFiles[0].RelPath,
			File: ciFiles[0].RelPath, Value: "CI configuration found",
		})
	}

	// Test step
	for _, needle := range []string{"go test", "npm test", "pytest", "run: test", "- test"} {
		if matches := s.GrepIn(ciFiles, needle); len(matches) > 0 {
			hasTests = true
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "content", Technology: "CI/CD", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle + " (test step)",
			})
			break
		}
	}

	// Lint/build step
	for _, needle := range []string{"go vet", "golangci-lint", "eslint", "go build", "npm run build", "run: lint"} {
		if matches := s.GrepIn(ciFiles, needle); len(matches) > 0 {
			hasLintBuild = true
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "content", Technology: "CI/CD", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle + " (lint/build step)",
			})
			break
		}
	}

	if hasCI && hasTests {
		score = 8
	}
	if hasCI && hasTests && hasLintBuild {
		score = 10
	}

	f.Score = score

	if !hasCI {
		f.Missing = append(f.Missing, "No CI/CD configuration found (.github/workflows, .gitlab-ci.yml, Jenkinsfile)")
	}
	if !hasTests {
		f.Missing = append(f.Missing, "No test step in CI pipeline")
	}
	if !hasLintBuild {
		f.Missing = append(f.Missing, "No lint or build step in CI pipeline")
	}

	switch {
	case score == 10:
		f.Status = evidence.StatusPass
	case score == 0:
		f.Status = evidence.StatusFail
		f.Suggestion = "Add a CI/CD pipeline with test, lint, and build steps."
	default:
		f.Status = evidence.StatusPartial
		f.Suggestion = "Add lint and build steps to your CI pipeline."
	}

	return f
}
