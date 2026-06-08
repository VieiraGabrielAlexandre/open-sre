package rules

import (
	"strings"

	"github.com/VieiraGabrielAlexandre/open-sre/internal/evidence"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/inventory"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/scanner"
)

// SecretsHygieneRule checks for hardcoded secrets and good secret management practices.
type SecretsHygieneRule struct{}

func (r *SecretsHygieneRule) Evaluate(s *scanner.Scanner, inv *inventory.Inventory) evidence.Finding {
	f := evidence.Finding{
		ID:       "security-secrets-hygiene",
		Title:    "Secrets Hygiene",
		Category: evidence.CategorySecurity,
		Severity: evidence.SeverityHigh,
		MaxScore: 10,
	}

	score := 6 // start neutral
	hasBadSecret := false
	hasGoodPractice := false

	// Bad patterns: look for hardcoded secret-like values
	badPatterns := []string{
		"AWS_SECRET_ACCESS_KEY=A",
		"password=",
		"PASSWORD=",
		"secret=",
		"SECRET=",
		`password = "`,
		`PASSWORD = "`,
		`secret = "`,
		`SECRET = "`,
		"-----BEGIN RSA PRIVATE KEY-----",
		"-----BEGIN PRIVATE KEY-----",
		`"password": "`,
		`"secret": "`,
	}

	// Exclude certain safe files from secret scanning
	var scanFiles []*scanner.File
	for _, f := range s.Files {
		name := strings.ToLower(f.Name)
		if name == ".env.example" || name == "readme.md" || strings.HasSuffix(name, "_test.go") {
			continue
		}
		scanFiles = append(scanFiles, f)
	}

	for _, needle := range badPatterns {
		if matches := s.GrepIn(scanFiles, needle); len(matches) > 0 {
			// Filter out obvious false positives (empty values, example placeholders)
			for _, m := range matches {
				line := strings.TrimSpace(m.Line)
				if strings.Contains(line, "your_") || strings.Contains(line, "example") ||
					strings.Contains(line, "CHANGEME") || strings.HasSuffix(strings.TrimRight(line, `"'`), "=") ||
					strings.HasSuffix(line, `""`) || strings.HasSuffix(line, `''`) {
					continue
				}
				hasBadSecret = true
				f.Evidence = append(f.Evidence, evidence.Evidence{
					Type: "secret", Technology: "Secrets", Source: m.File.RelPath,
					File: m.File.RelPath, Line: m.LineNum,
					Value: "Possible hardcoded secret: " + needle,
				})
				break
			}
			if hasBadSecret {
				break
			}
		}
	}

	// .env committed (bad)
	envFiles := s.FindByName(".env")
	for _, ef := range envFiles {
		if !strings.Contains(ef.Content, "example") {
			hasBadSecret = true
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "file", Technology: "Secrets", Source: ef.RelPath,
				File: ef.RelPath, Value: ".env file committed (may contain secrets)",
			})
		}
	}

	// Good practices
	if files := s.FindByName(".env.example"); len(files) > 0 {
		hasGoodPractice = true
		f.Evidence = append(f.Evidence, evidence.Evidence{
			Type: "file", Technology: "Secrets", Source: files[0].RelPath,
			File: files[0].RelPath, Value: ".env.example present (good practice)",
		})
	}
	if matches := s.Grep("os.Getenv"); len(matches) > 0 {
		hasGoodPractice = true
		f.Evidence = append(f.Evidence, evidence.Evidence{
			Type: "content", Technology: "Secrets", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "os.Getenv() usage (env-based config)",
		})
	}
	if matches := s.Grep("secretRef"); len(matches) > 0 {
		hasGoodPractice = true
		f.Evidence = append(f.Evidence, evidence.Evidence{
			Type: "manifest", Technology: "Secrets", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "Kubernetes secretRef usage",
		})
	}

	if hasBadSecret {
		score = 0
		f.Status = evidence.StatusFail
		f.Suggestion = "Remove hardcoded secrets. Use environment variables or a secrets manager."
	} else if hasGoodPractice {
		score = 10
		f.Status = evidence.StatusPass
	} else {
		score = 6
		f.Status = evidence.StatusPartial
		f.Suggestion = "Add .env.example and use os.Getenv() for all secret configuration."
	}

	if !hasGoodPractice {
		f.Missing = append(f.Missing, ".env.example not found")
		f.Missing = append(f.Missing, "No os.Getenv() usage detected")
	}

	f.Score = score
	return f
}

// CORSSafetyRule checks for insecure CORS configuration.
type CORSSafetyRule struct{}

func (r *CORSSafetyRule) Evaluate(s *scanner.Scanner, inv *inventory.Inventory) evidence.Finding {
	f := evidence.Finding{
		ID:       "security-cors-safety",
		Title:    "CORS Safety",
		Category: evidence.CategorySecurity,
		Severity: evidence.SeverityMedium,
		MaxScore: 10,
	}

	score := 10
	hasWildcard := false
	hasCredentials := false

	wildcardPatterns := []string{
		"AllowAllOrigins",
		`"Access-Control-Allow-Origin", "*"`,
		"Access-Control-Allow-Origin: *",
		"cors.Default()",
		`AllowOrigins: []string{"*"}`,
	}

	for _, needle := range wildcardPatterns {
		if matches := s.Grep(needle); len(matches) > 0 {
			hasWildcard = true
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "content", Technology: "CORS", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle + " (CORS wildcard)",
			})
			break
		}
	}

	credentialPatterns := []string{
		"AllowCredentials: true",
		`"Access-Control-Allow-Credentials", "true"`,
	}
	for _, needle := range credentialPatterns {
		if matches := s.Grep(needle); len(matches) > 0 {
			hasCredentials = true
			f.Evidence = append(f.Evidence, evidence.Evidence{
				Type: "content", Technology: "CORS", Source: matches[0].File.RelPath,
				File: matches[0].File.RelPath, Line: matches[0].LineNum,
				Value: needle,
			})
			break
		}
	}

	if hasWildcard && hasCredentials {
		score = 0
		f.Status = evidence.StatusFail
		f.Suggestion = "CORS wildcard with credentials is a critical security risk. Restrict allowed origins."
		f.Missing = append(f.Missing, "CORS allows all origins AND credentials simultaneously (critical)")
	} else if hasWildcard {
		score = 3
		f.Status = evidence.StatusPartial
		f.Suggestion = "Restrict CORS to specific trusted origins instead of wildcard."
		f.Missing = append(f.Missing, "CORS wildcard origin in use")
	} else {
		score = 10
		f.Status = evidence.StatusPass
	}

	f.Score = score
	return f
}
