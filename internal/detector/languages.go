package detector

import (
	"fmt"

	"github.com/VieiraGabrielAlexandre/open-sre/internal/evidence"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/scanner"
)

// GoDetector detects the Go language.
type GoDetector struct{}

func (d *GoDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "Go", Category: evidence.TechCategoryLanguage}
	score := 0

	if files := s.FindByName("go.mod"); len(files) > 0 {
		score += evidence.WeightStrong
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "file", Technology: "Go", Source: "go.mod",
			File: files[0].RelPath, Value: "go.mod present", Weight: evidence.WeightStrong,
		})
	}
	if files := s.FindByName("go.sum"); len(files) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "file", Technology: "Go", Source: "go.sum",
			File: files[0].RelPath, Value: "go.sum present", Weight: evidence.WeightMedium,
		})
	}
	goFiles := s.FindByExt(".go")
	if len(goFiles) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "file", Technology: "Go", Source: "*.go files",
			Value: fmt.Sprintf("%d .go files found", len(goFiles)), Weight: evidence.WeightMedium,
		})
	}
	if matches := s.Grep("package main"); len(matches) > 0 {
		score += evidence.WeightWeak
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "content", Technology: "Go", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "package main", Weight: evidence.WeightWeak,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}

// NodeDetector detects Node.js / TypeScript.
type NodeDetector struct{}

func (d *NodeDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "Node.js", Category: evidence.TechCategoryLanguage}
	score := 0

	if files := s.FindByName("package.json"); len(files) > 0 {
		score += evidence.WeightStrong
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "file", Technology: "Node.js", Source: "package.json",
			File: files[0].RelPath, Value: "package.json present", Weight: evidence.WeightStrong,
		})
	}
	for _, lockfile := range []string{"package-lock.json", "yarn.lock", "pnpm-lock.yaml"} {
		if files := s.FindByName(lockfile); len(files) > 0 {
			score += evidence.WeightMedium
			tech.Evidence = append(tech.Evidence, evidence.Evidence{
				Type: "file", Technology: "Node.js", Source: lockfile,
				File: files[0].RelPath, Value: lockfile + " present", Weight: evidence.WeightMedium,
			})
			break
		}
	}
	if files := s.FindByName("tsconfig.json"); len(files) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "file", Technology: "Node.js", Source: "tsconfig.json",
			File: files[0].RelPath, Value: "tsconfig.json present", Weight: evidence.WeightMedium,
		})
	}
	jsFiles := s.FindByExt(".js")
	tsFiles := s.FindByExt(".ts")
	if len(jsFiles)+len(tsFiles) > 0 {
		score += evidence.WeightWeak
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "file", Technology: "Node.js", Source: "*.js/*.ts",
			Value: fmt.Sprintf("%d JS/TS files found", len(jsFiles)+len(tsFiles)), Weight: evidence.WeightWeak,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}

// PythonDetector detects Python.
type PythonDetector struct{}

func (d *PythonDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "Python", Category: evidence.TechCategoryLanguage}
	score := 0

	for _, f := range []string{"pyproject.toml", "requirements.txt", "poetry.lock"} {
		if files := s.FindByName(f); len(files) > 0 {
			score += evidence.WeightStrong
			tech.Evidence = append(tech.Evidence, evidence.Evidence{
				Type: "file", Technology: "Python", Source: f,
				File: files[0].RelPath, Value: f + " present", Weight: evidence.WeightStrong,
			})
			break
		}
	}
	pyFiles := s.FindByExt(".py")
	if len(pyFiles) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "file", Technology: "Python", Source: "*.py",
			Value: fmt.Sprintf("%d .py files found", len(pyFiles)), Weight: evidence.WeightMedium,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}

// PHPDetector detects PHP / Laravel.
type PHPDetector struct{}

func (d *PHPDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "PHP", Category: evidence.TechCategoryLanguage}
	score := 0

	if files := s.FindByName("composer.json"); len(files) > 0 {
		score += evidence.WeightStrong
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "file", Technology: "PHP", Source: "composer.json",
			File: files[0].RelPath, Value: "composer.json present", Weight: evidence.WeightStrong,
		})
	}
	if files := s.FindByName("artisan"); len(files) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "file", Technology: "PHP", Source: "artisan",
			File: files[0].RelPath, Value: "artisan present (Laravel)", Weight: evidence.WeightMedium,
		})
	}
	phpFiles := s.FindByExt(".php")
	if len(phpFiles) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "file", Technology: "PHP", Source: "*.php",
			Value: fmt.Sprintf("%d .php files found", len(phpFiles)), Weight: evidence.WeightMedium,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}

// JavaDetector detects Java.
type JavaDetector struct{}

func (d *JavaDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "Java", Category: evidence.TechCategoryLanguage}
	score := 0

	for _, f := range []string{"pom.xml", "build.gradle"} {
		if files := s.FindByName(f); len(files) > 0 {
			score += evidence.WeightStrong
			tech.Evidence = append(tech.Evidence, evidence.Evidence{
				Type: "file", Technology: "Java", Source: f,
				File: files[0].RelPath, Value: f + " present", Weight: evidence.WeightStrong,
			})
			break
		}
	}
	javaFiles := s.FindByExt(".java")
	if len(javaFiles) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "file", Technology: "Java", Source: "*.java",
			Value: fmt.Sprintf("%d .java files found", len(javaFiles)), Weight: evidence.WeightMedium,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}
