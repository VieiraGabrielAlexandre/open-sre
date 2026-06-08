package detector

import (
	"github.com/VieiraGabrielAlexandre/open-sre/internal/evidence"
	"github.com/VieiraGabrielAlexandre/open-sre/internal/scanner"
)

// GinDetector detects the Gin framework.
type GinDetector struct{}

func (d *GinDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "Gin", Category: evidence.TechCategoryFramework}
	score := 0

	goModFiles := s.FindByName("go.mod")
	if matches := s.GrepIn(goModFiles, "github.com/gin-gonic/gin"); len(matches) > 0 {
		score += evidence.WeightStrong
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "dependency", Technology: "Gin", Source: "go.mod",
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "github.com/gin-gonic/gin", Weight: evidence.WeightStrong,
		})
	}
	if matches := s.Grep("gin.New()"); len(matches) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "content", Technology: "Gin", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "gin.New()", Weight: evidence.WeightMedium,
		})
	} else if matches2 := s.Grep("gin.Default()"); len(matches2) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "content", Technology: "Gin", Source: matches2[0].File.RelPath,
			File: matches2[0].File.RelPath, Line: matches2[0].LineNum,
			Value: "gin.Default()", Weight: evidence.WeightMedium,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}

// EchoDetector detects the Echo framework.
type EchoDetector struct{}

func (d *EchoDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "Echo", Category: evidence.TechCategoryFramework}
	score := 0

	goModFiles := s.FindByName("go.mod")
	if matches := s.GrepIn(goModFiles, "github.com/labstack/echo"); len(matches) > 0 {
		score += evidence.WeightStrong
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "dependency", Technology: "Echo", Source: "go.mod",
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "github.com/labstack/echo", Weight: evidence.WeightStrong,
		})
	}
	if matches := s.Grep("echo.New()"); len(matches) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "content", Technology: "Echo", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "echo.New()", Weight: evidence.WeightMedium,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}

// FiberDetector detects the Fiber framework.
type FiberDetector struct{}

func (d *FiberDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "Fiber", Category: evidence.TechCategoryFramework}
	score := 0

	goModFiles := s.FindByName("go.mod")
	if matches := s.GrepIn(goModFiles, "github.com/gofiber/fiber"); len(matches) > 0 {
		score += evidence.WeightStrong
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "dependency", Technology: "Fiber", Source: "go.mod",
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "github.com/gofiber/fiber", Weight: evidence.WeightStrong,
		})
	}
	if matches := s.Grep("fiber.New()"); len(matches) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "content", Technology: "Fiber", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "fiber.New()", Weight: evidence.WeightMedium,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}

// GorillaMuxDetector detects Gorilla Mux.
type GorillaMuxDetector struct{}

func (d *GorillaMuxDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "Gorilla Mux", Category: evidence.TechCategoryFramework}
	score := 0

	goModFiles := s.FindByName("go.mod")
	if matches := s.GrepIn(goModFiles, "github.com/gorilla/mux"); len(matches) > 0 {
		score += evidence.WeightStrong
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "dependency", Technology: "Gorilla Mux", Source: "go.mod",
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "github.com/gorilla/mux", Weight: evidence.WeightStrong,
		})
	}
	if matches := s.Grep("mux.NewRouter()"); len(matches) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "content", Technology: "Gorilla Mux", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "mux.NewRouter()", Weight: evidence.WeightMedium,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}

// ExpressDetector detects Express.js.
type ExpressDetector struct{}

func (d *ExpressDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "Express", Category: evidence.TechCategoryFramework}
	score := 0

	pkgFiles := s.FindByName("package.json")
	if matches := s.GrepIn(pkgFiles, `"express"`); len(matches) > 0 {
		score += evidence.WeightStrong
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "dependency", Technology: "Express", Source: "package.json",
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: `"express"`, Weight: evidence.WeightStrong,
		})
	}
	if matches := s.Grep("require('express')"); len(matches) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "content", Technology: "Express", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "require('express')", Weight: evidence.WeightMedium,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}

// FastAPIDetector detects FastAPI.
type FastAPIDetector struct{}

func (d *FastAPIDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "FastAPI", Category: evidence.TechCategoryFramework}
	score := 0

	for _, f := range []string{"requirements.txt", "pyproject.toml", "poetry.lock"} {
		if files := s.FindByName(f); len(files) > 0 {
			if matches := s.GrepIn(files, "fastapi"); len(matches) > 0 {
				score += evidence.WeightStrong
				tech.Evidence = append(tech.Evidence, evidence.Evidence{
					Type: "dependency", Technology: "FastAPI", Source: f,
					File: matches[0].File.RelPath, Line: matches[0].LineNum,
					Value: "fastapi in " + f, Weight: evidence.WeightStrong,
				})
				break
			}
		}
	}
	if matches := s.Grep("FastAPI()"); len(matches) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "content", Technology: "FastAPI", Source: matches[0].File.RelPath,
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "FastAPI()", Weight: evidence.WeightMedium,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}

// LaravelDetector detects Laravel.
type LaravelDetector struct{}

func (d *LaravelDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "Laravel", Category: evidence.TechCategoryFramework}
	score := 0

	composerFiles := s.FindByName("composer.json")
	if matches := s.GrepIn(composerFiles, "laravel/framework"); len(matches) > 0 {
		score += evidence.WeightStrong
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "dependency", Technology: "Laravel", Source: "composer.json",
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "laravel/framework", Weight: evidence.WeightStrong,
		})
	}
	if files := s.FindByName("artisan"); len(files) > 0 {
		score += evidence.WeightMedium
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "file", Technology: "Laravel", Source: "artisan",
			File: files[0].RelPath, Value: "artisan CLI present", Weight: evidence.WeightMedium,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}

// NestJSDetector detects NestJS.
type NestJSDetector struct{}

func (d *NestJSDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "NestJS", Category: evidence.TechCategoryFramework}
	score := 0

	pkgFiles := s.FindByName("package.json")
	if matches := s.GrepIn(pkgFiles, "@nestjs/core"); len(matches) > 0 {
		score += evidence.WeightStrong
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "dependency", Technology: "NestJS", Source: "package.json",
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "@nestjs/core", Weight: evidence.WeightStrong,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}

// CobraDetector detects Cobra CLI framework.
type CobraDetector struct{}

func (d *CobraDetector) Detect(s *scanner.Scanner) *evidence.Technology {
	tech := &evidence.Technology{Name: "Cobra", Category: evidence.TechCategoryFramework}
	score := 0

	goModFiles := s.FindByName("go.mod")
	if matches := s.GrepIn(goModFiles, "github.com/spf13/cobra"); len(matches) > 0 {
		score += evidence.WeightStrong
		tech.Evidence = append(tech.Evidence, evidence.Evidence{
			Type: "dependency", Technology: "Cobra", Source: "go.mod",
			File: matches[0].File.RelPath, Line: matches[0].LineNum,
			Value: "github.com/spf13/cobra", Weight: evidence.WeightStrong,
		})
	}

	tech.Confidence = clamp(score)
	return tech
}

// keep the _ usage so we avoid the "unused import" issue for contains/matchesAny
var _ = contains
var _ = matchesAny
